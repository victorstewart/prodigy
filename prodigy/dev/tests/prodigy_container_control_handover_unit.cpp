#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/neuron/container.control.handover.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/dev/tests/test_scratch.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

static unsigned failures = 0;

static void expect(bool okay, const char *name)
{
  if (okay) return;
  std::fprintf(stderr, "FAIL: %s\n", name);
  ++failures;
}

static uint64_t inodeOf(int fd)
{
  struct stat info = {};
  return ::fstat(fd, &info) == 0 ? uint64_t(info.st_ino) : 0;
}

static String text(const char *value)
{
  String output = {};
  output.assign(value);
  return output;
}

static void testRecords()
{
  int sockets[2] = {-1, -1}, other[2] = {-1, -1}, datagram[2] = {-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0 || ::socketpair(AF_UNIX, SOCK_STREAM, 0, other) != 0 ||
      ::socketpair(AF_UNIX, SOCK_DGRAM, 0, datagram) != 0)
  {
    expect(false, "handover_fixture_creates_sockets");
    return;
  }

  ProdigyContainerControlHandover written;
  written.pid = 41;
  written.startTime = 977;
  ProdigyContainerControlRecord connected;
  connected.containerUUID = (uint128_t(7) << 64) | 9;
  connected.pid = 1200;
  connected.startTime = 5150;
  connected.fd = sockets[0];
  connected.socketInode = inodeOf(sockets[0]);
  connected.capabilitiesTold = 0b101;
  connected.received = text("half a fra");
  connected.unsent = text("the rest of a frame");
  connected.sentPart = text("what went before");
  ProdigyContainerControlRecord absent;
  absent.containerUUID = 10;
  absent.pid = 1201;
  absent.startTime = 5151;
  absent.absence = ProdigyContainerControlAbsence::notListening;
  absent.error = ECONNREFUSED;
  absent.absentSinceMs = 123;
  absent.reportedReason = text("why");
  connected.clientHandover = {.declared = true, .startedAtMs = 5'000, .limitMs = 60'000, .perSecond = 200, .remaining = 17};
  written.records.push_back(connected);
  written.records.push_back(absent);

  auto decode = [](ProdigyContainerControlHandover value, int32_t pid, uint64_t startTime, ProdigyContainerControlHandover& read) {
    String encoded = {};
    return BitseryEngine::serialize(encoded, value) && prodigyDecodeContainerControlHandover(encoded, pid, startTime, read);
  };
  ProdigyContainerControlHandover read;
  expect(decode(written, 41, 977, read) && read.records.size() == 2, "handover_round_trips");
  if (read.records.size() == 2)
  {
    const auto& first = read.records[0];
    const auto& second = read.records[1];
    expect(first.containerUUID == connected.containerUUID && first.pid == 1200 && first.startTime == 5150 &&
               first.fd == sockets[0] && first.capabilitiesTold == 0b101 && first.received.equals(connected.received) &&
               first.unsent.equals(connected.unsent) && first.sentPart.equals(connected.sentPart) && first.absence == ProdigyContainerControlAbsence::none,
           "handover_keeps_a_connection_and_its_bytes");
    expect(second.fd == -1 && second.absence == ProdigyContainerControlAbsence::notListening && second.error == ECONNREFUSED &&
               second.absentSinceMs == 123 && second.reportedReason.equals(absent.reportedReason),
           "handover_keeps_why_a_container_has_no_connection");
    using State = ProdigyClientHandover::State;
    ProdigyContainerClientHandover clients = first.clientHandover;
    expect(clients.declared && clients.startedAtMs == 5'000 && clients.limitMs == 60'000 && clients.perSecond == 200 && clients.remaining == 17 &&
               !second.clientHandover.declared && second.clientHandover.remaining == ProdigyClientHandover::uncounted,
           "handover_keeps_how_a_client_handover_stands");
    expect(clients.leftMs(4'000) == 60'000 && clients.leftMs(35'000) == 30'000 && clients.leftMs(65'000) == 0 &&
               clients.state(35'000) == State::running && clients.state(65'000) == State::expired,
           "client_handover_ends_at_its_limit");
    clients.remaining = 0;
    expect(clients.state(35'000) == State::done && clients.state(65'000) == State::done, "client_handover_ends_with_the_last_client");
    expect(second.clientHandover.state(65'000) == State::running, "client_handover_that_nobody_asked_for_never_ends");
  }
  // The version before client handovers, which an older image wrote.
  ProdigyContainerControlHandover older = written;
  older.protocolVersion = 1;
  String olderBytes = {}, bytes = {};
  (void)BitseryEngine::serialize(olderBytes, older);
  (void)BitseryEngine::serialize(bytes, written);
  expect(decode(older, 41, 977, read) && read.records.size() == 2 && !read.records[0].clientHandover.declared &&
             read.records[0].received.equals(connected.received) && olderBytes.size() < bytes.size(),
         "handover_of_the_first_version_is_read");

  expect(!decode(written, 42, 977, read) && read.records.empty() && !decode(written, 41, 978, read),
         "handover_of_another_process_is_refused");
  auto refused = [&](auto&& change, const char *name) {
    ProdigyContainerControlHandover changed = written;
    change(changed);
    expect(!decode(changed, 41, 977, read) && read.records.empty(), name);
  };
  refused([](auto& value) { value.protocolVersion += 1; }, "handover_of_a_later_version_is_refused");
  refused([](auto& value) { value.protocolVersion = 0; }, "handover_without_a_version_is_refused");
  refused([](auto& value) { value.records[1].containerUUID = value.records[0].containerUUID; }, "handover_with_a_container_twice_is_refused");
  refused([&](auto& value) { value.records[1].fd = sockets[0]; value.records[1].socketInode = inodeOf(sockets[0]); },
          "handover_with_a_descriptor_twice_is_refused");
  refused([&](auto& value) { value.records[0].fd = 0; value.records[0].socketInode = inodeOf(0); }, "handover_of_a_standard_stream_is_refused");
#ifdef __linux__
  // Other systems give every such socket the inode 0.
  refused([&](auto& value) { value.records[0].fd = other[0]; }, "handover_of_another_socket_is_refused");
#endif
  refused([&](auto& value) { value.records[0].fd = datagram[0]; value.records[0].socketInode = inodeOf(datagram[0]); },
          "handover_of_a_datagram_socket_is_refused");
  refused([](auto& value) { value.records[1].absence = ProdigyContainerControlAbsence(6); }, "handover_with_an_unknown_reason_is_refused");
  refused([](auto& value) { value.records[0].pid = 0; }, "handover_without_a_process_is_refused");

  String encoded = {};
  (void)BitseryEngine::serialize(encoded, written);
  bool accepted = false;
  for (uint64_t size = 0; size < encoded.size(); ++size)
    accepted = accepted || prodigyDecodeContainerControlHandover(encoded.substr(0, size, Copy::yes), 41, 977, read);
  expect(!accepted, "handover_that_was_cut_short_is_refused");
  ::close(sockets[0]);
  expect(!prodigyDecodeContainerControlHandover(encoded, 41, 977, read), "handover_of_a_closed_descriptor_is_refused");

  ::close(sockets[1]);
  for (int fd : {other[0], other[1], datagram[0], datagram[1]}) ::close(fd);
}

static void testConnects()
{
  std::string directory = prodigyTestScratchTemplate("control-connect-XXXXXX");
  if (::mkdtemp(directory.data()) == nullptr)
  {
    expect(false, "connect_fixture_creates_directory");
    return;
  }
  const std::string file = directory + "/neuron.soc";
  prodigyTestRequireSocketPathFits(file);
  const String path = text(file.c_str());
  using Absence = ProdigyContainerControlAbsence;
  int fd = -1;

  int error = prodigyConnectContainerControl(path, fd);
  expect(error == ENOENT && fd == -1 && prodigyContainerControlConnectAbsence(error) == Absence::unreachable &&
             !prodigyContainerControlAbsenceIsTheProcess(Absence::unreachable),
         "connect_without_a_path_is_not_the_process");

  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, file.c_str(), file.size());
  const int listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
  const bool listening = ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 && ::listen(listener, 1) == 0;
  error = prodigyConnectContainerControl(path, fd);
  expect(listening && error == 0 && fd >= 0 && (::fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0 && (::fcntl(fd, F_GETFL) & O_NONBLOCK) == 0 &&
             prodigyContainerControlDescriptorMatches(fd, inodeOf(fd)),
         "connect_returns_a_connection_no_child_inherits");
  if (fd >= 0) ::close(fd);

  // The process closed the listener it inherited; the path remains.
  ::close(listener);
  error = prodigyConnectContainerControl(path, fd);
  expect(error == ECONNREFUSED && fd == -1 && prodigyContainerControlConnectAbsence(error) == Absence::notListening &&
             prodigyContainerControlAbsenceIsTheProcess(Absence::notListening),
         "connect_that_is_refused_is_the_process");

  String longPath = {};
  for (uint32_t i = 0; i < sizeof(address.sun_path); ++i) longPath.append('a');
  expect(prodigyConnectContainerControl(longPath, fd) == ENAMETOOLONG && prodigyConnectContainerControl({}, fd) == ENAMETOOLONG,
         "connect_refuses_a_path_it_cannot_name");
  expect(prodigyContainerControlConnectAbsence(EAGAIN) == Absence::notAccepting &&
             prodigyContainerControlAbsenceIsTheProcess(Absence::notAccepting),
         "connect_with_a_full_queue_is_the_process");
  for (int fault : {EACCES, EMFILE, ENFILE, ENOBUFS, EINVAL})
    expect(!prodigyContainerControlAbsenceIsTheProcess(prodigyContainerControlConnectAbsence(fault)), "connect_fault_is_not_the_process");

  expect(prodigyContainerControlAbsenceIsTheProcess(prodigyContainerControlStreamAbsence(0)) &&
             prodigyContainerControlAbsenceIsTheProcess(prodigyContainerControlStreamAbsence(-EPIPE)) &&
             !prodigyContainerControlAbsenceIsTheProcess(prodigyContainerControlStreamAbsence(-EIO)) &&
             !prodigyContainerControlAbsenceIsTheProcess(Absence::refusedFrame) &&
             !prodigyContainerControlAbsenceIsTheProcess(Absence::none),
         "only_a_connection_the_process_ended_is_the_process");
  for (uint8_t absence = 1; absence <= uint8_t(Absence::unreachable); ++absence)
  {
    const String reason = prodigyContainerControlAbsenceReason(Absence(absence), ENOENT);
    expect(reason.size() > 0 && reason.size() <= ProdigyIngressValidation::prodigyContainerControlAbsenceReasonMaxBytes,
           "every_absence_has_a_reason_that_fits");
  }
  expect(prodigyContainerControlAbsenceReason(Absence::none, 0).empty(), "a_connection_needs_no_reason");
  (void)::unlink(file.c_str());
  (void)::rmdir(directory.c_str());
}

// The state a Neuron keeps from the frames of one connection.
struct AnnouncedContainer {
  bool healthyReportedSinceStart = false;
  bool resizeDeclarationSeen = false;
  ProdigyWire::ResizeAdoptionDeclaration resizeDeclaration;
  bool recoveryProgressReported = false;
  ProdigyRecoveryProgress recoveryProgress;
  Vector<ProdigyCredentialFailure> credentialFailures;
  bool offersApplicationMetrics = false;
  bool takesPairingHandovers = false;
  String taskResult;
  struct {
    bool runtimeReady = false;
    bool recoveryHeld = false;
    String recoveryHeldReason;
  } plan;
};

// Every frame must pass the check a container's own frames pass.
static std::vector<ContainerTopic> announced(const AnnouncedContainer& container, String *output = nullptr)
{
  String frames = {};
  prodigyAppendContainerControlAnnouncements(container, frames);
  std::vector<ContainerTopic> topics;
  for (uint64_t offset = 0; offset < frames.size();)
  {
    Message *message = reinterpret_cast<Message *>(frames.data() + offset);
    if (frames.size() - offset < Message::headerBytes || message->size < Message::headerBytes ||
        message->size > frames.size() - offset ||
        !ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()))
    {
      expect(false, "announcement_is_a_valid_container_frame");
      return {};
    }
    topics.push_back(ContainerTopic(message->topic));
    offset += message->size;
  }
  if (output) *output = std::move(frames);
  return topics;
}

static void testAnnouncements()
{
  using Topics = std::vector<ContainerTopic>;
  AnnouncedContainer container;
  expect(announced(container).empty(), "a_silent_container_announces_nothing");

  container.recoveryProgressReported = true;
  container.recoveryProgress.phase = RecoveryPhase::seeding;
  container.recoveryProgress.value = 3;
  container.recoveryProgress.total = 9;
  expect(announced(container) == Topics {ContainerTopic::recoveryProgress}, "a_recovering_container_keeps_its_progress");

  container.healthyReportedSinceStart = container.resizeDeclarationSeen = true;
  container.resizeDeclaration.acknowledgesResize = true;
  container.resizeDeclaration.adoptionTimeoutSeconds = 45;
  container.plan.runtimeReady = true;
  container.offersApplicationMetrics = container.takesPairingHandovers = true;
  ProdigyCredentialFailure failure = {};
  failure.kind = ProdigyCredentialKind::api;
  failure.name = text("token");
  failure.generation = 4;
  failure.reason = text("HTTP 401");
  container.credentialFailures.push_back(failure);
  String frames = {};
  expect(announced(container, &frames) == Topics {ContainerTopic::healthy, ContainerTopic::runtimeReady, ContainerTopic::credentialFailing,
                                                  ContainerTopic::applicationMetrics, ContainerTopic::pairingHandover},
         "a_healthy_container_keeps_every_standing_announcement_in_order");
  ProdigyWire::ResizeAdoptionDeclaration declaration = {};
  Message *healthy = reinterpret_cast<Message *>(frames.data());
  expect(frames.size() > 0 &&
             ProdigyWire::deserializeResizeAdoptionDeclaration(healthy->args, uint64_t(healthy->terminal() - healthy->args), declaration) &&
             declaration.acknowledgesResize && declaration.adoptionTimeoutSeconds == 45,
         "a_healthy_container_keeps_its_resize_declaration");

  container.plan.recoveryHeld = true;
  container.plan.recoveryHeldReason = text("operator restore required");
  const Topics held = announced(container);
  expect(held.size() == 6 && held[1] == ContainerTopic::recoveryProgress, "a_hold_follows_healthy_and_is_not_ended_by_it");

  AnnouncedContainer task;
  task.taskResult = text("done");
  expect(announced(task) == Topics {ContainerTopic::taskResult}, "a_task_keeps_the_result_it_reported");
}

static String frame(ContainerTopic topic, const char *payload)
{
  String output = {};
  (void)ProdigyWire::constructPackedFrame(output, topic, text(payload));
  return output;
}

static String joined(std::initializer_list<String> frames)
{
  String output = {};
  for (const String& next : frames) output.append(next);
  return output;
}

// A connection may end anywhere. The next one starts the frame it ended in
// again and carries what was queued behind it.
static void testUndeliveredFrames()
{
  const String first = frame(ContainerTopic::credentialsRefresh, "first"), second = frame(ContainerTopic::subscriptionPairing, "the second one"),
               third = frame(ContainerTopic::none, "");
  const String all = joined({first, second, third});
  bool whole = true;
  for (uint64_t sent = 0; sent <= all.size(); ++sent)
  {
    for (uint64_t step : {uint64_t(1), uint64_t(7), first.size(), all.size()})
    {
      ProdigyContainerControlQueue queue;
      for (uint64_t offset = 0; offset < sent; offset += step) queue.sent(all.data() + offset, std::min(step, sent - offset));
      whole = whole && queue.ended(all.data() + sent, all.size() - sent) && queue.sentPart.empty();
      const uint64_t from = sent < first.size() ? 0 : sent < first.size() + second.size() ? first.size() : sent < all.size() ? first.size() + second.size() : all.size();
      whole = whole && queue.undelivered.equals(all.substr(from, all.size() - from, Copy::yes));
    }
  }
  expect(whole, "an_ended_connection_leaves_whole_frames_from_the_one_it_ended_in");

  ProdigyContainerControlQueue queue;
  expect(queue.ended(first.data(), first.size()) && queue.ended(second.data(), second.size()) &&
             queue.undelivered.equals(joined({first, second})),
         "a_second_ended_connection_adds_to_the_first");
  String large = {};
  String payload = {};
  while (payload.size() < ProdigyContainerControlQueue::maximumUndeliveredBytes / 2) payload.append("0123456789abcdef"_ctv);
  (void)ProdigyWire::constructPackedFrame(large, ContainerTopic::credentialsRefresh, payload);
  expect(queue.ended(large.data(), large.size()) && !queue.ended(large.data(), large.size()) && queue.undelivered.empty(),
         "a_process_that_takes_nothing_is_not_kept_for_without_bound");
}

static void testUndeliveredState()
{
  auto holder = [](uint8_t role, uint64_t generation, bool holds) {
    ProdigySingleHolderNotice notice = {};
    notice.role = role;
    notice.generation = generation;
    notice.isHolder = holds;
    String body = {}, output = {};
    prodigyEncodeSingleHolderNotice(notice, body);
    (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::singleHolder, body);
    return output;
  };
  auto shardGroups = [](uint8_t version, uint8_t groups) {
    String body = {}, output = {};
    body.append(version);
    body.append(groups);
    Message::construct(output, ContainerTopic::statefulShardGroups, body);
    return output;
  };
  auto resize = [](uint64_t deltaID) {
    ProdigyWire::ResourceDelta delta = {};
    delta.deltaID = deltaID;
    delta.nLogicalCores = 2;
    delta.cpuMillis = 2000;
    delta.memoryMB = 512;
    String body = {}, output = {};
    (void)ProdigyWire::serializeResourceDelta(body, delta);
    (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::resourceDelta, body);
    return output;
  };
  const String activation = frame(ContainerTopic::subscriptionPairing, "activate"), handover = frame(ContainerTopic::pairingHandover, "move"),
               credentials = frame(ContainerTopic::credentialsRefresh, "rotated"), revocation = frame(ContainerTopic::subscriptionPairing, "revoke"),
               store = frame(ContainerTopic::statefulStoreSourceCut, "cut"), inputs = frame(ContainerTopic::none, "");
  const ProdigyUndeliveredContainerControl left(joined(
      {inputs, frame(ContainerTopic::stop, ""), activation, holder(1, 4, true), shardGroups(2, 3), frame(ContainerTopic::pong, "12345678"),
       frame(ContainerTopic::wormholesRefresh, "old"), handover, shardGroups(4, 3), frame(ContainerTopic::panel, "request"), credentials,
       resize(7), frame(ContainerTopic::statefulMemberRetired, "asked again"),
       revocation, shardGroups(2, 5), frame(ContainerTopic::applicationMetrics, "request"), holder(1, 5, false),
       frame(ContainerTopic::wormholesRefresh, "new"), resize(8), store}));
  expect(left.changes.equals(joined({inputs, activation, handover, credentials, revocation, store})), "undelivered_changes_keep_their_order");
  expect(left.holders.size() == 2 && left.holders.back().generation == 5 && !left.holders.back().isHolder, "undelivered_holder_status_is_read");
  expect(left.wormholes.equals(frame(ContainerTopic::wormholesRefresh, "new")), "only_the_last_undelivered_wormholes_count");
  expect(left.shardGroups.size() == 2 && left.shardGroups[0].size() == 2 && left.shardGroups[0][0] == 4 && left.shardGroups[1][0] == 2 &&
             left.shardGroups[1][1] == 5,
         "the_last_shard_group_count_and_the_last_withdrawal_both_count");
  expect(left.resize.equals(resize(8)) && left.resizeRequest.deltaID == 8 && left.resizeRequest.memoryMB == 512, "only_the_last_undelivered_resize_counts");
  expect(left.stop, "an_undelivered_stop_is_kept");

  const ProdigyUndeliveredContainerControl nothing {String {}};
  expect(nothing.holders.empty() && nothing.changes.empty() && nothing.wormholes.empty() && nothing.resize.empty() && !nothing.stop,
         "nothing_undelivered_is_nothing_to_send");
}

int main()
{
  testRecords();
  testUndeliveredFrames();
  testUndeliveredState();
  testConnects();
  testAnnouncements();
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
