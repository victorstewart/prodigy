#include <networking/includes.h>
#include <services/debug.h>
#include <services/bitsery.h>
#include <services/crypto.h>
#include <services/filesystem.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/pool.h>
#include <networking/ring.h>
#include <prodigy/neuron/neuron.h>
#include <prodigy/sdk/cpp/opinionated/aegis_stream.h>
#include <prodigy/neuron.hub.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/un.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/wait.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

class TestNeuronHubDispatch final : public NeuronHubDispatch {
public:

  uint32_t cousinSessionCommandCount = 0;
  bool cousinSessionCommandResult = false;
  ProdigyCousinSessionLocalCommand lastCousinSessionCommand = {};

  void beginShutdown(void) override
  {}

  bool cousinSessionCommand(const ProdigyCousinSessionLocalCommand& command) override
  {
    ++cousinSessionCommandCount;
    lastCousinSessionCommand = command;
    return cousinSessionCommandResult;
  }
};

class NeuronHubReconnectTimeout final : public TimeoutDispatcher {
public:

  void dispatchTimeout(TimeoutPacket *) override
  {
    Ring::exit = true;
  }
};

static bool neuronHubReplayContainsReadyTopics(const uint8_t *bytes, size_t size)
{
  bool healthy = false;
  bool runtimeReady = false;
  size_t offset = 0;
  while (offset + Message::headerBytes <= size)
  {
    Message frame = {};
    std::memcpy(&frame, bytes + offset, Message::headerBytes);
    if (frame.size < Message::headerBytes || (frame.size & 15) != 0 || frame.size > size - offset)
    {
      return false;
    }

    healthy |= ContainerTopic(frame.topic) == ContainerTopic::healthy;
    runtimeReady |= ContainerTopic(frame.topic) == ContainerTopic::runtimeReady;
    offset += frame.size;
  }

  return offset == size && healthy && runtimeReady;
}

class TestNeuronControlRuntime final : public Neuron {
public:

  uint32_t rawPollCompletions = 0;
  uint32_t closeCompletions = 0;
  uint32_t stopAfterCloseCompletions = 0;

  void closeHandler(void *socket) override
  {
    Neuron::closeHandler(socket);
    closeCompletions += 1;
    if (stopAfterCloseCompletions != 0 && closeCompletions >= stopAfterCloseCompletions)
    {
      Ring::exit = true;
    }
  }

  void rawFDPollHandler(void *owner, uint64_t generation, uint64_t ticket, int result) override
  {
    Neuron::rawFDPollHandler(owner, generation, ticket, result);
    rawPollCompletions += 1;
    Ring::exit = true;
  }

  void pushContainer(Container *container) override
  {
    (void)container;
  }

  void popContainer(Container *container) override
  {
    (void)container;
  }

  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    (void)coro;
    (void)deploymentID;
  }

  bool ensureHostNetworkingReady(String *failureReport = nullptr) override
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    return true;
  }

  void testRetireBrainControlStream(NeuronBrainControlStream *stream)
  {
    retireBrainControlStream(stream, "unit-test");
  }

  bool testHasClosingBrainControl(NeuronBrainControlStream *stream) const
  {
    return closingBrainControls.contains(stream);
  }

  bool testRawStreamIsActive(Container *container) const
  {
    return rawStreamIsActive(container);
  }

  void testCloseHandler(void *socket)
  {
    closeHandler(socket);
  }

  void testRecvHandler(void *socket, int result)
  {
    recvHandler(socket, result);
  }

  void testConnectHandler(void *socket, int result)
  {
    connectHandler(socket, result);
  }

  bool testRetireContainerControlBeforeRestart(Container *container)
  {
    return retireContainerControlBeforeRestart(container);
  }
};

class ScopedRing final {
public:

  bool created = false;

  ScopedRing()
  {
    if (Ring::getRingFD() <= 0)
    {
      Ring::createRing(8, 8, 32, 32, -1, -1, 0);
      created = true;
    }
  }

  ~ScopedRing()
  {
    if (created)
    {
      Ring::shutdownForExec();
    }
  }
};

static void testNeuronHubCanQueueToNeuron(TestSuite& suite)
{
  suite.expect(prodigyNeuronHubCanQueueToNeuron(false, true, 7), "neuron_hub_can_queue_when_fixed_file_is_live");
  suite.expect(prodigyNeuronHubCanQueueToNeuron(true, true, 7) == false, "neuron_hub_rejects_closing_stream");
  suite.expect(prodigyNeuronHubCanQueueToNeuron(false, false, 7) == false, "neuron_hub_rejects_non_fixed_stream");
  suite.expect(prodigyNeuronHubCanQueueToNeuron(false, true, -1) == false, "neuron_hub_rejects_missing_fixed_slot");
}

static void testNeuronHubCousinSessionAckGeneration(TestSuite& suite)
{
  ProdigyCousinSessionLocalAck acknowledgement = {};
  acknowledgement.sessionUUID = 0x71;
  acknowledgement.leaseGeneration = 4;
  acknowledgement.kind = ProdigyCousinSessionLocalKind::renew;
  acknowledgement.success = true;
  String encoded = {};
  ProdigyCousinSessionLocalAck decoded = {};
  suite.expect(BitseryEngine::serialize(encoded, acknowledgement) &&
                   BitseryEngine::deserializeSafe(encoded, decoded) &&
                   prodigyCousinSessionLocalAckValid(decoded) && decoded.leaseGeneration == 4,
               "neuron_hub_cousin_session_ack_preserves_lease_generation");
  decoded.leaseGeneration = 0;
  suite.expect(!prodigyCousinSessionLocalAckValid(decoded),
               "neuron_hub_cousin_session_ack_rejects_missing_lease_generation");
}

static ProdigyCousinSessionLocalCommand validNeuronHubCousinSessionCommand()
{
  ProdigyCousinCounterpart destination = {};
  auto& permission = destination.permission;
  permission.permissionUUID = 0x7e01;
  permission.pairUUID = 0x100;
  permission.logicalWorkloadUUID = 0x7e02;
  permission.logicalServiceUUID = 0x7e03;
  permission.localClusterUUID = 0x300;
  permission.peerClusterUUID = 0x200;
  permission.localHalf = CousinRouteHalf::destination;
  permission.localApplicationID = 7;
  permission.peerApplicationID = 19;
  permission.localCousinServicePrefix = MeshServices::generateStatefulService(7, 3);
  permission.peerCousinServicePrefix = MeshServices::generateStatefulService(19, 3);
  permission.slots.insert(3);
  permission.localDeploymentID = uint64_t(permission.localApplicationID) << 48 | 1;
  for (uint32_t index = 0; index < 64; ++index)
  {
    permission.canonicalPlanSHA256.append('a');
    permission.artifactSHA256.append('b');
  }
  permission.artifactBytes = 1;
  permission.generation = 1;
  permission.acceptedAuthorityGeneration = 11;
  permission.state = ProdigyLocalCousinServicePermissionState::active;

  destination.containerUUID = 0x7e04;
  destination.nodeUUID = 0x222;
  destination.containerID = 9;
  destination.shardGroups = 2;
  destination.shardGroup = statefulServiceGroupOwnerForSlot(3, destination.shardGroups);
  destination.service = MeshServices::constrainPrefixToGroup(permission.localCousinServicePrefix,
                                                              destination.shardGroup);
  destination.servicePort = 9443;
  destination.ownedSlots.insert(3);
  destination.routablePrefixUUID = 0x7e05;
  destination.publicAddress = IPAddress("fd00:ffff:1234::7", true);
  destination.publicTCPPort = 8443;
  for (uint32_t index = 0; index < 64; ++index) destination.wormholeRevision.append('c');

  ProdigyCousinSessionLocalCommand command = {};
  auto& session = command.session;
  session.sessionUUID = 0x7f01;
  session.requestUUID = 0x7f02;
  session.rootGeneration = 7;
  session.keyEpoch = 9;
  session.slot = 3;
  session.destination = destination;
  session.sourcePermission = destination.permission;
  session.sourcePermission.permissionUUID = 0x7f03;
  session.sourcePermission.localHalf = CousinRouteHalf::source;
  std::swap(session.sourcePermission.localClusterUUID, session.sourcePermission.peerClusterUUID);
  std::swap(session.sourcePermission.localApplicationID, session.sourcePermission.peerApplicationID);
  std::swap(session.sourcePermission.localCousinServicePrefix, session.sourcePermission.peerCousinServicePrefix);
  session.sourcePermission.localDeploymentID = uint64_t(session.sourcePermission.localApplicationID) << 48 | 1;
  session.sourceContainerUUID = 0x7f04;
  session.sourceNodeUUID = 0x111;
  session.sourceContainerID = 0x01020304;
  session.sourceShardGroups = 2;
  session.sourceShardGroup = statefulServiceGroupOwnerForSlot(session.slot, session.sourceShardGroups);
  session.sourceService = MeshServices::constrainPrefixToGroup(session.sourcePermission.localCousinServicePrefix,
                                                                 session.sourceShardGroup);
  session.sourceBindingNonce = 1;
  session.sourceAddress = IPAddress("fd00:ffff:1234::1", true);
  session.sourceTCPPort = 40001;

  CousinRouteRecord route = {};
  route.routeUUID = 0x7f10; route.operationUUID = 0x7f11;
  route.pairUUID = session.sourcePermission.pairUUID;
  route.logicalWorkloadUUID = session.sourcePermission.logicalWorkloadUUID;
  route.logicalServiceUUID = session.sourcePermission.logicalServiceUUID;
  route.sourceClusterUUID = session.sourcePermission.localClusterUUID;
  route.sourceApplicationID = session.sourcePermission.localApplicationID;
  route.sourceCousinServicePrefix = session.sourcePermission.localCousinServicePrefix;
  route.destinationClusterUUID = session.destination.permission.localClusterUUID;
  route.destinationApplicationID = session.destination.permission.localApplicationID;
  route.destinationCousinServicePrefix = session.destination.permission.localCousinServicePrefix;
  route.slots.insert(session.slot); route.destinationRoutablePrefixUUID = session.destination.routablePrefixUUID;
  route.destinationPublicAddress = session.destination.publicAddress; route.destinationTCPPort = session.destination.publicTCPPort;
  route.sourcePermissionUUID = session.sourcePermission.permissionUUID;
  route.destinationPermissionUUID = session.destination.permission.permissionUUID;
  route.transportProtocol = IPPROTO_TCP; route.destinationCIDR = 64; route.pathMTU = 1280;
  route.generation = 1; route.issuedAtMs = 1; route.expiresAtMs = 60000;
  route.keyEpoch = session.keyEpoch; route.rootGeneration = session.rootGeneration;
  if (!prodigyCousinSessionRouteBindingForRoute(route, session.route)) session.protocolVersion = 0;

  command.requestUUID = session.requestUUID;
  command.localHalf = CousinRouteHalf::destination;
  command.kind = ProdigyCousinSessionLocalKind::install;
  command.validForMs = ProdigyCousinSessionLeaseMs;
  command.psk[0] = 1;
  (void)prodigyCousinSessionDigest(session, command.canonicalContext);
  return command;
}

static bool decodeNeuronHubCousinSessionFrame(const String& bytes, ContainerTopic expectedTopic, String& payload)
{
  if (bytes.size() < Message::headerBytes) return false;
  Message *frame = reinterpret_cast<Message *>(const_cast<uint8_t *>(bytes.data()));
  if (frame->size != bytes.size() || ContainerTopic(frame->topic) != expectedTopic ||
      !ProdigyIngressValidation::validateContainerPayloadForNeuron(frame->topic, frame->args, frame->terminal())) return false;
  uint8_t *args = frame->args;
  Message::extractToStringView(args, payload);
  return args == frame->terminal();
}

static bool neuronHubFramePaddingIsZero(const String& bytes)
{
  if (bytes.size() < Message::headerBytes) return false;
  Message *frame = reinterpret_cast<Message *>(const_cast<uint8_t *>(bytes.data()));
  for (const uint8_t *cursor = frame->terminal(); cursor != reinterpret_cast<const uint8_t *>(frame) + frame->size; ++cursor)
    if (*cursor != 0) return false;
  return true;
}

static void testNeuronHubCousinSessionMessageFrames(TestSuite& suite)
{
  int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  suite.expect(listener >= 0, "neuron_hub_cousin_session_frame_creates_listener");
  if (listener < 0) return;

  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  char name[96] = {};
  const int nameLength = snprintf(name, sizeof(name), "prodigy-neuron-hub-frame-%d", int(getpid()));
  const bool nameFits = nameLength > 0 && size_t(nameLength) + 1 < sizeof(address.sun_path);
  suite.expect(nameFits, "neuron_hub_cousin_session_frame_listener_name_fits");
  if (!nameFits)
  {
    ::close(listener);
    return;
  }
  address.sun_path[0] = '\0';
  std::memcpy(address.sun_path + 1, name, size_t(nameLength));
  const socklen_t addressLength = socklen_t(offsetof(sockaddr_un, sun_path) + 1 + nameLength);
  const bool listening = ::bind(listener, reinterpret_cast<sockaddr *>(&address), addressLength) == 0 &&
      ::listen(listener, 1) == 0;
  suite.expect(listening, "neuron_hub_cousin_session_frame_binds_listener");
  if (!listening)
  {
    ::close(listener);
    return;
  }

  char listenerText[32] = {};
  snprintf(listenerText, sizeof(listenerText), "%d", listener);
  const char *existingListenerText = getenv("PRODIGY_NEURON_LISTENER_FD");
  const bool hadListenerText = existingListenerText != nullptr;
  const std::string savedListenerText = existingListenerText ? existingListenerText : "";
  setenv("PRODIGY_NEURON_LISTENER_FD", listenerText, 1);
  {
    TestNeuronHubDispatch dispatch = {};
    NeuronHub hub(&dispatch);

    ProdigyCousinSessionRequest request = {};
    request.requestUUID = 0x501;
    request.permissionUUID = 0x502;
    request.bindingNonce = 0x503;
    request.slot = 3;
    ProdigyCousinSessionRequest decodedRequest = {};
    String payload = {};
    const bool queuedRequest = hub.requestCousinSession(request);
    const bool decodedRequestFrame = decodeNeuronHubCousinSessionFrame(
        hub.neuron.wBuffer, ContainerTopic::cousinSessionRequest, payload) &&
        BitseryEngine::deserializeSafe(payload, decodedRequest);
    suite.expect(queuedRequest && decodedRequestFrame && prodigyCousinSessionRequestValid(decodedRequest) &&
                     decodedRequest.requestUUID == request.requestUUID && decodedRequest.permissionUUID == request.permissionUUID &&
                     decodedRequest.bindingNonce == request.bindingNonce && decodedRequest.slot == request.slot &&
                     neuronHubFramePaddingIsZero(hub.neuron.wBuffer),
                 "neuron_hub_cousin_session_request_uses_bounded_message_payload");

    hub.neuron.wBuffer.clear();
    ProdigyCousinSessionLocalAck decodedClose = {};
    payload.clear();
    const bool queuedClose = hub.closeCousinSession(0x504, 4);
    const bool decodedCloseFrame = decodeNeuronHubCousinSessionFrame(
        hub.neuron.wBuffer, ContainerTopic::cousinSessionAck, payload) &&
        BitseryEngine::deserializeSafe(payload, decodedClose);
    suite.expect(queuedClose && decodedCloseFrame && prodigyCousinSessionLocalAckValid(decodedClose) &&
                     decodedClose.sessionUUID == 0x504 && decodedClose.leaseGeneration == 4 &&
                     decodedClose.kind == ProdigyCousinSessionLocalKind::revoke && decodedClose.success &&
                     neuronHubFramePaddingIsZero(hub.neuron.wBuffer),
                 "neuron_hub_cousin_session_close_uses_bounded_message_payload");

    hub.neuron.wBuffer.clear();
    auto command = validNeuronHubCousinSessionCommand();
    String commandPayload = {};
    String commandFrame = {};
    dispatch.cousinSessionCommandResult = true;
    const bool encodedCommand = BitseryEngine::serialize(commandPayload, command);
    if (encodedCommand) {
      Message::construct(commandFrame, ContainerTopic::cousinSessionCommand, commandPayload);
      hub.neuronHandler(reinterpret_cast<Message *>(commandFrame.data()));
    }
    ProdigyCousinSessionLocalAck decodedApplied = {};
    payload.clear();
    const bool decodedAppliedFrame = decodeNeuronHubCousinSessionFrame(
        hub.neuron.wBuffer, ContainerTopic::cousinSessionAck, payload) &&
        BitseryEngine::deserializeSafe(payload, decodedApplied);
    suite.expect(encodedCommand && prodigyCousinSessionLocalCommandValid(command) &&
                     dispatch.cousinSessionCommandCount == 1 && decodedAppliedFrame &&
                     prodigyCousinSessionLocalAckValid(decodedApplied) && decodedApplied.sessionUUID == command.session.sessionUUID &&
                     decodedApplied.leaseGeneration == command.leaseGeneration && decodedApplied.kind == command.kind &&
                     decodedApplied.success && neuronHubFramePaddingIsZero(hub.neuron.wBuffer),
                 "neuron_hub_applied_cousin_command_ack_uses_bounded_message_payload");
  }
  if (hadListenerText) setenv("PRODIGY_NEURON_LISTENER_FD", savedListenerText.c_str(), 1);
  else unsetenv("PRODIGY_NEURON_LISTENER_FD");
  ::close(listener);
}

static void testNeuronHubFlushesBufferedFramesWhenNeuronBecomesSendable(TestSuite& suite)
{
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, false, 1),
      "neuron_hub_flushes_buffered_frame_once_sendable");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, false, 128),
      "neuron_hub_flushes_multiple_buffered_bytes_once_sendable");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(false, false, 128) == false,
      "neuron_hub_does_not_flush_before_stream_is_sendable");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, true, 128) == false,
      "neuron_hub_does_not_double_queue_while_send_is_pending");
  suite.expect(
      prodigyNeuronHubShouldFlushBufferedNeuronFrames(true, false, 0) == false,
      "neuron_hub_does_not_flush_empty_buffer");
}

static void testNeuronHubAcceptedReconnectReplaysLatchedReadiness(TestSuite& suite)
{
  int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  suite.expect(listener >= 0, "neuron_hub_accepted_reconnect_creates_listener");
  if (listener < 0)
  {
    return;
  }

  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  char name[96] = {};
  const int nameLength = snprintf(name, sizeof(name), "prodigy-neuron-hub-unit-%d", int(getpid()));
  suite.expect(nameLength > 0 && size_t(nameLength) + 1 < sizeof(address.sun_path), "neuron_hub_accepted_reconnect_abstract_name_fits");
  if (nameLength <= 0 || size_t(nameLength) + 1 >= sizeof(address.sun_path))
  {
    ::close(listener);
    return;
  }
  address.sun_path[0] = '\0';
  std::memcpy(address.sun_path + 1, name, size_t(nameLength));
  const socklen_t addressLength = socklen_t(offsetof(sockaddr_un, sun_path) + 1 + nameLength);
  const bool listening = ::bind(listener, reinterpret_cast<sockaddr *>(&address), addressLength) == 0 && ::listen(listener, 1) == 0;
  suite.expect(listening, "neuron_hub_accepted_reconnect_binds_listener");
  if (listening == false)
  {
    ::close(listener);
    return;
  }

  char listenerText[32] = {};
  snprintf(listenerText, sizeof(listenerText), "%d", listener);
  const char *existingListenerText = getenv("PRODIGY_NEURON_LISTENER_FD");
  const bool hadListenerText = existingListenerText != nullptr;
  const std::string savedListenerText = existingListenerText ? existingListenerText : "";
  setenv("PRODIGY_NEURON_LISTENER_FD", listenerText, 1);

  RingDispatcher *savedDispatcher = RingDispatcher::dispatcher;
  RingInterface *savedInterfacer = Ring::interfacer;
  RingLifecycle *savedLifecycler = Ring::lifecycler;
  const bool savedExit = Ring::exit;
  const bool savedShuttingDown = Ring::shuttingDown;
  {
    RingDispatcher dispatcher(false);
    RingDispatcher::dispatcher = &dispatcher;
    Ring::interfacer = &dispatcher;
    Ring::lifecycler = &dispatcher;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(64, 64, 8, 4, -1, -1, 8);

    TestNeuronHubDispatch dispatch = {};
    NeuronHub hub(&dispatch);
    hub.afterRing();
    hub.signalReady();
    hub.signalRuntimeReady();
    hub.neuron.wBuffer.clear();

    // Reject is a native callback only: it has no installed session, so it
    // must never manufacture the normal application-to-Brain acknowledgement.
    ProdigyCousinSessionLocalCommand reject = {};
    reject.kind = ProdigyCousinSessionLocalKind::reject;
    reject.requestUUID = 0x77;
    reject.failure.assign("destination unavailable"_ctv);
    String rejectPayload = {};
    String rejectFrame = {};
    const bool rejectEncoded = BitseryEngine::serialize(rejectPayload, reject);
    if (rejectEncoded) {
      Message::construct(rejectFrame, ContainerTopic::cousinSessionCommand, rejectPayload);
      hub.neuronHandler(reinterpret_cast<Message *>(rejectFrame.data()));
    }
    suite.expect(rejectEncoded && dispatch.cousinSessionCommandCount == 1 &&
                     dispatch.lastCousinSessionCommand.kind == ProdigyCousinSessionLocalKind::reject,
                 "neuron_hub_delivers_native_cousin_session_reject");
    suite.expect(hub.neuron.wBuffer.empty(), "neuron_hub_reject_has_no_cousin_session_ack");

    ProdigyCousinSessionLocalCommand malformedReject = reject;
    malformedReject.failure.clear();
    String malformedPayload = {};
    String malformedFrame = {};
    const bool malformedEncoded = BitseryEngine::serialize(malformedPayload, malformedReject);
    if (malformedEncoded) {
      Message::construct(malformedFrame, ContainerTopic::cousinSessionCommand, malformedPayload);
      hub.neuronHandler(reinterpret_cast<Message *>(malformedFrame.data()));
    }
    suite.expect(malformedEncoded && dispatch.cousinSessionCommandCount == 1,
                 "neuron_hub_reject_requires_valid_command_before_callback");

    int client = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const bool connected = client >= 0 &&
        ::connect(client, reinterpret_cast<sockaddr *>(&address), addressLength) == 0;
    suite.expect(connected, "neuron_hub_accepted_reconnect_connects_new_control_stream");
    if (connected)
    {
      NeuronHubReconnectTimeout timeout;
      TimeoutPacket deadline = {};
      deadline.dispatcher = &timeout;
      deadline.setTimeoutMs(500);
      Ring::queueTimeout(&deadline);
      Ring::start();

      uint8_t replay[256] = {};
      size_t replaySize = 0;
      while (replaySize < sizeof(replay))
      {
        const ssize_t received = ::recv(client, replay + replaySize, sizeof(replay) - replaySize, MSG_DONTWAIT);
        if (received <= 0)
        {
          break;
        }
        replaySize += size_t(received);
      }
      suite.expect(neuronHubReplayContainsReadyTopics(replay, replaySize),
                   "neuron_hub_accepted_reconnect_replays_latched_healthy_and_runtime_ready");
      ::close(client);
    }
    else if (client >= 0)
    {
      ::close(client);
    }

    Ring::shutdownForExec();
  }

  RingDispatcher::dispatcher = savedDispatcher;
  Ring::interfacer = savedInterfacer;
  Ring::lifecycler = savedLifecycler;
  Ring::exit = savedExit;
  Ring::shuttingDown = savedShuttingDown;
  if (hadListenerText)
  {
    setenv("PRODIGY_NEURON_LISTENER_FD", savedListenerText.c_str(), 1);
  }
  else
  {
    unsetenv("PRODIGY_NEURON_LISTENER_FD");
  }
}

static void testNeuronHubRetainsBuffersUntilCloseRetirement(TestSuite& suite)
{
  int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  char path[] = "/tmp/prodigy-neuron-hub-retirement-XXXXXX";
  int pathFD = ::mkstemp(path);
  if (pathFD >= 0)
  {
    ::close(pathFD);
    ::unlink(path);
  }
  strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
  const bool listenerReady = listener >= 0 &&
      ::bind(listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 4) == 0;
  suite.expect(listenerReady, "neuron_hub_retirement_creates_listener");
  if (listenerReady == false)
  {
    if (listener >= 0)
    {
      ::close(listener);
    }
    ::unlink(path);
    return;
  }

  String listenerText = {};
  listenerText.assignItoa(listener);
  ::setenv("PRODIGY_NEURON_LISTENER_FD", listenerText.c_str(), 1);

  TestNeuronHubDispatch dispatch = {};
  NeuronHub hub(&dispatch);
  int sockets[2] = {-1, -1};
  suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "neuron_hub_retirement_creates_control_pair");
  if (sockets[0] >= 0)
  {
    hub.neuron.setUnixPairHalf(sockets[0]);
    Ring::installFDIntoFixedFileSlot(&hub.neuron);
    hub.neuron.rBuffer.reserve(64);
    hub.neuron.wBuffer.append("pending", 7);
    Ring::queueRecv(&hub.neuron);
    Ring::queueSend(&hub.neuron);
    const uint64_t activeGeneration = hub.neuron.ioGeneration;
    const uint64_t receiveCapacity = hub.neuron.rBuffer.remainingCapacity();

    hub.socketFailed(&hub.neuron);

    suite.expect(Ring::socketIsClosing(&hub.neuron), "neuron_hub_retirement_queues_identity_close");
    suite.expect(hub.neuron.ioGeneration == activeGeneration + 1, "neuron_hub_retirement_does_not_reset_before_close");
    suite.expect(hub.neuron.wBuffer.outstandingBytes() == 7, "neuron_hub_retirement_preserves_send_storage_until_cqe");
    suite.expect(hub.neuron.rBuffer.remainingCapacity() == receiveCapacity, "neuron_hub_retirement_preserves_recv_storage_until_cqe");
  }

  if (sockets[1] >= 0)
  {
    ::close(sockets[1]);
  }
  ::unsetenv("PRODIGY_NEURON_LISTENER_FD");
  ::unlink(path);
  ::close(listener);
}

static void testNeuronResourceObservationReply(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &runtime;

  NeuronBrainControlStream control = {};
  control.connected = true;
  control.isFixedFile = true;
  control.fslot = 0;
  control.pendingSend = true; // Capture frames without scheduling host I/O.
  runtime.brain = &control;

  Container container = {};
  container.plan.uuid = 0x7a590001;
  container.plan.config.nLogicalCores = 1;
  container.plan.config.memoryMB = 512;
  container.plan.config.storageMB = 0;
  runtime.containers.insert_or_assign(container.plan.uuid, &container);

  auto sendCommand = [&](uint8_t observationVersion) -> void {
    String command = {};
    if (observationVersion == 0)
      Message::construct(command, NeuronTopic::adjustContainerResources, container.plan.uuid,
                         uint16_t(1), uint32_t(512), uint32_t(0), false, uint32_t(0));
    else
      Message::construct(command, NeuronTopic::adjustContainerResources, container.plan.uuid,
                         uint16_t(1), uint32_t(512), uint32_t(0), false, uint32_t(0),
                         observationVersion);
    runtime.neuronHandler(reinterpret_cast<Message *>(command.data()));
  };
  auto replies = [&]() -> uint32_t {
    uint32_t count = 0;
    size_t offset = 0;
    while (offset + Message::headerBytes <= control.wBuffer.size())
    {
      Message *message = reinterpret_cast<Message *>(control.wBuffer.data() + offset);
      if (message->size < Message::headerBytes || message->size > control.wBuffer.size() - offset)
        return UINT32_MAX;
      count += NeuronTopic(message->topic) == NeuronTopic::adjustContainerResources;
      offset += message->size;
    }
    return offset == control.wBuffer.size() ? count : UINT32_MAX;
  };

  sendCommand(0);
  suite.expect(control.wBuffer.empty() && container.plan.config.storageMB == 0,
               "neuron_resource_legacy_zero_storage_failure_has_no_reply_or_runtime_effect");

  sendCommand(1);
  bool replyValid = replies() == 1;
  if (replyValid)
  {
    Message *message = reinterpret_cast<Message *>(control.wBuffer.data());
    replyValid &= ProdigyIngressValidation::validateNeuronPayloadForBrain(
        message->topic, message->args, message->terminal());
    uint8_t *args = message->args;
    uint8_t version = 0, success = 1;
    uint128_t uuid = 0;
    uint16_t cores = 0;
    uint32_t memoryMB = 0, storageMB = UINT32_MAX;
    Message::extractArg<ArgumentNature::fixed>(args, version);
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    Message::extractArg<ArgumentNature::fixed>(args, cores);
    Message::extractArg<ArgumentNature::fixed>(args, memoryMB);
    Message::extractArg<ArgumentNature::fixed>(args, storageMB);
    Message::extractArg<ArgumentNature::fixed>(args, success);
    replyValid &= args == message->terminal() && version == 1 && uuid == container.plan.uuid &&
                  cores == uint16_t(applicationSharedCPUCoreHint(container.plan.config)) &&
                  memoryMB == 512 && storageMB == 0 && success == 0;
  }
  suite.expect(replyValid && container.wBuffer.empty(),
               "neuron_resource_observation_reply_reports_failed_zero_storage_without_container_effect");

  control.wBuffer.clear();
  sendCommand(2);
  suite.expect(control.wBuffer.empty() && container.plan.config.storageMB == 0,
               "neuron_resource_unknown_observation_flag_has_no_action_or_reply");

  // Neither stack fixture is owned by Neuron after this point.
  runtime.containers.erase(container.plan.uuid);
  runtime.brain = nullptr;
  thisNeuron = previousNeuron;
}

static void testNeuronRetiredBrainCloseDoesNotDeleteReplacement(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};

  NeuronBrainControlStream *retired = new NeuronBrainControlStream();
  retired->connected = false;
  retired->isFixedFile = true;
  retired->fslot = -1;
  retired->pendingRecv = true;
  runtime.brain = retired;

  runtime.testRetireBrainControlStream(retired);
  suite.expect(runtime.brain == nullptr, "neuron_control_retires_replaced_brain_stream");
  suite.expect(runtime.testHasClosingBrainControl(retired), "neuron_control_tracks_retired_brain_stream_until_close");

  NeuronBrainControlStream *replacement = new NeuronBrainControlStream();
  replacement->connected = true;
  runtime.brain = replacement;

  runtime.testCloseHandler(retired);
  suite.expect(runtime.brain == replacement, "neuron_control_retired_close_does_not_delete_replacement");
  suite.expect(runtime.testHasClosingBrainControl(retired) == false, "neuron_control_drops_retired_stream_after_close");

  replacement->isFixedFile = false;
  replacement->fd = -1;
  replacement->fslot = -1;
  runtime.testCloseHandler(replacement);
  suite.expect(runtime.brain == nullptr, "neuron_control_current_close_still_clears_current_stream");
}

static void testNeuronActiveBrainCloseRetainsPendingStreamUntilRecvDrain(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};

  NeuronBrainControlStream *active = new NeuronBrainControlStream();
  active->connected = true;
  active->pendingRecv = true;
  runtime.brain = active;

  runtime.testCloseHandler(active);
  suite.expect(runtime.brain == nullptr, "neuron_control_active_close_clears_current_stream");
  bool retained = runtime.testHasClosingBrainControl(active);
  suite.expect(retained, "neuron_control_active_close_retains_pending_stream");

  NeuronBrainControlStream *replacement = new NeuronBrainControlStream();
  replacement->connected = true;
  runtime.brain = replacement;

  if (retained)
  {
    runtime.testRecvHandler(active, -ECONNRESET);
    suite.expect(runtime.brain == replacement, "neuron_control_stale_recv_does_not_close_replacement");
    suite.expect(runtime.testHasClosingBrainControl(active) == false, "neuron_control_stale_recv_releases_retained_stream");
  }

  replacement->isFixedFile = false;
  replacement->fd = -1;
  replacement->fslot = -1;
  runtime.testCloseHandler(replacement);
  suite.expect(runtime.brain == nullptr, "neuron_control_replacement_close_clears_current_stream");
}

static void testContainerRestartWaitsForControlRetirement(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  Container container = {};
  int sockets[2] = {-1, -1};

  suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "container_restart_retirement_creates_socket_pair");
  if (sockets[0] < 0)
  {
    return;
  }

  container.setUnixPairHalf(sockets[0]);
  Ring::installFDIntoFixedFileSlot(&container);
  container.rBuffer.reserve(64);
  container.wBuffer.append("pending", 7);
  Ring::queueRecv(&container);
  Ring::queueSend(&container);

  suite.expect(runtime.testRetireContainerControlBeforeRestart(&container), "container_restart_retirement_defers_live_control_stream");
  suite.expect(container.restartAfterClose, "container_restart_retirement_records_deferred_restart");
  suite.expect(Ring::socketIsClosing(&container), "container_restart_retirement_queues_identity_close");
  suite.expect(container.wBuffer.outstandingBytes() == 7, "container_restart_retirement_preserves_send_storage_until_cqe");
  suite.expect(container.rBuffer.remainingCapacity() == 64, "container_restart_retirement_preserves_recv_storage_until_cqe");

  ::close(sockets[1]);
}

static void testContainerUnixSocketRecreate(TestSuite& suite)
{
  Container container = {};
  suite.expect(container.fd == -1,
               "container_default_does_not_eagerly_allocate_control_socket");

  container.setSocketPath("/tmp/prodigy-neuron-hub-unit.sock");
  container.recreateSocket();
  int actualDomain = AF_UNSPEC;
  int actualType = 0;
  socklen_t actualDomainLength = sizeof(actualDomain);
  socklen_t actualTypeLength = sizeof(actualType);
  const bool validUnixStream = container.fd >= 0 &&
                               ::getsockopt(container.fd, SOL_SOCKET, SO_DOMAIN, &actualDomain, &actualDomainLength) == 0 &&
                               actualDomainLength == sizeof(actualDomain) && actualDomain == AF_UNIX &&
                               ::getsockopt(container.fd, SOL_SOCKET, SO_TYPE, &actualType, &actualTypeLength) == 0 &&
                               actualTypeLength == sizeof(actualType) && actualType == SOCK_STREAM;
  suite.expect(validUnixStream,
               "container_recreate_socket_opens_unix_stream_after_control_close");
  if (container.fd >= 0)
  {
    ::close(container.fd);
    container.fd = -1;
  }
}

static void testContainerControlExecQuiesce(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  NeuronBase *previousNeuron = thisNeuron;
  RingInterface *previousInterfacer = Ring::interfacer;
  thisNeuron = &runtime;
  Ring::interfacer = &runtime;

  int socketPair[2] = {-1, -1};
  suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, socketPair) == 0,
               "container_control_exec_quiesce_creates_socketpair");
  if (socketPair[0] < 0)
  {
    Ring::interfacer = previousInterfacer;
    thisNeuron = previousNeuron;
    return;
  }

  Container retained = {};
  retained.plan.uuid = 993;
  retained.pid = ::getpid();
  retained.neuronListenerPath.assign("/tmp/prodigy-neuron-control-reconnect-unit"_ctv);
  runtime.containers.insert_or_assign(retained.plan.uuid, &retained);

  // An ordinary live close still recreates and queues the addressful control
  // stream. Bundle exec must suppress only this rearm, not normal recovery.
  runtime.testCloseHandler(&retained);
  suite.expect(runtime.testRawStreamIsActive(&retained) && retained.pendingConnectUserData != 0,
               "container_control_exec_quiesce_normal_close_rearms_connect");
  runtime.closeCompletions = 0;

  Container draining = {};
  draining.plan.uuid = 994;
  draining.pid = ::getpid();
  draining.fd = socketPair[0];
  Ring::installFDIntoFixedFileSlot(&draining);
  runtime.containers.insert_or_assign(draining.plan.uuid, &draining);
  Ring::queueRecv(&draining);
  suite.expect(runtime.testRawStreamIsActive(&draining) && draining.pendingRecv,
               "container_control_exec_quiesce_arms_real_control_recv");

  NeuronBase *bundleExecNeuron = &runtime;
  suite.expect(bundleExecNeuron->quiesceContainerControlSocketsForBundleExec() == false,
               "container_control_exec_quiesce_base_dispatch_starts_latch_and_waits_for_close_cqe");
  const int closingFD = retained.fd;
  const uint64_t closingConnectUserData = retained.pendingConnectUserData;
  const bool closing = Ring::socketIsClosing(&retained);
  runtime.testConnectHandler(&retained, -ECONNREFUSED);
  suite.expect(closing && Ring::socketIsClosing(&retained) && retained.fd == closingFD &&
                   retained.pendingConnectUserData == closingConnectUserData,
               "container_control_exec_quiesce_blocks_connect_failure_rearm_after_close_queued");

  suite.expect(runtime.quiesceContainerControlSocketsForBundleExec() == false,
               "container_control_exec_quiesce_waits_for_control_close_cqe");
  suite.expect(Ring::socketIsClosing(&retained) && Ring::socketIsClosing(&draining) &&
                   runtime.containers.find(retained.plan.uuid) != runtime.containers.end() &&
                   runtime.containers.find(draining.plan.uuid) != runtime.containers.end() &&
                   retained.pid == ::getpid() && draining.pid == ::getpid(),
               "container_control_exec_quiesce_preserves_live_container_owner");

  runtime.stopAfterCloseCompletions = 2;
  Ring::exit = false;
  Ring::start();
  Ring::exit = false;
  suite.expect(runtime.closeCompletions == 2 && runtime.testRawStreamIsActive(&retained) == false &&
                   runtime.testRawStreamIsActive(&draining) == false && retained.pendingConnectUserData == 0 &&
                   draining.pendingRecv == false,
               "container_control_exec_quiesce_drains_cancelled_control_operations");
  suite.expect(runtime.quiesceContainerControlSocketsForBundleExec() &&
                   runtime.containers.find(retained.plan.uuid) != runtime.containers.end() &&
                   runtime.containers.find(draining.plan.uuid) != runtime.containers.end() &&
                   retained.pid == ::getpid() && draining.pid == ::getpid(),
               "container_control_exec_quiesce_finishes_without_reopening_or_destroying");

  Container pendingDestroy = {};
  pendingDestroy.plan.uuid = 995;
  pendingDestroy.pendingDestroy = true;
  pendingDestroy.waitidPending = true;
  runtime.containers.insert_or_assign(pendingDestroy.plan.uuid, &pendingDestroy);
  runtime.testCloseHandler(&pendingDestroy);
  suite.expect(pendingDestroy.destroyCloseCompleted &&
                   runtime.containers.find(pendingDestroy.plan.uuid) != runtime.containers.end(),
               "container_control_exec_quiesce_preserves_pending_destroy_close_ack");

  runtime.testCloseHandler(&retained);
  suite.expect(runtime.testRawStreamIsActive(&retained) == false,
               "container_control_exec_quiesce_blocks_close_reconnect_after_drain");

  runtime.containers.erase(retained.plan.uuid);
  runtime.containers.erase(draining.plan.uuid);
  runtime.containers.erase(pendingDestroy.plan.uuid);
  ::close(socketPair[1]);
  Ring::interfacer = previousInterfacer;
  thisNeuron = previousNeuron;
}

static void testRetainedNonChildPidfdExecQuiesce(TestSuite& suite)
{
  TestNeuronControlRuntime runtime = {};
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &runtime;

  Container retained = {};
  retained.plan.uuid = 991;
  int retainedPidfd[2] = {-1, -1};
  suite.expect(::pipe2(retainedPidfd, O_CLOEXEC) == 0,
               "retained_pidfd_exec_quiesce_creates_liveness_pipe");
  if (retainedPidfd[0] < 0)
  {
    thisNeuron = previousNeuron;
    return;
  }

  retained.pid = 9911;
  retained.pidfd = retainedPidfd[0];
  retained.waitidPending = true;
  retained.nonChildPidfdLiveness = true;
  runtime.containers.insert_or_assign(retained.plan.uuid, &retained);

  RingInterface *previousInterfacer = Ring::interfacer;
  Ring::interfacer = &runtime;
  retained.nonChildPidfdTicket = Ring::queueRawFDPoll(
      &retained, uint64_t(retained.pid), retained.pidfd, POLLIN);
  suite.expect(retained.nonChildPidfdTicket != Ring::invalidRawPollTicket,
               "retained_pidfd_exec_quiesce_arms_real_raw_poll");
  const Ring::RawPollTicket firstTicket = retained.nonChildPidfdTicket;
  if (retained.nonChildPidfdTicket == Ring::invalidRawPollTicket)
  {
    Ring::interfacer = previousInterfacer;
    runtime.containers.erase(retained.plan.uuid);
    ::close(retainedPidfd[0]);
    ::close(retainedPidfd[1]);
    thisNeuron = previousNeuron;
    return;
  }

  Container directChild = {};
  directChild.plan.uuid = 992;
  directChild.pid = 9912;
  directChild.waitidPending = true;
  directChild.nonChildPidfdLiveness = false;
  directChild.nonChildPidfdTicket = Ring::invalidRawPollTicket;
  runtime.containers.insert_or_assign(directChild.plan.uuid, &directChild);

  suite.expect(ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec() == false,
               "retained_pidfd_exec_quiesce_waits_for_terminal_cqe");
  suite.expect(retained.nonChildPidfdCancellationRequested && retained.nonChildPidfdTicket == firstTicket &&
                   runtime.containers.find(retained.plan.uuid) != runtime.containers.end(),
               "retained_pidfd_exec_quiesce_preserves_live_container_owner");
  suite.expect(directChild.waitidPending && directChild.nonChildPidfdTicket == Ring::invalidRawPollTicket,
               "retained_pidfd_exec_quiesce_leaves_direct_child_waitid_untouched");

  Ring::exit = false;
  Ring::start();
  Ring::exit = false;
  suite.expect(runtime.rawPollCompletions == 1,
               "retained_pidfd_exec_quiesce_dispatches_real_cancel_terminal_cqe");
  suite.expect(retained.nonChildPidfdLiveness == false && retained.waitidPending == false &&
                   retained.pid == 9911 && runtime.containers.find(retained.plan.uuid) != runtime.containers.end(),
               "retained_pidfd_exec_quiesce_cancel_preserves_live_process_plan_and_owner");
  suite.expect(ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec(),
               "retained_pidfd_exec_quiesce_completes_after_terminal_cqe");

  retained.nonChildPidfdLiveness = true;
  retained.waitidPending = true;
  retained.nonChildPidfdTicket = 92;
  retained.nonChildPidfdCancellationRequested = false;
  suite.expect(ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec() == false &&
                   retained.nonChildPidfdCancellationRequested,
               "retained_pidfd_exec_quiesce_fences_ticket_rearmed_during_retry");
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&retained, uint64_t(retained.pid), firstTicket, -ECANCELED) == false &&
                   retained.nonChildPidfdTicket == 92 && retained.nonChildPidfdLiveness,
               "retained_pidfd_exec_quiesce_ignores_stale_cancel_completion_after_rearm");
  (void)ContainerManager::completeNonChildPidfdPoll(&retained, uint64_t(retained.pid), 92, -ECANCELED);

  runtime.containers.erase(retained.plan.uuid);
  runtime.containers.erase(directChild.plan.uuid);
  Ring::interfacer = previousInterfacer;
  ::close(retainedPidfd[1]);
  thisNeuron = previousNeuron;
}

static void testRetainedNonChildPidfdLiveness(TestSuite& suite)
{
  int childPIDPipe[2] = {-1, -1};
  suite.expect(::pipe2(childPIDPipe, O_CLOEXEC) == 0, "retained_pidfd_creates_pid_pipe");
  if (childPIDPipe[0] < 0)
  {
    return;
  }

  pid_t helper = ::fork();
  suite.expect(helper >= 0, "retained_pidfd_forks_helper");
  if (helper == 0)
  {
    ::close(childPIDPipe[0]);
    pid_t retained = ::fork();
    if (retained == 0)
    {
      ::sleep(1);
      _exit(37);
    }
    (void)::write(childPIDPipe[1], &retained, sizeof(retained));
    _exit(retained > 0 ? 0 : 1);
  }
  ::close(childPIDPipe[1]);
  pid_t retained = -1;
  const ssize_t received = ::read(childPIDPipe[0], &retained, sizeof(retained));
  ::close(childPIDPipe[0]);
  int helperStatus = 0;
  if (helper > 0)
  {
    (void)::waitpid(helper, &helperStatus, 0);
  }
  suite.expect(received == ssize_t(sizeof(retained)) && retained > 0 && WIFEXITED(helperStatus), "retained_pidfd_receives_nonchild_pid");
  if (retained <= 0)
  {
    return;
  }

  int pidfd = int(::syscall(SYS_pidfd_open, retained, 0));
  suite.expect(pidfd >= 0, "retained_pidfd_opens_nonchild_pidfd");
  if (pidfd < 0)
  {
    return;
  }
  siginfo_t unavailable = {};
  suite.expect(::waitid(static_cast<idtype_t>(P_PIDFD), id_t(pidfd), &unavailable, WEXITED | WNOHANG) < 0 && errno == ECHILD, "retained_pidfd_nonchild_waitid_is_echild");

  struct pollfd poller = {.fd = pidfd, .events = POLLIN, .revents = 0};
  suite.expect(::poll(&poller, 1, 0) == 0, "retained_pidfd_is_pending_while_process_lives");
  poller.revents = 0;
  suite.expect(::poll(&poller, 1, 5000) == 1 && (poller.revents & POLLIN), "retained_pidfd_signals_exit");

  Container observed = {};
  observed.pid = retained;
  observed.pidfd = pidfd;
  observed.waitidPending = true;
  observed.nonChildPidfdLiveness = true;
  observed.nonChildPidfdTicket = 77;
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&observed, uint64_t(retained), 77, POLLIN), "retained_pidfd_marks_exit_without_waitid");
  suite.expect(observed.waitidPending && observed.pidfdExitStatusUnknown && observed.infop.si_pid == retained && observed.infop.si_code == 0 && observed.infop.si_status == 0, "retained_pidfd_exit_status_remains_unknown");
  int cancellationPidfd = ::dup(observed.pidfd);
  ::close(observed.pidfd);

  Container cancelled = {};
  cancelled.pid = retained;
  cancelled.pidfd = cancellationPidfd;
  cancelled.waitidPending = true;
  cancelled.nonChildPidfdLiveness = true;
  cancelled.nonChildPidfdTicket = 78;
  int invalidPidfd = ::dup(cancelled.pidfd);
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&cancelled, uint64_t(retained), 78, -ECANCELED) == false, "retained_pidfd_cancellation_is_not_exit");
  suite.expect(cancelled.waitidPending == false && cancelled.nonChildPidfdTicket == Ring::invalidRawPollTicket && cancelled.pidfd == -1, "retained_pidfd_cancellation_releases_after_terminal_callback");

  Container invalidReadiness = {};
  invalidReadiness.pid = retained;
  invalidReadiness.pidfd = invalidPidfd;
  invalidReadiness.waitidPending = true;
  invalidReadiness.nonChildPidfdLiveness = true;
  invalidReadiness.nonChildPidfdTicket = 79;
  suite.expect(ContainerManager::completeNonChildPidfdPoll(&invalidReadiness, uint64_t(retained), 79, POLLERR) == false, "retained_pidfd_nonreadiness_is_not_exit");
  suite.expect(invalidReadiness.waitidPending && invalidReadiness.nonChildPidfdLiveness && invalidReadiness.nonChildPidfdTicket == Ring::invalidRawPollTicket && invalidReadiness.pidfdExitStatusUnknown == false, "retained_pidfd_nonreadiness_retains_owner");
  ::close(invalidPidfd);

  pid_t directChild = ::fork();
  suite.expect(directChild >= 0, "retained_pidfd_forks_direct_child");
  if (directChild == 0)
  {
    _exit(19);
  }
  if (directChild > 0)
  {
    int directPidfd = int(::syscall(SYS_pidfd_open, directChild, 0));
    suite.expect(directPidfd >= 0, "retained_pidfd_opens_direct_child_pidfd");
    if (directPidfd >= 0)
    {
      siginfo_t observedChild = {};
      suite.expect(::waitid(static_cast<idtype_t>(P_PIDFD), id_t(directPidfd), &observedChild, WEXITED | WNOWAIT) == 0 && observedChild.si_pid == directChild, "retained_pidfd_direct_child_is_waitable");
      siginfo_t reapedChild = {};
      suite.expect(::waitid(static_cast<idtype_t>(P_PIDFD), id_t(directPidfd), &reapedChild, WEXITED) == 0 && reapedChild.si_code == CLD_EXITED && reapedChild.si_status == 19, "retained_pidfd_direct_child_reaps_with_status");
      ::close(directPidfd);
    }
    else
    {
      (void)::waitpid(directChild, nullptr, 0);
    }
  }
}

static void testIsolatedCoreDefragOwnerIgnoresSharedAndRequester(TestSuite& suite)
{
  // Defragmentation moves the owner of an occupied core. A shared-CPU
  // container's lcores[] is never assigned, and the requester may hold a
  // partial probe; neither may be mistaken for the owner and moved.
  Container isolated = {};
  isolated.plan.uuid = 0x7a5d0001;
  isolated.plan.config.nLogicalCores = 2;
  isolated.lcores[0] = 4;
  isolated.lcores[1] = 5;

  Container shared = {};
  shared.plan.uuid = 0x7a5d0002;
  shared.plan.config.nLogicalCores = 1;
  shared.plan.config.cpuMode = ApplicationCPUMode::shared;
  shared.lcores[0] = 6;

  Container requester = {};
  requester.plan.uuid = 0x7a5d0003;
  requester.plan.config.nLogicalCores = 3;
  requester.lcores[0] = 7;

  bytell_hash_map<uint128_t, Container *> containers;
  containers.insert_or_assign(isolated.plan.uuid, &isolated);
  containers.insert_or_assign(shared.plan.uuid, &shared);
  containers.insert_or_assign(requester.plan.uuid, &requester);

  suite.expect(prodigyIsolatedCoreSpanOwnerAt(containers, 4, &requester) == &isolated,
               "isolated_core_defrag_finds_isolated_span_owner");
  suite.expect(prodigyIsolatedCoreSpanOwnerAt(containers, 6, &requester) == nullptr,
               "isolated_core_defrag_ignores_shared_cpu_container");
  suite.expect(prodigyIsolatedCoreSpanOwnerAt(containers, 7, &requester) == nullptr,
               "isolated_core_defrag_ignores_requester_probe");
  Container fresh = {};
  suite.expect(fresh.lcores[0] == 0 && fresh.lcores[255] == 0, "container_lcores_start_zeroed");
}

static void testContainerProcessIdentityTracking(TestSuite& suite)
{
  // A restart replaces the process. The old PID entry must not survive, or a
  // reused PID would dereference the container after it is freed.
  TestNeuronControlRuntime runtime = {};
  Container container = {};
  Container other = {};
  runtime.bindContainerProcessID(&container, 4101);
  runtime.bindContainerProcessID(&other, 4201);
  runtime.bindContainerProcessID(&container, 4102);
  auto ownerOf = [&](pid_t pid) -> Container * {
    auto it = runtime.containerByPid.find(pid);
    return it == runtime.containerByPid.end() ? nullptr : it->second;
  };
  suite.expect(runtime.containerByPid.contains(4101) == false && ownerOf(4102) == &container && ownerOf(4201) == &other,
               "neuron_container_pid_rebind_drops_previous_process");
  runtime.bindContainerProcessID(&container, -1);
  suite.expect(runtime.containerByPid.contains(4102) == false && runtime.containerByPid.size() == 1,
               "neuron_container_pid_reset_drops_entry");
  runtime.forgetContainerProcessIDs(&other);
  suite.expect(runtime.containerByPid.empty(), "neuron_container_pid_forget_drops_every_entry");
}

static void testSignalLiveContainerProcessRequiresOwnedProcess(TestSuite& suite)
{
  // Once a container's process is reaped, its raw PID may already name an
  // unrelated process. Signals must go through the pidfd or not at all.
  pid_t child = fork();
  if (child == 0)
  {
    pause();
    _exit(0);
  }
  suite.expect(child > 0, "signal_live_container_process_fixture_forks");
  if (child <= 0)
  {
    return;
  }

  Container container = {};
  container.pid = child;
  container.pidfd = -1;
  container.waitidPending = false;
  suite.expect(ContainerManager::signalLiveContainerProcess(&container, SIGKILL) == false,
               "signal_live_container_process_refuses_reaped_raw_pid");
  int status = 0;
  suite.expect(waitpid(child, &status, WNOHANG) == 0, "signal_live_container_process_leaves_unrelated_pid_alive");

  int pidfd = int(syscall(SYS_pidfd_open, child, 0));
  container.pidfd = pidfd;
  suite.expect(pidfd > 0 && ContainerManager::signalLiveContainerProcess(&container, SIGKILL),
               "signal_live_container_process_signals_through_pidfd");
  suite.expect(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
               "signal_live_container_process_delivers_signal");
  if (pidfd >= 0)
  {
    close(pidfd);
  }
  container.pidfd = -1;
  container.pid = -1;
}

static void testReleaseUnpublishedContainerSocketClosesDescriptor(TestSuite& suite)
{
  // A launch that fails after pushContainer() must not leave the container
  // naming a descriptor (or, through the fd/fslot union, a fixed-file slot).
  int pipeFDs[2] = {-1, -1};
  suite.expect(pipe2(pipeFDs, O_CLOEXEC) == 0, "release_unpublished_socket_fixture_pipe");
  Container container = {};
  container.isFixedFile = false;
  container.fd = pipeFDs[0];
  container.isPair = true;
  ContainerManager::releaseUnpublishedContainerSocket(&container);
  suite.expect(container.fd == -1 && container.isFixedFile == false && container.isPair == false,
               "release_unpublished_socket_clears_descriptor_state");
  suite.expect(fcntl(pipeFDs[0], F_GETFD) == -1 && errno == EBADF, "release_unpublished_socket_closes_descriptor");
  if (pipeFDs[1] >= 0)
  {
    close(pipeFDs[1]);
  }
}

int main(void)
{
  TestSuite suite = {};
  testContainerUnixSocketRecreate(suite);
  testIsolatedCoreDefragOwnerIgnoresSharedAndRequester(suite);
  testContainerProcessIdentityTracking(suite);
  testSignalLiveContainerProcessRequiresOwnedProcess(suite);
  testReleaseUnpublishedContainerSocketClosesDescriptor(suite);
  testRetainedNonChildPidfdLiveness(suite);

  {
    ScopedRing ring = {};
    testContainerControlExecQuiesce(suite);
    testRetainedNonChildPidfdExecQuiesce(suite);
    testNeuronHubCanQueueToNeuron(suite);
    testNeuronHubCousinSessionAckGeneration(suite);
    testNeuronHubCousinSessionMessageFrames(suite);
    testNeuronHubFlushesBufferedFramesWhenNeuronBecomesSendable(suite);
    testNeuronHubRetainsBuffersUntilCloseRetirement(suite);
    testNeuronResourceObservationReply(suite);
    testNeuronRetiredBrainCloseDoesNotDeleteReplacement(suite);
    testNeuronActiveBrainCloseRetainsPendingStreamUntilRecvDrain(suite);
    testContainerRestartWaitsForControlRetirement(suite);
  }
  testNeuronHubAcceptedReconnectReplaysLatchedReadiness(suite);

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
