#pragma once

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <services/bitsery.h>
#include <prodigy/fleet.container.wire.h>
#include <prodigy/single.holder.wire.h>
#include <prodigy/wire.h>

// A Neuron updates itself by exec while its containers keep running. It passes
// the connected control sockets to its successor, together with the bytes each
// stream still holds, so a container notices nothing and the successor has
// nothing to wait for.

// Why a running container has no control connection.
enum class ProdigyContainerControlAbsence : uint8_t {
  none = 0,
  // The process no longer listens on the socket it inherited.
  notListening = 1,
  // It listens, but takes no connection: its queue is full.
  notAccepting = 2,
  // It ended the connection.
  hungUp = 3,
  // It sent a frame this Neuron refuses.
  refusedFrame = 4,
  // The connect or the stream failed in this Neuron or on this machine.
  unreachable = 5
};

static inline ProdigyContainerControlAbsence prodigyContainerControlConnectAbsence(int error)
{
  switch (error)
  {
    case 0: return ProdigyContainerControlAbsence::none;
    case ECONNREFUSED: return ProdigyContainerControlAbsence::notListening;
    case EAGAIN: return ProdigyContainerControlAbsence::notAccepting;
    default: return ProdigyContainerControlAbsence::unreachable;
  }
}

static inline ProdigyContainerControlAbsence prodigyContainerControlStreamAbsence(int result)
{
  return result == 0 || result == -ECONNRESET || result == -EPIPE ? ProdigyContainerControlAbsence::hungUp
                                                                  : ProdigyContainerControlAbsence::unreachable;
}

// The process brought this about and only the process can end it. Every other
// cause may be a fault of the Neuron, which must not count as working then.
static inline bool prodigyContainerControlAbsenceIsTheProcess(ProdigyContainerControlAbsence absence)
{
  return absence == ProdigyContainerControlAbsence::notListening ||
      absence == ProdigyContainerControlAbsence::notAccepting || absence == ProdigyContainerControlAbsence::hungUp;
}

static inline String prodigyContainerControlAbsenceReason(ProdigyContainerControlAbsence absence, int error)
{
  switch (absence)
  {
    case ProdigyContainerControlAbsence::none: break;
    case ProdigyContainerControlAbsence::notListening:
      return "its process no longer listens on the Neuron socket it inherited"_ctv;
    case ProdigyContainerControlAbsence::notAccepting: return "its process does not accept Neuron connections"_ctv;
    case ProdigyContainerControlAbsence::hungUp: return "its process closed the connection"_ctv;
    case ProdigyContainerControlAbsence::refusedFrame: return "its process sent an invalid frame"_ctv;
    case ProdigyContainerControlAbsence::unreachable:
      {
        String reason = {};
        reason.snprintf<"the Neuron cannot reach its socket: {}"_ctv>(String(std::strerror(error)));
        return reason;
      }
  }
  return {};
}

// Dials a container's listener and returns 0 or the errno. A unix connect
// succeeds or fails at once, so the caller always has a result and no dial is
// ever outstanding. The descriptor never reaches a child that execs.
static inline int prodigyConnectContainerControl(const String& path, int& connected)
{
  connected = -1;
  struct sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  if (path.empty() || path.size() >= sizeof(address.sun_path)) return ENAMETOOLONG;
  std::memcpy(address.sun_path, path.data(), size_t(path.size()));
#ifdef SOCK_CLOEXEC
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd >= 0) (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
  if (fd < 0) return errno;
  const int flags = ::fcntl(fd, F_GETFL);
  // Only the connect must not wait. The ring polls a blocking socket itself
  // and hands -EAGAIN back for one that is not.
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
      ::connect(fd, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0 ||
      ::fcntl(fd, F_SETFL, flags) != 0)
  {
    const int failure = errno;
    ::close(fd);
    return failure != 0 ? failure : EIO;
  }
  connected = fd;
  return 0;
}

// The stream to one process, frame by frame. A connection can end inside a
// frame, and its queue ends with it; the next one starts that frame again and
// carries the rest of the queue.
class ProdigyContainerControlQueue {
public:

  // What an SDK holds for its Neuron.
  static constexpr uint64_t maximumUndeliveredBytes = 16ULL << 20;

  // What the process has of the frame at the head of the queue.
  String sentPart;
  // Whole frames of ended connections, oldest first.
  String undelivered;

  void sent(const uint8_t *bytes, uint64_t count)
  {
    if (sentPart.empty())
    {
      const uint64_t whole = wholeFrames(bytes, count);
      bytes += whole;
      count -= whole;
    }
    sentPart.append(bytes, count);
    if (const uint64_t whole = wholeFrames(sentPart.data(), sentPart.size()); whole > 0)
    {
      String rest = {};
      rest.append(sentPart.data() + whole, sentPart.size() - whole);
      sentPart = std::move(rest);
    }
  }

  // The connection ended with these bytes queued. False when a process that
  // takes nothing let more collect than is kept: all of it is dropped.
  bool ended(const uint8_t *bytes, uint64_t count)
  {
    String frames = std::move(sentPart);
    sentPart.clear();
    frames.append(bytes, count);
    const uint64_t whole = wholeFrames(frames.data(), frames.size());
    if (undelivered.size() + whole > maximumUndeliveredBytes)
    {
      undelivered.clear();
      return false;
    }
    undelivered.append(frames.data(), whole);
    return true;
  }

  void clear(void)
  {
    sentPart.clear();
    undelivered.clear();
  }

private:

  static uint64_t wholeFrames(const uint8_t *bytes, uint64_t count)
  {
    uint64_t offset = 0;
    while (count - offset >= sizeof(uint32_t))
    {
      uint32_t size = 0;
      std::memcpy(&size, bytes + offset, sizeof(size));
      if (size < Message::headerBytes) return count; // no frame begins here
      if (size > count - offset) break;
      offset += size;
    }
    return offset;
  }
};

// The process learns the ordinary count and its withdrawal from two versions
// of one notice, and older readers know only the first. The newest of each is
// kept, in the order they came.
static inline void prodigyKeepStatefulShardGroupsNotice(Vector<String>& notices, String&& notice)
{
  if (notice.empty()) return;
  for (auto it = notices.begin(); it != notices.end();)
  {
    if (it->size() > 0 && (*it)[0] == notice[0]) it = notices.erase(it);
    else ++it;
  }
  notices.push_back(std::move(notice));
}

// What of the undelivered frames the same process still has to hear on its
// next connection. It may have read any of them, because a connection can end
// after the socket took a frame, so only what a repeat cannot harm is here:
// - holder status, wormholes, the shard-group count and the clusters of the
//   fleet are the whole current state, and the last one counts;
// - an identical pairing activation is a no-op by contract, and so is the
//   revocation of a pairing the process does not hold;
// - a handover notice is confirmed again, which the Brain ignores;
// - of the client handover requests the last one counts;
// - a credential change sets the same credentials again;
// - a resize and the requests to a store carry the identity by which their
//   receiver knows them;
// - a hub that handled stop takes no further connection.
struct ProdigyUndeliveredContainerControl {
  Vector<ProdigySingleHolderNotice> holders;
  Vector<String> shardGroups;
  // The body of the last fleetClusters.
  String fleetClusters;
  // Whole frames from here on. The resize is due only while its grant holds.
  String wormholes;
  String resize;
  ProdigyWire::ResourceDelta resizeRequest;
  // Pairings, handovers, credentials and store requests, in their order.
  String changes;
  bool stop = false;

  explicit ProdigyUndeliveredContainerControl(String frames)
  {
    for (uint64_t offset = 0; offset + Message::headerBytes <= frames.size();)
    {
      Message *message = reinterpret_cast<Message *>(frames.data() + offset);
      if (message->size < Message::headerBytes || message->size > frames.size() - offset) return;
      sort(message);
      offset += message->size;
    }
  }

private:

  void sort(Message *message)
  {
    uint8_t *args = message->args, *terminal = message->terminal();
    const uint8_t *frame = reinterpret_cast<const uint8_t *>(message);
    switch (ContainerTopic(message->topic))
    {
      case ContainerTopic::singleHolder:
        {
          ProdigySingleHolderNotice notice = {};
          if (prodigyDecodeSingleHolderNotice(args, uint64_t(terminal - args), notice)) holders.push_back(notice);
          break;
        }
      case ContainerTopic::statefulShardGroups:
        {
          String notice = {};
          Message::extractToStringView(args, notice);
          String owned = {};
          owned.append(notice.data(), notice.size());
          prodigyKeepStatefulShardGroupsNotice(shardGroups, std::move(owned));
          break;
        }
      case ContainerTopic::fleetClusters:
        {
          ProdigyFleetContainerNotice notice = {};
          if (!prodigyDecodeFleetContainerNotice(args, uint64_t(terminal - args), notice)) break;
          fleetClusters.clear();
          fleetClusters.append(args, uint64_t(terminal - args));
          break;
        }
      case ContainerTopic::wormholesRefresh:
        {
          wormholes.clear();
          wormholes.append(frame, message->size);
          break;
        }
      case ContainerTopic::resourceDelta:
        {
          resize.clear();
          if (ProdigyWire::deserializeResourceDelta(args, uint64_t(terminal - args), resizeRequest))
            resize.append(frame, message->size);
          break;
        }
      case ContainerTopic::stop:
        {
          stop = true;
          break;
        }
      // Belong to the ended connection.
      case ContainerTopic::ping:
      case ContainerTopic::pong:
      // The Brain gives up on these and asks again.
      case ContainerTopic::applicationMetrics:
      case ContainerTopic::panel:
      // The Brain sends these until they are answered, and may have moved on.
      case ContainerTopic::statefulMemberRetired:
        break;
      default:
        {
          changes.append(frame, message->size);
          break;
        }
    }
  }
};

// One container's part in ContainerTopic::clientHandover, as its Neuron keeps
// it. The Neuron owns the clock: whoever repeats the request, a new master or
// the same one, never prolongs the handover.
struct ProdigyContainerClientHandover {
  // The running process said that it takes part.
  bool declared = false;
  // On the monotonic clock; 0 while nobody asked for a handover.
  int64_t startedAtMs = 0;
  uint32_t limitMs = 0;
  uint32_t perSecond = 0;
  uint32_t remaining = ProdigyClientHandover::uncounted;

  uint32_t leftMs(int64_t nowMs) const
  {
    const int64_t passedMs = std::max<int64_t>(nowMs - startedAtMs, 0);
    return passedMs >= int64_t(limitMs) ? 0 : uint32_t(int64_t(limitMs) - passedMs);
  }

  ProdigyClientHandover::State state(int64_t nowMs) const
  {
    if (startedAtMs == 0) return ProdigyClientHandover::State::running;
    if (remaining == 0) return ProdigyClientHandover::State::done;
    return leftMs(nowMs) == 0 ? ProdigyClientHandover::State::expired : ProdigyClientHandover::State::running;
  }

  template <typename S>
  friend void serialize(S&& serializer, ProdigyContainerClientHandover& handover)
  {
    serializer.value1b(handover.declared);
    serializer.value8b(handover.startedAtMs);
    serializer.value4b(handover.limitMs);
    serializer.value4b(handover.perSecond);
    serializer.value4b(handover.remaining);
  }
};

struct ProdigyContainerControlRecord {
  uint128_t containerUUID = 0;
  // The process the connection belongs to.
  int32_t pid = -1;
  uint64_t startTime = 0;
  // The connected socket in the shared descriptor table, or -1: this container
  // had no connection before the exec, for the reason given.
  int32_t fd = -1;
  uint64_t socketInode = 0;
  ProdigyContainerControlAbsence absence = ProdigyContainerControlAbsence::none;
  int32_t error = 0;
  // On the monotonic clock, 0 for a lasting connection, and what the operator
  // was told about it.
  int64_t absentSinceMs = 0;
  String reportedReason;
  // What the last pong on this connection said the Neuron accepts.
  uint64_t capabilitiesTold = 0;
  // What the successor reads before the socket: the container's standing
  // announcements, which it makes only once per connection, then every byte
  // that was received and not handled. The last frame may be incomplete.
  String received;
  // What the successor sends first. Its head may be the rest of a frame, of
  // which the process has sentPart.
  String unsent;
  String sentPart;
  // Since version 2.
  ProdigyContainerClientHandover clientHandover;

  template <typename S>
  friend void serialize(S&& serializer, ProdigyContainerControlRecord& record)
  {
    serializer.value16b(record.containerUUID);
    serializer.value4b(record.pid);
    serializer.value8b(record.startTime);
    serializer.value4b(record.fd);
    serializer.value8b(record.socketInode);
    serializer.value1b(record.absence);
    serializer.value4b(record.error);
    serializer.value8b(record.absentSinceMs);
    serializer.text1b(record.reportedReason, UINT32_MAX);
    serializer.value8b(record.capabilitiesTold);
    serializer.text1b(record.received, UINT32_MAX);
    serializer.text1b(record.unsent, UINT32_MAX);
    serializer.text1b(record.sentPart, UINT32_MAX);
  }
};

// The bundle contract names this as containerControlHandoffVersion: the newest
// version the bundle reads. It reads every older one too. A Neuron writes only
// what its target reads, and otherwise closes the connections.
inline constexpr uint8_t prodigyContainerControlHandoffVersion = 2;

// What this image writes, for a target that reads containerControlHandoffVersion.
static inline bool prodigyTargetAdoptsContainerControls(uint32_t targetReads)
{
  return targetReads >= prodigyContainerControlHandoffVersion;
}

struct ProdigyContainerControlHandover {
  static constexpr uint8_t version = prodigyContainerControlHandoffVersion;
  static constexpr size_t maximumRecords = 65'536;

  uint8_t protocolVersion = version;
  int32_t pid = -1;
  uint64_t startTime = 0;
  Vector<ProdigyContainerControlRecord> records;

  static bool readable(uint8_t written)
  {
    return written >= 1 && written <= version;
  }

  template <typename S>
  friend void serialize(S&& serializer, ProdigyContainerControlHandover& handover)
  {
    serializer.value1b(handover.protocolVersion);
    if (!readable(handover.protocolVersion)) return;
    serializer.value4b(handover.pid);
    serializer.value8b(handover.startTime);
    serializer.container(handover.records, maximumRecords,
        [&](auto& rowSerializer, auto& record) {
          rowSerializer.object(record);
          if (handover.protocolVersion >= 2) rowSerializer.object(record.clientHandover);
        });
  }
};

static inline bool prodigyContainerControlDescriptorMatches(int fd, uint64_t inode)
{
  struct stat info = {};
  int domain = 0, type = 0;
  socklen_t domainLength = sizeof(domain), typeLength = sizeof(type);
#ifdef SO_DOMAIN
  if (::getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &domainLength) != 0 || domain != AF_UNIX) return false;
#else
  (void)domainLength;
#endif
  return fd >= 3 && ::fstat(fd, &info) == 0 && S_ISSOCK(info.st_mode) && uint64_t(info.st_ino) == inode &&
      ::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) == 0 && type == SOCK_STREAM;
}

// Accepts the payload only as a whole: written for this process, one record per
// container, and every descriptor it names still that socket.
static inline bool prodigyDecodeContainerControlHandover(const String& encoded, int32_t pid, uint64_t startTime,
                                                         ProdigyContainerControlHandover& handover)
{
  handover = {};
  bool valid = BitseryEngine::deserializeSafe(encoded, handover) &&
      ProdigyContainerControlHandover::readable(handover.protocolVersion) && handover.pid == pid &&
      handover.startTime == startTime;
  bytell_hash_set<uint128_t> containers;
  bytell_hash_set<int32_t> descriptors;
  if (valid)
  {
    for (const auto& record : handover.records)
    {
      if (record.containerUUID == 0 || record.pid <= 0 || record.startTime == 0 ||
          uint8_t(record.absence) > uint8_t(ProdigyContainerControlAbsence::unreachable) ||
          !containers.insert(record.containerUUID).second ||
          (record.fd >= 0 && (!descriptors.insert(record.fd).second ||
                              !prodigyContainerControlDescriptorMatches(record.fd, record.socketInode))))
      {
        valid = false;
        break;
      }
    }
  }
  if (!valid) handover = {};
  return valid;
}

// Rebuilds, in the hub's order, the frames that a container sends once per
// connection and that the Neuron remembers only in this process.
template <typename C>
static inline void prodigyAppendContainerControlAnnouncements(const C& container, String& output)
{
  String payload = {};
  if (container.healthyReportedSinceStart && container.resizeDeclarationSeen &&
      ProdigyWire::serializeResizeAdoptionDeclaration(payload, container.resizeDeclaration))
    (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::healthy, payload);
  // A hold outlives a healthy report; a progress frame would end the hold.
  ProdigyRecoveryProgress recovery = container.recoveryProgress;
  if (container.plan.recoveryHeld)
  {
    recovery = {};
    recovery.phase = RecoveryPhase::held;
    recovery.reason = container.plan.recoveryHeldReason;
  }
  if ((container.plan.recoveryHeld || (container.recoveryProgressReported && !container.healthyReportedSinceStart)) &&
      ProdigyWire::serializeRecoveryProgressPayload(payload, recovery))
    (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::recoveryProgress, payload);
  payload.clear();
  if (container.plan.runtimeReady) (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::runtimeReady, payload);
  for (const ProdigyCredentialFailure& failure : container.credentialFailures)
    if (ProdigyWire::serializeCredentialFailurePayload(payload, failure))
      (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::credentialFailing, payload);
  payload.clear();
  if (container.offersApplicationMetrics)
    (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::applicationMetrics, payload);
  if (container.takesPairingHandovers)
    (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::pairingHandover, payload);
  // A task reports its result once and then exits.
  if (container.taskResult.size() > 0)
    (void)ProdigyWire::constructPackedFrame(output, ContainerTopic::taskResult, container.taskResult);
}
