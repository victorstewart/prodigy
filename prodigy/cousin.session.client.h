#pragma once

#include <services/time.h>
#include <prodigy/cousin.session.h>
#include <prodigy/transport.tls.h>
#include <networking/ring.h>
#include <memory>
#include <sys/socket.h>
#include <unistd.h>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <vector>

static inline bool prodigyCousinSessionObservedSourceMatches(const sockaddr_storage& observed, socklen_t length,
    const ProdigyCousinSessionRecord& session, const IPAddress& authenticatedSourceAddress = {})
{
  if (length < sizeof(sockaddr_in6) || observed.ss_family != AF_INET6) return false;
  const auto& peer = reinterpret_cast<const sockaddr_in6&>(observed);
  if (peer.sin6_scope_id != 0 || peer.sin6_port == 0) return false;
  if (session.sourcePermission.transportSourcePolicy == ProdigyCousinTransportSourcePolicy::exact)
    return ntohs(peer.sin6_port) == session.sourceTCPPort && std::memcmp(&peer.sin6_addr, session.sourceAddress.v6, 16) == 0;
  IPAddress address = {}; address.is6 = true; std::memcpy(address.v6, &peer.sin6_addr, 16);
  // This is an exact candidate filter, never authentication. The deferred AEGIS
  // handshake below still verifies the complete 32-byte PSK and exact context,
  // container/session identity and live lease before releasing payload bytes.
  return prodigyCousinSessionTransportSourceValid(session) && prodigyCousinGlobalIPv6AddressValid(authenticatedSourceAddress) &&
      address.equals(authenticatedSourceAddress) && ntohs(peer.sin6_port) == session.sourceTCPPort;
}

// Native application credential owner. The NeuronHub callback applies commands
// here before acknowledging them. No enrollment root is exposed to this owner.
struct ProdigyCousinSessionLease {
  ProdigyCousinSessionLocalCommand command = {};
  int64_t deadline = 0;
  bool live = true;
  bool claimed = false;
  // A carrier FIN/reset/failure consumes this exact generation. A replacement
  // command must provide a fresh UUID or generation before another stream can
  // claim it, so a stale peer cannot replay an old open after interruption.
  bool carrierRetired = false;
  bool current() const { return live && Time::msSinceBoot() < deadline; }
  void revoke() { live = false; OPENSSL_cleanse(command.psk.data(), command.psk.size()); }
};

// A read-only observation of the very lease guarding a negotiated stream.
// It cannot extend the lease's lifetime or authorize a replacement stream.
class ProdigyCousinSessionGuardObservation {
  friend class ProdigyCousinSessionStream;
  std::weak_ptr<ProdigyCousinSessionLease> lease;
  std::weak_ptr<uint8_t> streamLifetime;
  bool captured = false;
public:
  bool valid() const { return captured; }
  bool current() const { auto owner = lease.lock(); return captured && !streamLifetime.expired() && owner && owner->current(); }
};

class ProdigyCousinSessionClient;
class ProdigyCousinSessionStream : public ProdigyTransportTLSStream {
  friend class ProdigyCousinSessionClient;
  std::weak_ptr<ProdigyCousinSessionLease> lease;
  std::shared_ptr<uint8_t> observationLifetime = std::make_shared<uint8_t>(0);
  uint128_t resolvedSessionUUID = 0;
  int64_t pendingDeadline = 0;
  bool resolving = false;
  bool authorized() const
  {
    if (resolving) return Time::msSinceBoot() < pendingDeadline;
    auto current = lease.lock();
    return current && current->current();
  }
  bool guard()
  {
    if (authorized()) return true;
    ProdigyTransportTLSStream::clearQueuedSendBytes();
    return false;
  }
  static bool configureAbortiveClose(int socket)
  {
    struct linger terminal = {};
    terminal.l_onoff = 1;
    return ::setsockopt(socket, SOL_SOCKET, SO_LINGER, &terminal, sizeof(terminal)) == 0;
  }
public:
  // These entry points must remain on the concrete stream in the receive owner.
  // Ring's virtual send interface is guarded as well, including queued ciphertext.
  bool prepareTransportTLSSend() { return guard() && ProdigyTransportTLSStream::prepareTransportTLSSend(); }
  bool decryptTransportTLS(uint32_t bytes)
  {
    return guard() && ProdigyTransportTLSStream::decryptTransportTLS(bytes) && guard();
  }
  bool isTransportNegotiated() const { return authorized() && ProdigyTransportTLSStream::isTransportNegotiated(); }
  ProdigyCousinSessionGuardObservation observeNegotiatedGuard() const
  {
    ProdigyCousinSessionGuardObservation observation;
    if (!resolving && isTransportNegotiated()) {
      observation.lease = lease;
      observation.streamLifetime = observationLifetime;
      observation.captured = true;
    }
    return observation;
  }
  uint32_t nBytesToSend() override { return guard() ? ProdigyTransportTLSStream::nBytesToSend() : 0; }
  uint8_t *pBytesToSend() override { return guard() ? ProdigyTransportTLSStream::pBytesToSend() : nullptr; }
  uint64_t queuedSendOutstandingBytes() const override
  { return authorized() ? ProdigyTransportTLSStream::queuedSendOutstandingBytes() : 0; }
  uint128_t sessionUUID() const
  { return resolvedSessionUUID; }
  // Ring owns a fixed descriptor. Either application-owned endpoint may abort
  // its ordinary descriptor when the retired session's fixed tuple is reused.
  bool abortOwnedSocket()
  {
    if (isFixedFile || fd < 0) return false;
    const int ownedFD = fd;
    fd = -1;
    const bool configured = configureAbortiveClose(ownedFD);
    const bool closed = ::close(ownedFD) == 0;
    return configured && closed;
  }
};

struct ProdigyCousinSessionClientTestAccess;
class ProdigyCousinSessionClient {
  friend struct ProdigyCousinSessionClientTestAccess;
  struct State {
    uint128_t containerUUID = 0;
    std::vector<std::shared_ptr<ProdigyCousinSessionLease>> leases;
    // Route-bound identities are exact tombstones until their authenticated
    // absolute expiry.  When bounded storage fills, retain a conservative
    // admission barrier until every dropped identity has become stale.
    struct UUIDHash { size_t operator()(uint128_t value) const { return size_t(value) ^ size_t(value >> 64); } };
    static constexpr size_t maximumRetiredSessions = size_t(1) << 20;
    std::unordered_map<uint128_t, int64_t, UUIDHash> retiredSessions;
    std::map<int64_t, std::vector<uint128_t>> retiredExpiryBatches;
    // Records without a route-bound expiry use the historical bounded exact
    // tombstone policy: an absent expiry must never make a replay fresh.
    std::unordered_set<uint128_t, UUIDHash> legacyRetiredSessions;
    bool legacyRetiredCapacityExhausted = false;
    int64_t retirementNowFloorMs = 0;
    int64_t retiredCapacityBarrierUntilMs = 0;
    void advanceRetirements(int64_t now)
    {
      retirementNowFloorMs = std::max(retirementNowFloorMs, now);
      auto batch = retiredExpiryBatches.begin();
      while (batch != retiredExpiryBatches.end() && batch->first <= retirementNowFloorMs) {
        for (uint128_t session : batch->second) retiredSessions.erase(session);
        batch = retiredExpiryBatches.erase(batch);
      }
      if (retiredCapacityBarrierUntilMs <= retirementNowFloorMs) retiredCapacityBarrierUntilMs = 0;
    }
    bool retired(uint128_t session) const
    { return retiredSessions.contains(session) || legacyRetiredSessions.contains(session); }
    void retire(uint128_t session, int64_t expiresAtMs)
    {
      if (retired(session)) return;
      if (expiresAtMs == 0) {
        if (legacyRetiredSessions.size() >= ProdigyCousinSessionMaximumRecords * 16) legacyRetiredCapacityExhausted = true;
        else legacyRetiredSessions.insert(session);
        return;
      }
      if (expiresAtMs <= retirementNowFloorMs) return;
      if (retiredSessions.size() >= maximumRetiredSessions) { retiredCapacityBarrierUntilMs = std::max(retiredCapacityBarrierUntilMs, expiresAtMs); return; }
      retiredSessions.emplace(session, expiresAtMs); retiredExpiryBatches[expiresAtMs].push_back(session);
    }
    ~State() { for (auto& lease : leases) lease->revoke(); }
  };
  std::shared_ptr<State> state;

  static String prelude(uint128_t session, CousinRouteHalf half)
  {
    // Fixed public lookup hint; the secure transport authenticates both exact
    // preludes in its fresh X25519 handshake before releasing application bytes.
    String value = {};
    value.reserve(24);
    value.append("PRDCS\x01"_ctv);
    value.append(uint8_t(half));
    for (unsigned i = 0; i < 16; ++i) value.append(uint8_t(session >> (i * 8)));
    return value;
  }
  static bool readPrelude(const String& value, uint128_t& session)
  {
    session = 0;
    if (value.size() != 23 || std::memcmp(value.data(), "PRDCS\x01", 6) != 0 ||
        value.data()[6] != uint8_t(CousinRouteHalf::source)) return false;
    for (unsigned i = 0; i < 16; ++i) session |= uint128_t(value.data()[7 + i]) << (i * 8);
    return session != 0;
  }
  static bool observedSourceMatches(const sockaddr_storage& observed, socklen_t length,
                                    const ProdigyCousinSessionLocalCommand& command)
  {
    return prodigyCousinSessionObservedSourceMatches(observed, length, command.session, command.authenticatedSourceAddress);
  }
public:
  // The socket owner closes matching live streams when this fires. Guards also
  // enforce the lease independently if the event loop has not polled yet.
  std::function<void(uint128_t)> onSessionClosed;
  explicit ProdigyCousinSessionClient(uint128_t containerUUID) : state(std::make_shared<State>())
  { state->containerUUID = containerUUID; }
  ProdigyCousinSessionClient(const ProdigyCousinSessionClient&) = delete;
  ProdigyCousinSessionClient& operator=(const ProdigyCousinSessionClient&) = delete;

  void expire()
  {
    state->advanceRetirements(Time::now<TimeResolution::ms>());
    std::vector<uint128_t> expired;
    for (auto it = state->leases.begin(); it != state->leases.end();) {
      if ((*it)->current()) { ++it; continue; }
      expired.push_back((*it)->command.session.sessionUUID);
      state->retire((*it)->command.session.sessionUUID, (*it)->command.session.route.authorizedRoute.expiresAtMs);
      (*it)->revoke(); it = state->leases.erase(it);
    }
    for (auto session : expired) if (onSessionClosed) onSessionClosed(session);
  }
  bool applyCommand(const ProdigyCousinSessionLocalCommand& command)
  {
    if (!prodigyCousinSessionLocalCommandValid(command) || state->containerUUID == 0) return false;
    if (command.kind == ProdigyCousinSessionLocalKind::reject) return true;
    const auto& session = command.session;
    state->advanceRetirements(Time::now<TimeResolution::ms>());
    if (command.kind != ProdigyCousinSessionLocalKind::revoke && session.route.authorizedRoute.expiresAtMs != 0 &&
        session.route.authorizedRoute.expiresAtMs <= state->retirementNowFloorMs) return false;
    if ((command.localHalf == CousinRouteHalf::source ? session.sourceContainerUUID :
         session.destination.containerUUID) != state->containerUUID) return false;
    expire();
    auto found = std::find_if(state->leases.begin(), state->leases.end(), [&](const auto& lease) {
      return lease->command.session.sessionUUID == session.sessionUUID;
    });
    if (command.kind == ProdigyCousinSessionLocalKind::revoke) {
      if (found == state->leases.end()) { state->retire(session.sessionUUID, session.route.authorizedRoute.expiresAtMs); return true; }
      if ((*found)->command.localHalf != command.localHalf || command.leaseGeneration != (*found)->command.leaseGeneration ||
          !prodigyCousinSessionExact((*found)->command.session, session)) return false;
      state->retire(session.sessionUUID, session.route.authorizedRoute.expiresAtMs);
      (*found)->revoke(); state->leases.erase(found);
      if (onSessionClosed) onSessionClosed(session.sessionUUID);
      return true;
    }
    if (found != state->leases.end()) {
      auto& lease = **found;
      if (command.kind != ProdigyCousinSessionLocalKind::renew || !lease.current() ||
          lease.command.leaseGeneration == UINT64_MAX || command.leaseGeneration != lease.command.leaseGeneration + 1 ||
          command.localHalf != lease.command.localHalf || !prodigyCousinSessionExact(lease.command.session, session) ||
          command.canonicalContext != lease.command.canonicalContext ||
          command.protocolVersion != lease.command.protocolVersion ||
          !command.authenticatedSourceAddress.equals(lease.command.authenticatedSourceAddress) ||
          CRYPTO_memcmp(command.psk.data(), lease.command.psk.data(), command.psk.size()) != 0) return false;
      lease.command.leaseGeneration = command.leaseGeneration;
      lease.deadline = Time::msSinceBoot() + command.validForMs;
      return true;
    }
    if (command.kind == ProdigyCousinSessionLocalKind::renew || command.leaseGeneration != 1 ||
        state->leases.size() >= ProdigyCousinSessionMaximumRecords || state->legacyRetiredCapacityExhausted ||
        state->retiredCapacityBarrierUntilMs > state->retirementNowFloorMs || state->retired(session.sessionUUID)) return false;
    if (command.localHalf == CousinRouteHalf::source) {
      for (const auto& lease : state->leases)
        if (lease->command.localHalf == CousinRouteHalf::source &&
            lease->command.session.sourceBindingNonce == session.sourceBindingNonce &&
            prodigyCousinSourcePermissionsConflict(session.sourcePermission, lease->command.session.sourcePermission)) return false;
    }
    auto lease = std::make_shared<ProdigyCousinSessionLease>();
    lease->command = command; lease->deadline = Time::msSinceBoot() + command.validForMs;
    state->leases.push_back(std::move(lease));
    return true;
  }

  // Call before registering the descriptor or asking Ring to connect. The
  // allocated Whitehole source tuple is part of both admission and the KDF.
  bool prepareOutbound(uint128_t sessionUUID, ProdigyCousinSessionStream& stream)
  {
    expire();
    if (stream.isFixedFile || stream.transportEncryptionEnabled()) return false;
    auto found = std::find_if(state->leases.begin(), state->leases.end(), [&](const auto& lease) {
      return lease->command.session.sessionUUID == sessionUUID;
    });
    if (found == state->leases.end() || (*found)->claimed ||
        (*found)->command.localHalf != CousinRouteHalf::source) return false;
    auto lease = *found;
    const auto& session = lease->command.session;
    stream.setIPVersion(AF_INET6); stream.setNonBlocking();
    stream.setSaddr(session.sourceAddress, session.sourceTCPPort);
    stream.setDaddr(session.destination.publicAddress, session.destination.publicTCPPort);
    // Ring's later direct fixed-file close has no ordinary descriptor through
    // which to configure this. Set the socket-wide abortive-close policy first.
    if (stream.fd < 0 || !stream.configureAbortiveClose(stream.fd) ||
        !Ring::bindSourceAddressBeforeFixedFileInstall(&stream)) return false;
    lease->claimed = true; stream.lease = lease; stream.resolving = false;
    std::weak_ptr<ProdigyCousinSessionLease> weak = lease;
    const bool prepared = stream.beginTransportAEGISWithPrelude(false, state->containerUUID,
        prelude(sessionUUID, CousinRouteHalf::source),
        [weak](const String& peer, std::array<uint8_t, 32>& key, String& context, uint128_t& peerUUID) {
          auto lease = weak.lock();
          if (!lease || !lease->current() ||
              peer != prelude(lease->command.session.sessionUUID, CousinRouteHalf::destination)) return false;
          key = lease->command.psk; context = lease->command.canonicalContext;
          peerUUID = lease->command.session.destination.containerUUID; return true;
        });
    if (prepared) stream.resolvedSessionUUID = sessionUUID;
    return prepared;
  }

  // Initialize the same authenticated session codec over an already-connected
  // AF_UNIX carrier endpoint.  The caller owns that descriptor (normally one
  // end of Neuron's bounded socketpair); this method deliberately performs no
  // IPv6 bind, connect, listener, or peer-address check.
  bool prepareReverseOutbound(uint128_t sessionUUID, ProdigyCousinSessionStream& stream)
  {
    expire();
    if (state->containerUUID == 0 || stream.fd < 0 || stream.isFixedFile || stream.transportEncryptionEnabled()) return false;
    int domain = 0; socklen_t domainLength = sizeof(domain);
    int type = 0; socklen_t typeLength = sizeof(type);
    if (getsockopt(stream.fd, SOL_SOCKET, SO_DOMAIN, &domain, &domainLength) != 0 || domainLength != sizeof(domain) ||
        getsockopt(stream.fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) != 0 || typeLength != sizeof(type) ||
        domain != AF_UNIX || type != SOCK_STREAM) return false;
    auto found = std::find_if(state->leases.begin(), state->leases.end(), [&](const auto& lease) {
      return lease->command.session.sessionUUID == sessionUUID;
    });
    if (found == state->leases.end() || (*found)->claimed || (*found)->carrierRetired || (*found)->command.localHalf != CousinRouteHalf::source ||
        !prodigyCousinReverseCarrierSessionValid((*found)->command.session)) return false;
    auto lease = *found; lease->claimed = true; stream.lease = lease; stream.resolving = false;
    std::weak_ptr<ProdigyCousinSessionLease> weak = lease;
    const bool prepared = stream.beginTransportAEGISWithPrelude(false, state->containerUUID,
        prelude(sessionUUID, CousinRouteHalf::source),
        [weak](const String& peer, std::array<uint8_t, 32>& key, String& context, uint128_t& peerUUID) {
          auto lease = weak.lock();
          if (!lease || !lease->current() || peer != prelude(lease->command.session.sessionUUID, CousinRouteHalf::destination)) return false;
          key = lease->command.psk; context = lease->command.canonicalContext;
          peerUUID = lease->command.session.destination.containerUUID; return true;
        });
    if (prepared) stream.resolvedSessionUUID = sessionUUID;
    else { lease->claimed = false; stream.lease.reset(); }
    return prepared;
  }

  bool prepareReverseInbound(uint128_t sessionUUID, ProdigyCousinSessionStream& stream)
  {
    expire();
    if (state->containerUUID == 0 || stream.fd < 0 || stream.isFixedFile || stream.transportEncryptionEnabled()) return false;
    int domain = 0; socklen_t domainLength = sizeof(domain);
    int type = 0; socklen_t typeLength = sizeof(type);
    if (getsockopt(stream.fd, SOL_SOCKET, SO_DOMAIN, &domain, &domainLength) != 0 || domainLength != sizeof(domain) ||
        getsockopt(stream.fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) != 0 || typeLength != sizeof(type) ||
        domain != AF_UNIX || type != SOCK_STREAM) return false;
    auto found = std::find_if(state->leases.begin(), state->leases.end(), [&](const auto& lease) {
      return lease->command.session.sessionUUID == sessionUUID;
    });
    if (found == state->leases.end() || (*found)->claimed || (*found)->carrierRetired || (*found)->command.localHalf != CousinRouteHalf::destination ||
        !prodigyCousinReverseCarrierSessionValid((*found)->command.session)) return false;
    auto lease = *found; lease->claimed = true; stream.lease = lease; stream.resolving = false;
    std::weak_ptr<ProdigyCousinSessionLease> weak = lease;
    const bool prepared = stream.beginTransportAEGISWithPrelude(true, state->containerUUID,
        prelude(sessionUUID, CousinRouteHalf::destination),
        [weak](const String& peer, std::array<uint8_t, 32>& key, String& context, uint128_t& peerUUID) {
          auto lease = weak.lock();
          if (!lease || !lease->current() || peer != prelude(lease->command.session.sessionUUID, CousinRouteHalf::source)) return false;
          key = lease->command.psk; context = lease->command.canonicalContext;
          peerUUID = lease->command.session.sourceContainerUUID; return true;
        });
    if (prepared) stream.resolvedSessionUUID = sessionUUID;
    else { lease->claimed = false; stream.lease.reset(); }
    return prepared;
  }

  // Release the one-stream claim after an authenticated carrier FIN/reset or
  // local AF_UNIX failure. This retires the exact carrier generation; a fresh
  // Brain command (new UUID or generation) is required before reconnecting.
  bool releaseReverseCarrier(ProdigyCousinSessionStream& stream)
  {
    auto lease = stream.lease.lock();
    if (!lease || !lease->current() || !prodigyCousinReverseCarrierSessionValid(lease->command.session) ||
        stream.resolvedSessionUUID != lease->command.session.sessionUUID) return false;
    lease->claimed = false; lease->carrierRetired = true; stream.lease.reset(); stream.observationLifetime.reset(); stream.resolvedSessionUUID = 0;
    return true;
  }

  // observedPeer must be the accepted peer returned by the socket/Ring owner,
  // never a value decoded from the peer's public lookup hint.
  bool prepareInbound(ProdigyCousinSessionStream& stream, const sockaddr_storage& observedPeer, socklen_t length)
  {
    expire();
    if (state->containerUUID == 0 || stream.transportEncryptionEnabled() ||
        length < sizeof(sockaddr_in6) || observedPeer.ss_family != AF_INET6) return false;
    // Direct accepted-descriptor owners retain this fd until their Ring
    // handoff. Configure the socket before that handoff as on the source path.
    if (!stream.isFixedFile && stream.fd >= 0 && !stream.configureAbortiveClose(stream.fd)) return false;
    stream.resolving = true; stream.pendingDeadline = Time::msSinceBoot() + ProdigyCousinSessionPendingMs;
    std::weak_ptr<State> weak = state;
    return stream.beginTransportAEGISWithDeferredServerPrelude(state->containerUUID,
        [weak, &stream, observedPeer, length](const String& peer, String& local, std::array<uint8_t, 32>& key,
                                           String& context, uint128_t& peerUUID) {
          auto owner = weak.lock(); uint128_t sessionUUID = 0;
          if (!owner || !readPrelude(peer, sessionUUID)) return false;
          for (auto& lease : owner->leases) {
            if (lease->command.session.sessionUUID != sessionUUID) continue;
            if (!lease->current() || lease->claimed || lease->command.localHalf != CousinRouteHalf::destination ||
                !observedSourceMatches(observedPeer, length, lease->command)) return false;
            lease->claimed = true; stream.lease = lease;
            stream.resolvedSessionUUID = sessionUUID; stream.resolving = false;
            key = lease->command.psk; context = lease->command.canonicalContext;
            peerUUID = lease->command.session.sourceContainerUUID;
            local = prelude(sessionUUID, CousinRouteHalf::destination); return true;
          }
          return false;
        });
  }
};
