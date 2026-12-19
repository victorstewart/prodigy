#include <prodigy/iaas/runtime/runtime.h>
#include <prodigy/neuron/bgp.runtime.h>
#include <networking/bgp.h>
#include <services/debug.h>

#include <cstdio>
#include <cstring>
#include <vector>
#ifdef __linux__
#include <sys/socket.h>
#include <unistd.h>
#endif

// RFC 4271 wire format, session timers and Neuron BGP reconfiguration.
// Nothing here opens a BGP connection: sockets are created only to observe
// TCP-MD5 configuration on a socket that is never connected.

static int failed = 0;

static void expect(bool condition, const char *name)
{
  if (condition) basics_log("PASS: %s\n", name);
  else
  {
    std::fprintf(stderr, "FAIL: %s\n", name);
    failed += 1;
  }
}

class SessionHub final : public BGPHub {
public:
  void hasShutdownBGP(void) override {}
};

static RingDispatcher dispatcher;
static SessionHub sessionHub;

// A peer whose failure path may close it needs a fixed-file socket on a live
// ring; nothing is connected and close completions are never reaped.
static BGPPeer *ringPeer(void)
{
  BGPPeer *peer = new BGPPeer();
  peer->is6 = true;
  peer->setIPVersion(AF_INET6);
  if (peer->fd < 0) return peer;
  RingDispatcher::installMultiplexee(peer, &sessionHub);
  Ring::installFDIntoFixedFileSlot(peer);
  return peer;
}

static bool wireEquals(BGPPeer& peer, const std::vector<uint8_t>& expected)
{
  return peer.wBuffer.outstandingBytes() == expected.size() &&
      std::memcmp(peer.wBuffer.pHead(), expected.data(), expected.size()) == 0;
}

static std::vector<uint8_t> openMessage(uint16_t asn, uint16_t holdTime)
{
  std::vector<uint8_t> open(16, 0xff);
  open.insert(open.end(), {0x00, 0x1d, 0x01, 0x04, uint8_t(asn >> 8), uint8_t(asn),
                           uint8_t(holdTime >> 8), uint8_t(holdTime), 0x0a, 0x00, 0x00, 0x01, 0x00});
  return open;
}

static void testIPv4WithdrawalEncoding(void)
{
  BGPPeer peer = {};
  peer.is6 = false;
  peer.state = BGPState::established;
  peer.withdrawPrefix(IPPrefix("10.1.0.0", false, 16));

  std::vector<uint8_t> expected(16, 0xff);
  expected.insert(expected.end(), {0x00, 0x1a, 0x02, 0x00, 0x03, 0x10, 0x0a, 0x01, 0x00, 0x00});
  expect(wireEquals(peer, expected), "bgp_ipv4_withdrawal_carries_withdrawn_routes_length");
  expect(peer.wBuffer.outstandingBytes() == expected.size() &&
             BGPPeer::updateFramingError(peer.wBuffer.pHead(), uint16_t(expected.size())) == 0,
         "bgp_ipv4_withdrawal_passes_update_framing_validation");

  BGPPeer host = {};
  host.is6 = false;
  host.state = BGPState::established;
  host.withdrawPrefix(IPPrefix("192.0.2.7", false, 32));
  std::vector<uint8_t> expectedHost(16, 0xff);
  expectedHost.insert(expectedHost.end(), {0x00, 0x1c, 0x02, 0x00, 0x05, 0x20, 0xc0, 0x00, 0x02, 0x07, 0x00, 0x00});
  expect(wireEquals(host, expectedHost), "bgp_ipv4_host_withdrawal_carries_withdrawn_routes_length");
}

static void testOpenNegotiatesHoldTime(void)
{
  auto receiveOpen = [](uint16_t holdTime, BGPPeer& peer) {
    peer.is6 = true;
    peer.peerASN = 64512;
    peer.state = BGPState::opensent;
    peer.startSessionTimers(0);
    const std::vector<uint8_t> open = openMessage(64512, holdTime);
    peer.rBuffer.append(open.data(), open.size());
    return peer.handleMessage();
  };

  BGPPeer shorter = {};
  expect(receiveOpen(90, shorter) && shorter.state == BGPState::openconfirm && shorter.negotiatedHoldTimeSeconds == 90,
         "bgp_open_negotiates_smaller_peer_hold_time");

  BGPPeer longer = {};
  expect(receiveOpen(600, longer) && longer.negotiatedHoldTimeSeconds == BGPPeer::localHoldTimeSeconds,
         "bgp_open_keeps_local_hold_time_when_peer_offers_more");

  BGPPeer zero = {};
  expect(receiveOpen(0, zero) && zero.negotiatedHoldTimeSeconds == 0 &&
             zero.evaluateSessionTimers(1'000'000'000) == BGPSessionTimerAction::none,
         "bgp_zero_hold_time_disables_session_timers");

  BGPPeer *invalid = ringPeer();
  expect(invalid->fd >= 0 && !receiveOpen(2, *invalid) && invalid->state == BGPState::failed &&
             invalid->receiveErrorCode == 2 && invalid->receiveErrorSubcode == 6,
         "bgp_open_rejects_unacceptable_hold_time");
}

static void testSessionTimers(void)
{
  BGPPeer peer = {};
  peer.state = BGPState::established;
  expect(peer.evaluateSessionTimers(1'000'000) == BGPSessionTimerAction::none,
         "bgp_session_timers_idle_before_connect");

  peer.startSessionTimers(1'000);
  peer.negotiatedHoldTimeSeconds = 90;
  expect(peer.evaluateSessionTimers(30'999) == BGPSessionTimerAction::none, "bgp_keepalive_waits_one_third_hold_time");
  expect(peer.evaluateSessionTimers(31'000) == BGPSessionTimerAction::sendKeepalive, "bgp_keepalive_due_at_one_third_hold_time");

  peer.lastKeepaliveSentMs = 61'000;
  expect(peer.evaluateSessionTimers(90'999) == BGPSessionTimerAction::none, "bgp_hold_timer_not_expired_before_hold_time");
  expect(peer.evaluateSessionTimers(91'000) == BGPSessionTimerAction::holdTimerExpired, "bgp_silent_peer_expires_hold_timer");

  peer.lastReceivedMs = 85'000;
  expect(peer.evaluateSessionTimers(91'000) == BGPSessionTimerAction::sendKeepalive, "bgp_received_message_restarts_hold_timer");

  BGPPeer opening = {};
  opening.state = BGPState::opensent;
  opening.startSessionTimers(0);
  expect(opening.evaluateSessionTimers(239'999) == BGPSessionTimerAction::none &&
             opening.evaluateSessionTimers(240'000) == BGPSessionTimerAction::holdTimerExpired,
         "bgp_unanswered_open_expires_large_hold_timer");

  BGPPeer closing = {};
  closing.state = BGPState::failed;
  closing.startSessionTimers(0);
  expect(closing.evaluateSessionTimers(1'000'000) == BGPSessionTimerAction::none, "bgp_failed_session_has_no_timer_action");

  BGPPeer *silent = ringPeer();
  silent->state = BGPState::established;
  silent->startSessionTimers(0);
  silent->expireHoldTimer();
  std::vector<uint8_t> notification(16, 0xff);
  notification.insert(notification.end(), {0x00, 0x15, 0x03, 0x04, 0x00});
  expect(silent->state == BGPState::failed && !silent->sessionTimersRunning && Ring::socketIsClosing(silent),
         "bgp_hold_expiry_fails_and_closes_session");
  expect(wireEquals(*silent, notification), "bgp_hold_expiry_queues_hold_timer_expired_notification");
}

static void testKeepaliveRestartsHoldTimerWithoutEcho(void)
{
  BGPPeer peer = {};
  peer.state = BGPState::established;
  peer.startSessionTimers(0);
  const uint8_t keepalive[19] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x13, 0x04};
  peer.rBuffer.append(keepalive, sizeof(keepalive));
  const bool handled = peer.handleMessage();
  expect(handled && peer.state == BGPState::established && peer.lastReceivedMs > 0 && peer.wBuffer.outstandingBytes() == 0,
         "bgp_established_keepalive_restarts_hold_timer_without_echo");
}

#ifdef __linux__
static void testMD5FailureBlocksReconnect(void)
{
  BGPPeer peer = {};
  peer.is6 = false;
  peer.setIPVersion(AF_INET);
  peer.setDaddr(IPAddress("127.0.0.1", false), 179);
  expect(peer.fd >= 0 && peer.socketReadyToConnect(), "bgp_peer_without_md5_is_ready_to_connect");

  // A destination of the wrong family makes the kernel reject TCP_MD5SIG,
  // standing in for any key-installation failure.
  String key;
  key.assign("secret");
  (void)peer.setMD5Password(key);
  peer.daddr_storage.ss_family = AF_INET6;
  peer.recreateSocket();
  expect(peer.fd >= 0 && peer.md5ConfigurationFailed && !peer.socketReadyToConnect(),
         "bgp_md5_failure_on_socket_recreation_blocks_connect");

  BGPPeer fresh = {};
  fresh.is6 = false;
  fresh.setIPVersion(AF_INET);
  fresh.setDaddr(IPAddress("127.0.0.1", false), 179);
  fresh.daddr_storage.ss_family = AF_INET6;
  expect(!fresh.setMD5Password(key) && !fresh.socketReadyToConnect(),
         "bgp_md5_failure_on_first_socket_blocks_connect");
  if (peer.fd >= 0) ::close(peer.fd);
  peer.fd = -1;
  if (fresh.fd >= 0) ::close(fresh.fd);
  fresh.fd = -1;
}
#endif

static NeuronBGPPeerConfig peerConfig(const char *address, NeuronBGPPeerScope scope, const char *md5 = "")
{
  NeuronBGPPeerConfig peer;
  peer.peerASN = 64512;
  peer.peerAddress = IPAddress(address, true);
  peer.sourceAddress = IPAddress("2001:db8::10", true);
  peer.md5Password.assign(md5);
  peer.scope = scope;
  return peer;
}

static void testReconfigurePlan(void)
{
  NeuronBGPConfig initial;
  initial.enabled = true;
  initial.ourBGPID = 7;
  initial.nextHop6 = IPAddress("2001:db8::10", true);
  initial.peers.push_back(peerConfig("2001:db8::1", NeuronBGPPeerScope::upstreamPublic, "a"));
  initial.peers.push_back(peerConfig("2001:db8::2", NeuronBGPPeerScope::upstreamPublic));

  NeuronBGPReconfigurePlan first = neuronBGPPlanReconfigure(NeuronBGPConfig(), false, initial);
  expect(first.apply && first.removeCurrentPeers.empty() && first.addNextPeers.size() == 2 && first.reannounce,
         "bgp_first_enabled_configuration_adds_every_peer");

  NeuronBGPReconfigurePlan same = neuronBGPPlanReconfigure(initial, true, initial);
  expect(!same.apply, "bgp_unchanged_refresh_keeps_sessions");

  NeuronBGPConfig rekeyed = initial;
  rekeyed.peers[0].md5Password.assign("b");
  NeuronBGPReconfigurePlan rekey = neuronBGPPlanReconfigure(initial, true, rekeyed);
  expect(rekey.apply && rekey.removeCurrentPeers.size() == 1 && rekey.removeCurrentPeers[0] == 0 &&
             rekey.addNextPeers.size() == 1 && rekey.addNextPeers[0] == 0,
         "bgp_md5_rotation_replaces_only_that_session");

  NeuronBGPConfig moved = initial;
  moved.peers[1] = peerConfig("2001:db8::3", NeuronBGPPeerScope::upstreamPublic);
  NeuronBGPReconfigurePlan move = neuronBGPPlanReconfigure(initial, true, moved);
  expect(move.apply && move.removeCurrentPeers.size() == 1 && move.removeCurrentPeers[0] == 1 &&
             move.addNextPeers.size() == 1 && move.addNextPeers[0] == 1,
         "bgp_peer_change_withdraws_old_and_adds_new_session");

  NeuronBGPConfig renumbered = initial;
  renumbered.nextHop6 = IPAddress("2001:db8::20", true);
  NeuronBGPReconfigurePlan renumber = neuronBGPPlanReconfigure(initial, true, renumbered);
  expect(renumber.apply && renumber.reannounce && renumber.removeCurrentPeers.empty() && renumber.addNextPeers.empty(),
         "bgp_next_hop_change_reannounces_without_reconnecting");

  NeuronBGPConfig newIdentity = initial;
  newIdentity.ourBGPID = 8;
  NeuronBGPReconfigurePlan identity = neuronBGPPlanReconfigure(initial, true, newIdentity);
  expect(identity.removeCurrentPeers.size() == 2 && identity.addNextPeers.size() == 2,
         "bgp_identifier_change_replaces_every_session");

  NeuronBGPConfig disabled;
  NeuronBGPReconfigurePlan off = neuronBGPPlanReconfigure(initial, true, disabled);
  expect(!off.apply, "bgp_transient_disabled_refresh_keeps_running_sessions");
}

// Session timers must run on the boot clock. A wall-clock reading here is
// ~1.7e12 ms, far outside the boot-clock window the stamps must fall in.
static void testSessionTimersUseBootClock(void)
{
  BGPPeer peer = {};
  peer.state = BGPState::established;
  peer.startSessionTimers(0);
  const uint8_t keepalive[19] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x13, 0x04};
  peer.rBuffer.append(keepalive, sizeof(keepalive));
  const int64_t receiveStart = Time::msSinceBoot();
  (void)peer.handleMessage();
  const int64_t receiveEnd = Time::msSinceBoot();
  expect(peer.lastReceivedMs >= receiveStart && peer.lastReceivedMs <= receiveEnd, "bgp_hold_timer_restarts_on_boot_clock");

  BGPPeer *sender = ringPeer();
  sender->state = BGPState::established;
  sender->startSessionTimers(0);
  const int64_t sendStart = Time::msSinceBoot();
  sender->sendKeepalive();
  const int64_t sendEnd = Time::msSinceBoot();
  expect(sender->lastKeepaliveSentMs >= sendStart && sender->lastKeepaliveSentMs <= sendEnd, "bgp_keepalive_timer_runs_on_boot_clock");
}

int main(void)
{
  Ring::interfacer = &dispatcher;
  Ring::lifecycler = &dispatcher;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(64, 128, 64, 48, -1, -1, 0);

  testIPv4WithdrawalEncoding();
  testOpenNegotiatesHoldTime();
  testSessionTimers();
  testKeepaliveRestartsHoldTimerWithoutEcho();
  testSessionTimersUseBootClock();
#ifdef __linux__
  testMD5FailureBlocksReconnect();
#endif
  testReconfigurePlan();
  return failed == 0 ? 0 : 1;
}
