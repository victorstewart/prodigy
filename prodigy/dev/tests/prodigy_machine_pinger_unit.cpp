#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>

class MachineBase {
public:

  uint32_t private4 = 0;
};

#include <pinger.h>
#include <services/debug.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    basics_log("%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  }
};

class FakeRing {
public:

  TimeoutPacket *packet = nullptr;
  uint32_t queues = 0;
  uint32_t cancellations = 0;

  static void queue(void *context, TimeoutPacket *packet)
  {
    FakeRing& ring = *static_cast<FakeRing *>(context);
    ring.packet = packet;
    ring.queues += 1;
  }

  static void cancel(void *context, TimeoutPacket *packet)
  {
    FakeRing& ring = *static_cast<FakeRing *>(context);
    if (ring.packet == packet)
    {
      ring.cancellations += 1;
    }
  }

  MachinePingerTimer::Submission submission(void)
  {
    return {this, queue, cancel};
  }

  void complete(int result)
  {
    TimeoutPacket *completed = packet;
    if (result != -ETIME)
    {
      packet = nullptr;
    }
    static_cast<RingInterface *>(completed->originator)->timeoutHandler(completed, result);
  }
};

struct TimerOutcome {

  uint32_t ticks = 0;
  uint32_t failures = 0;
  int lastFailure = 0;
};

static void recordTick(void *context)
{
  static_cast<TimerOutcome *>(context)->ticks += 1;
}

static void recordFailure(void *context, int result)
{
  TimerOutcome& outcome = *static_cast<TimerOutcome *>(context);
  outcome.failures += 1;
  outcome.lastFailure = result;
}

static void testSerializedCancelAndRestart(TestSuite& suite)
{
  FakeRing ring;
  TimerOutcome outcome;
  MachinePingerTimer timer(
      ring.submission(),
      &outcome,
      recordTick,
      recordFailure,
      250);

  timer.start();
  timer.start();
  suite.expect(ring.queues == 1, "machine_pinger_first_work_arms_once");

  ring.complete(-ETIME);
  ring.complete(-ETIME);
  suite.expect(outcome.ticks == 2, "machine_pinger_normal_multishot_ticks_advance");
  suite.expect(ring.queues == 1, "machine_pinger_normal_multishot_ticks_do_not_rearm");

  timer.stop();
  timer.stop();
  suite.expect(timer.isCancelling(), "machine_pinger_last_work_enters_cancelling");
  suite.expect(ring.cancellations == 1, "machine_pinger_last_work_cancels_once");

  timer.start();
  ring.complete(-ETIME);
  suite.expect(ring.queues == 1, "machine_pinger_restart_waits_for_cancel_terminal");
  suite.expect(outcome.ticks == 2, "machine_pinger_cancelling_tick_is_ignored");

  ring.complete(-ECANCELED);
  suite.expect(ring.queues == 2, "machine_pinger_cancel_terminal_arms_one_replacement");
  suite.expect(timer.isCancelling() == false, "machine_pinger_replacement_is_armed");

  timer.stop();
  ring.complete(-ECANCELED);
  suite.expect(timer.isIdle(), "machine_pinger_terminal_cancel_reaches_idle");
}

static void testUnexpectedTerminalFailsClosed(TestSuite& suite)
{
  FakeRing ring;
  TimerOutcome outcome;
  MachinePingerTimer timer(
      ring.submission(),
      &outcome,
      recordTick,
      recordFailure,
      250);

  timer.start();
  ring.complete(-EINVAL);

  suite.expect(timer.isIdle(), "machine_pinger_unexpected_terminal_reaches_idle");
  suite.expect(ring.queues == 1, "machine_pinger_unexpected_terminal_does_not_rearm");
  suite.expect(outcome.ticks == 0, "machine_pinger_unexpected_terminal_is_not_a_tick");
  suite.expect(
      outcome.failures == 1 && outcome.lastFailure == -EINVAL,
      "machine_pinger_unexpected_terminal_reports_exact_error");
}

static void testDestructionKeepsCompletionAlive(TestSuite& suite)
{
  FakeRing ring;
  TimerOutcome outcome;
  auto *timer = new MachinePingerTimer(
      ring.submission(),
      &outcome,
      recordTick,
      recordFailure,
      250);

  timer->start();
  delete timer;

  suite.expect(ring.cancellations == 1, "machine_pinger_destruction_cancels_live_multishot");
  suite.expect(ring.packet != nullptr, "machine_pinger_completion_outlives_owner");
  ring.complete(-ECANCELED);
  suite.expect(ring.packet == nullptr, "machine_pinger_orphan_completion_is_terminally_reclaimed");
  suite.expect(outcome.ticks == 0, "machine_pinger_orphan_completion_never_calls_owner");
  suite.expect(outcome.failures == 0, "machine_pinger_orphan_completion_never_reports_to_owner");
}

static void testDestructionDoesNotRecancel(TestSuite& suite)
{
  FakeRing ring;
  TimerOutcome outcome;
  auto *timer = new MachinePingerTimer(
      ring.submission(),
      &outcome,
      recordTick,
      recordFailure,
      250);

  timer->start();
  timer->stop();
  delete timer;

  suite.expect(ring.cancellations == 1, "machine_pinger_pending_cancel_is_not_duplicated");
  ring.complete(-ECANCELED);
  suite.expect(ring.packet == nullptr, "machine_pinger_pending_cancel_reclaims_orphan");
  suite.expect(outcome.failures == 0, "machine_pinger_pending_cancel_never_reports_to_owner");
}


static void testEchoRequestIsCompleteAndValid(TestSuite& suite)
{
  using Message = MachinePinger::ICMPMessage;
  Message message;
  // A recycled pool message keeps whatever the last user left behind.
  memset(message.payload(), 0xA5, sizeof(struct iphdr) + sizeof(struct icmphdr));
  message.setAddrLen(0);

  const uint32_t source = htonl(0x0A000001);
  const uint32_t destination = htonl(0x0A000002);
  MachinePinger::buildEchoRequest(message, source, destination, 0x1234, 7);

  const uint8_t *packet = message.payload();
  const struct iphdr *ip = reinterpret_cast<const struct iphdr *>(packet);
  const struct icmphdr *icmp = reinterpret_cast<const struct icmphdr *>(packet + sizeof(struct iphdr));
  suite.expect(message.payloadLen() == sizeof(struct iphdr) + sizeof(struct icmphdr),
               "machine_pinger_echo_request_payload_length");
  suite.expect(ip->version == 4 && ip->ihl == 5 && ip->protocol == IPPROTO_ICMP &&
                   ip->saddr == source && ip->daddr == destination,
               "machine_pinger_echo_request_ip_header");
  suite.expect(MachinePinger::internetChecksum(packet, sizeof(struct iphdr)) == 0,
               "machine_pinger_echo_request_ip_checksum_verifies");
  suite.expect(icmp->type == ICMP_ECHO && icmp->code == 0 && ntohs(icmp->un.echo.id) == 0x1234 &&
                   ntohs(icmp->un.echo.sequence) == 7,
               "machine_pinger_echo_request_icmp_fields_set_on_recycled_message");
  suite.expect(MachinePinger::internetChecksum(packet + sizeof(struct iphdr), sizeof(struct icmphdr)) == 0,
               "machine_pinger_echo_request_icmp_checksum_verifies");
  const struct sockaddr_in *address = message.address<struct sockaddr_in>();
  suite.expect(message.addressLen() == sizeof(struct sockaddr_in) && message.hdr.msg_name == &message.addr &&
                   address->sin_family == AF_INET && address->sin_addr.s_addr == destination,
               "machine_pinger_echo_request_sets_destination_address");

  // A known vector: RFC 1071's example words sum to 0xddf2 (complement 0x220d).
  const uint8_t words[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  const uint16_t checksum = MachinePinger::internetChecksum(words, sizeof(words));
  const uint8_t *checksumBytes = reinterpret_cast<const uint8_t *>(&checksum);
  suite.expect(checksumBytes[0] == 0x22 && checksumBytes[1] == 0x0d,
               "machine_pinger_checksum_is_stored_in_network_order");
}

static void testOnlyOurEchoRepliesCount(TestSuite& suite)
{
  uint8_t packet[sizeof(struct iphdr) + sizeof(struct icmphdr)] = {};
  struct iphdr *ip = reinterpret_cast<struct iphdr *>(packet);
  struct icmphdr *icmp = reinterpret_cast<struct icmphdr *>(packet + sizeof(struct iphdr));
  ip->version = 4;
  ip->ihl = 5;
  ip->protocol = IPPROTO_ICMP;
  ip->saddr = htonl(0x0A000002);
  icmp->type = ICMP_ECHOREPLY;
  icmp->code = 0;
  icmp->un.echo.id = htons(0x1234);

  uint32_t source = 0;
  suite.expect(MachinePinger::parseEchoReply(packet, sizeof(packet), 0x1234, source) && source == htonl(0x0A000002),
               "machine_pinger_accepts_own_echo_reply");
  suite.expect(MachinePinger::parseEchoReply(packet, sizeof(packet), 0x4321, source) == false,
               "machine_pinger_rejects_foreign_echo_identifier");
  icmp->type = ICMP_DEST_UNREACH;
  suite.expect(MachinePinger::parseEchoReply(packet, sizeof(packet), 0x1234, source) == false,
               "machine_pinger_rejects_non_echo_reply_icmp");
  icmp->type = ICMP_ECHO;
  suite.expect(MachinePinger::parseEchoReply(packet, sizeof(packet), 0x1234, source) == false,
               "machine_pinger_rejects_echo_request");
  icmp->type = ICMP_ECHOREPLY;
  suite.expect(MachinePinger::parseEchoReply(packet, sizeof(struct iphdr) + 4, 0x1234, source) == false,
               "machine_pinger_rejects_truncated_reply");
}

static void testRawSocketCarriesHeaderInclude(TestSuite& suite)
{
  MachinePinger pinger;
  if (pinger.fd < 0)
  {
    basics_log("SKIP: machine_pinger_raw_socket_sets_ip_hdrincl (no raw socket permission errno=%d)\n", errno);
    return;
  }
  suite.expect(pinger.enableHeaderInclude(), "machine_pinger_raw_socket_sets_ip_hdrincl");
}

int main(void)
{
  TestSuite suite;

  testSerializedCancelAndRestart(suite);
  testUnexpectedTerminalFailsClosed(suite);
  testDestructionKeepsCompletionAlive(suite);
  testDestructionDoesNotRecancel(suite);
  testEchoRequestIsCompleteAndValid(suite);
  testOnlyOurEchoRepliesCount(suite);
  testRawSocketCarriesHeaderInclude(suite);

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
