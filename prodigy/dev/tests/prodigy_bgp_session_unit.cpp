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

static bool wireEquals(BGPPeer& peer, const std::vector<uint8_t>& expected)
{
  return peer.wBuffer.outstandingBytes() == expected.size() &&
      std::memcmp(peer.wBuffer.pHead(), expected.data(), expected.size()) == 0;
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

int main(void)
{
  testIPv4WithdrawalEncoding();
  return failed == 0 ? 0 : 1;
}
