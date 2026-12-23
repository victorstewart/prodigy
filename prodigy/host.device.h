#pragma once

// The machine's own network device. A Neuron or Brain configures it and
// always runs on Linux. Mothership also builds for macOS and only names the
// types, so there a device has no addresses.

#ifdef __linux__
#include <networking/eth.h>
#else
#include <cstdint>
#include <services/prodigy.h>

class BPFProgram;

class EthDevice {
public:

  String name;
  uint32_t ifidx = 0;
  uint32_t mtu = 0;
  uint8_t mac[6] = {};

  void setDevice(const String& device) { name.assign(device); }
  uint32_t getPrivate4(void) { return 0; }
  uint32_t getPrivate4Gateway(uint32_t) { return 0; }
};
#endif
