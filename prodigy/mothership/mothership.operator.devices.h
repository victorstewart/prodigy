#pragma once

// The enrollment link a new device scans. It carries where the cluster is,
// which key it must prove, and the invitation's one-time secret. The link
// alone enrolls nothing: an administrator still approves the device.

#include <cstdint>
#include <string>
#include <prodigy/operator.devices.h>
#include <prodigy/mothership/mothership.cluster.types.h>

static inline std::string mothershipBase64URL(const uint8_t *bytes, size_t size)
{
  static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  uint32_t bits = 0;
  int count = 0;
  for (size_t index = 0; index < size; ++index)
  {
    bits = (bits << 8) | bytes[index];
    for (count += 8; count >= 6; count -= 6) out += alphabet[(bits >> (count - 6)) & 63];
  }
  if (count > 0) out += alphabet[(bits << (6 - count)) & 63];
  return out;
}

static inline std::string mothershipPercentEncode(const String& text)
{
  static constexpr char hex[] = "0123456789ABCDEF";
  std::string out;
  for (uint64_t index = 0; index < text.size(); ++index)
  {
    const uint8_t byte = text.data()[index];
    if ((byte >= '0' && byte <= '9') || (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
        byte == '-' || byte == '_' || byte == '.' || byte == '~') out += char(byte);
    else { out += '%'; out += hex[byte >> 4]; out += hex[byte & 15]; }
  }
  return out;
}

// prodigy-enroll:?v=1&c=<cluster UUID>&k=<cluster public key>&i=<invitation>
//   &s=<secret>&e=<expiry ms>&n=<cluster name>&a=<[v6]:port,...>
// Binary values are unpadded base64url. The endpoint address comes first, then
// each Brain's public addresses: every Brain listens on the endpoint port and
// relays to the master, so a device keeps a path when one address is down.
static inline std::string mothershipEnrollmentLink(const MothershipProdigyCluster& cluster, const OperatorDeviceAccess& invitation)
{
  constexpr uint32_t maximumAddresses = 6;
  std::array<uint8_t, 16> uuid = {}, id = {};
  prodigyManagementPut128(uuid.data(), cluster.clusterUUID);
  prodigyManagementPut128(id.data(), invitation.id);
  String endpoint = {};
  mothershipManagementEndpointText(cluster.managementEndpoint, endpoint);
  std::string addresses(reinterpret_cast<const char *>(endpoint.data()), endpoint.size());
  uint32_t count = 1;
  for (const ClusterMachine& machine : cluster.topology.machines)
  {
    if (!machine.isBrain) continue;
    for (const ClusterMachineAddress& address : machine.addresses.publicAddresses)
    {
      if (address.address.size() == 0 || count >= maximumAddresses) continue;
      const std::string text(reinterpret_cast<const char *>(address.address.data()), address.address.size());
      const std::string entry = (text.find(':') != std::string::npos ? "[" + text + "]" : text) + ":" +
          std::to_string(cluster.managementEndpoint.port);
      if (("," + addresses + ",").find("," + entry + ",") != std::string::npos) continue;
      addresses += "," + entry;
      ++count;
    }
  }
  return "prodigy-enroll:?v=1&c=" + mothershipBase64URL(uuid.data(), uuid.size()) +
         "&k=" + mothershipBase64URL(cluster.managementEndpoint.clusterStaticPublicKey.data(), 32) +
         "&i=" + mothershipBase64URL(id.data(), id.size()) + "&s=" + mothershipBase64URL(invitation.secret.data(), 32) +
         "&e=" + std::to_string(invitation.expiresAtMs) + "&n=" + mothershipPercentEncode(cluster.name) + "&a=" + addresses;
}
