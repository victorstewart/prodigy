#include <prodigy/ingress.validation.h>
#include <prodigy/hot.retained.control.h>
#include <prodigy/pair.private.bgp.secret.h>
#include <prodigy/wire.h>
#include <prodigy/bundle.artifact.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <thread>
#include <unistd.h>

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
      String line;
      line.append("FAIL: "_ctv);
      line.append(name);
      line.append('\n');
      (void)write(STDERR_FILENO, line.data(), line.size());
      failed += 1;
    }
  }
};

static bool equalStringVector(const Vector<String>& lhs, const Vector<String>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); index += 1)
  {
    if (lhs[index].equal(rhs[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalIPAddressVector(const Vector<IPAddress>& lhs, const Vector<IPAddress>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); index += 1)
  {
    if (lhs[index].equals(rhs[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalTlsIdentity(const TlsIdentity& lhs, const TlsIdentity& rhs)
{
  return lhs.name.equal(rhs.name) &&
         lhs.generation == rhs.generation &&
         lhs.notBeforeMs == rhs.notBeforeMs &&
         lhs.notAfterMs == rhs.notAfterMs &&
         lhs.certPem.equal(rhs.certPem) &&
         lhs.keyPem.equal(rhs.keyPem) &&
         lhs.chainPem.equal(rhs.chainPem) &&
         equalStringVector(lhs.dnsSans, rhs.dnsSans) &&
         equalIPAddressVector(lhs.ipSans, rhs.ipSans) &&
         equalStringVector(lhs.tags, rhs.tags);
}

static bool equalApiCredential(const ApiCredential& lhs, const ApiCredential& rhs)
{
  if (lhs.name.equal(rhs.name) == false ||
      lhs.provider.equal(rhs.provider) == false ||
      lhs.generation != rhs.generation ||
      lhs.expiresAtMs != rhs.expiresAtMs ||
      lhs.activeFromMs != rhs.activeFromMs ||
      lhs.sunsetAtMs != rhs.sunsetAtMs ||
      lhs.material.equal(rhs.material) == false ||
      lhs.metadata.size() != rhs.metadata.size())
  {
    return false;
  }

  for (const auto& [key, value] : lhs.metadata)
  {
    auto it = rhs.metadata.find(key);
    if (it == rhs.metadata.end() || it->second.equal(value) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalTlsResumptionWormholeConfig(const TlsResumptionWormholeConfig& lhs, const TlsResumptionWormholeConfig& rhs)
{
  return equalStringVector(lhs.alpns, rhs.alpns) &&
         equalStringVector(lhs.sniNames, rhs.sniNames);
}

static bool equalWormholeDNSConfig(const WormholeDNSConfig& lhs, const WormholeDNSConfig& rhs)
{
  return lhs.provider.equal(rhs.provider) &&
         lhs.credentialName.equal(rhs.credentialName) &&
         lhs.zone.equal(rhs.zone) &&
         lhs.name.equal(rhs.name) &&
         lhs.type.equal(rhs.type) &&
         lhs.ttl == rhs.ttl &&
         lhs.allowSingleMachine == rhs.allowSingleMachine;
}

static bool equalTlsResumptionSnapshots(const Vector<TlsResumptionSnapshot>& lhs, const Vector<TlsResumptionSnapshot>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); index += 1)
  {
    if (prodigyTlsResumptionSnapshotsEqual(lhs[index], rhs[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalTlsResumptionApplyResult(const TlsResumptionApplyResult& lhs, const TlsResumptionApplyResult& rhs)
{
  return lhs.wormholeName.equal(rhs.wormholeName) &&
         lhs.generation == rhs.generation &&
         lhs.success == rhs.success &&
         lhs.failureReason.equal(rhs.failureReason);
}

static bool equalTlsIdentityApplyResult(const TlsIdentityApplyResult& lhs, const TlsIdentityApplyResult& rhs)
{
  return lhs.identityName.equal(rhs.identityName) &&
         lhs.generation == rhs.generation &&
         lhs.success == rhs.success &&
         lhs.failureReason.equal(rhs.failureReason);
}

static bool equalCredentialApplyAck(const CredentialApplyAck& lhs, const CredentialApplyAck& rhs)
{
  if (lhs.tlsResults.size() != rhs.tlsResults.size() ||
      lhs.resumptionResults.size() != rhs.resumptionResults.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.tlsResults.size(); index += 1)
  {
    if (equalTlsIdentityApplyResult(lhs.tlsResults[index], rhs.tlsResults[index]) == false)
    {
      return false;
    }
  }
  for (uint32_t index = 0; index < lhs.resumptionResults.size(); index += 1)
  {
    if (equalTlsResumptionApplyResult(lhs.resumptionResults[index], rhs.resumptionResults[index]) == false)
    {
      return false;
    }
  }
  return true;
}

static bool equalCredentialBundle(const CredentialBundle& lhs, const CredentialBundle& rhs)
{
  if (lhs.bundleGeneration != rhs.bundleGeneration ||
      lhs.tlsIdentities.size() != rhs.tlsIdentities.size() ||
      lhs.apiCredentials.size() != rhs.apiCredentials.size() ||
      equalTlsResumptionSnapshots(lhs.tlsResumptionSnapshots, rhs.tlsResumptionSnapshots) == false)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.tlsIdentities.size(); index += 1)
  {
    if (equalTlsIdentity(lhs.tlsIdentities[index], rhs.tlsIdentities[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.apiCredentials.size(); index += 1)
  {
    if (equalApiCredential(lhs.apiCredentials[index], rhs.apiCredentials[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalCredentialDelta(const CredentialDelta& lhs, const CredentialDelta& rhs)
{
  if (lhs.bundleGeneration != rhs.bundleGeneration ||
      lhs.updatedTls.size() != rhs.updatedTls.size() ||
      lhs.updatedApi.size() != rhs.updatedApi.size() ||
      equalTlsResumptionSnapshots(lhs.updatedResumptionSnapshots, rhs.updatedResumptionSnapshots) == false ||
      lhs.reason.equal(rhs.reason) == false ||
      equalStringVector(lhs.removedTlsNames, rhs.removedTlsNames) == false ||
      equalStringVector(lhs.removedApiNames, rhs.removedApiNames) == false ||
      equalStringVector(lhs.removedResumptionWormholeNames, rhs.removedResumptionWormholeNames) == false)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.updatedTls.size(); index += 1)
  {
    if (equalTlsIdentity(lhs.updatedTls[index], rhs.updatedTls[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.updatedApi.size(); index += 1)
  {
    if (equalApiCredential(lhs.updatedApi[index], rhs.updatedApi[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalRoutableResourceLeaseReport(const RoutableResourceLeaseReport& lhs, const RoutableResourceLeaseReport& rhs)
{
  if (lhs.success != rhs.success || lhs.failure.equal(rhs.failure) == false || lhs.leases.size() != rhs.leases.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.leases.size(); index += 1)
  {
    if ((lhs.leases[index] == rhs.leases[index]) == false)
    {
      return false;
    }
  }
  return true;
}

static bool equalWhitehole(const Whitehole& lhs, const Whitehole& rhs)
{
  return lhs.transport == rhs.transport &&
         lhs.family == rhs.family &&
         lhs.source == rhs.source &&
         lhs.hasAddress == rhs.hasAddress &&
         lhs.address.equals(rhs.address) &&
         lhs.sourcePort == rhs.sourcePort &&
         lhs.bindingNonce == rhs.bindingNonce;
}

static bool equalWormhole(const Wormhole& lhs, const Wormhole& rhs)
{
  return lhs.name.equal(rhs.name) &&
         lhs.externalAddress.equals(rhs.externalAddress) &&
         lhs.deliveryAddress.equals(rhs.deliveryAddress) &&
         lhs.externalPort == rhs.externalPort &&
         lhs.containerPort == rhs.containerPort &&
         lhs.layer4 == rhs.layer4 &&
         lhs.isQuic == rhs.isQuic &&
         lhs.userCapacity.minimum == rhs.userCapacity.minimum &&
         lhs.userCapacity.maximum == rhs.userCapacity.maximum &&
         lhs.hasQuicCidKeyState == rhs.hasQuicCidKeyState &&
         lhs.source == rhs.source &&
         lhs.routablePrefixUUID == rhs.routablePrefixUUID &&
         lhs.hasTlsResumptionConfig == rhs.hasTlsResumptionConfig &&
         equalTlsResumptionWormholeConfig(lhs.tlsResumption, rhs.tlsResumption) &&
         lhs.hasDNSConfig == rhs.hasDNSConfig &&
         equalWormholeDNSConfig(lhs.dns, rhs.dns) &&
         lhs.quicCidKeyState.rotationHours == rhs.quicCidKeyState.rotationHours &&
         lhs.quicCidKeyState.activeKeyIndex == rhs.quicCidKeyState.activeKeyIndex &&
         lhs.quicCidKeyState.rotatedAtMs == rhs.quicCidKeyState.rotatedAtMs &&
         lhs.quicCidKeyState.keyMaterialByIndex[0] == rhs.quicCidKeyState.keyMaterialByIndex[0] &&
         lhs.quicCidKeyState.keyMaterialByIndex[1] == rhs.quicCidKeyState.keyMaterialByIndex[1];
}

static bool equalContainerParameters(const ContainerParameters& lhs, const ContainerParameters& rhs)
{
  auto hasSubscriptionPairing = [](const ContainerParameters& parameters, const SubscriptionPairing& pairing) {
    auto it = parameters.subscriptionPairings.map.find(pairing.service);
    if (it == parameters.subscriptionPairings.map.end())
    {
      return false;
    }

    for (const SubscriptionPairing& candidate : it->second)
    {
      if (candidate == pairing)
      {
        return true;
      }
    }

    return false;
  };

  auto hasAdvertisementPairing = [](const ContainerParameters& parameters, const AdvertisementPairing& pairing) {
    auto it = parameters.advertisementPairings.map.find(pairing.service);
    if (it == parameters.advertisementPairings.map.end())
    {
      return false;
    }

    for (const AdvertisementPairing& candidate : it->second)
    {
      if (candidate == pairing)
      {
        return true;
      }
    }

    return false;
  };

  if (lhs.uuid != rhs.uuid ||
      lhs.deploymentID != rhs.deploymentID ||
      lhs.taskAttemptNumber != rhs.taskAttemptNumber ||
      lhs.memoryMB != rhs.memoryMB ||
      lhs.storageMB != rhs.storageMB ||
      lhs.nLogicalCores != rhs.nLogicalCores ||
      lhs.isolatedChildCgroups.size() != rhs.isolatedChildCgroups.size() ||
      lhs.neuronFD != rhs.neuronFD ||
      lhs.lowCPU != rhs.lowCPU ||
      lhs.highCPU != rhs.highCPU ||
      lhs.private6.equals(rhs.private6) == false ||
      lhs.wormholes.size() != rhs.wormholes.size() ||
      lhs.whiteholes.size() != rhs.whiteholes.size() ||
      lhs.justCrashed != rhs.justCrashed ||
      lhs.datacenterUniqueTag != rhs.datacenterUniqueTag ||
      lhs.statefulMeshRoles.client != rhs.statefulMeshRoles.client ||
      lhs.statefulMeshRoles.sibling != rhs.statefulMeshRoles.sibling ||
      lhs.statefulMeshRoles.cousin != rhs.statefulMeshRoles.cousin ||
      lhs.statefulMeshRoles.seeding != rhs.statefulMeshRoles.seeding ||
      lhs.statefulMeshRoles.sharding != rhs.statefulMeshRoles.sharding ||
      lhs.flags.size() != rhs.flags.size() ||
      lhs.advertisesOnPorts.size() != rhs.advertisesOnPorts.size() ||
      lhs.hasCredentialBundle != rhs.hasCredentialBundle)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.isolatedChildCgroups.size(); index += 1)
  {
    if (lhs.isolatedChildCgroups[index] != rhs.isolatedChildCgroups[index])
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.flags.size(); index += 1)
  {
    if (lhs.flags[index] != rhs.flags[index])
    {
      return false;
    }
  }

  for (const auto& [service, port] : lhs.advertisesOnPorts)
  {
    auto it = rhs.advertisesOnPorts.find(service);
    if (it == rhs.advertisesOnPorts.end() || it->second != port)
    {
      return false;
    }
  }

  uint32_t lhsSubscriptionCount = 0;
  uint32_t rhsSubscriptionCount = 0;
  for (const auto& [service, pairings] : lhs.subscriptionPairings.map)
  {
    auto rhsIt = rhs.subscriptionPairings.map.find(service);
    rhsSubscriptionCount += rhsIt == rhs.subscriptionPairings.map.end() ? 0 : rhsIt->second.size();
    lhsSubscriptionCount += pairings.size();
    for (const SubscriptionPairing& pairing : pairings)
    {
      if (hasSubscriptionPairing(rhs, pairing) == false)
      {
        return false;
      }
    }
  }

  if (lhsSubscriptionCount != rhsSubscriptionCount)
  {
    return false;
  }

  uint32_t lhsAdvertisementCount = 0;
  uint32_t rhsAdvertisementCount = 0;
  for (const auto& [service, pairings] : lhs.advertisementPairings.map)
  {
    auto rhsIt = rhs.advertisementPairings.map.find(service);
    rhsAdvertisementCount += rhsIt == rhs.advertisementPairings.map.end() ? 0 : rhsIt->second.size();
    lhsAdvertisementCount += pairings.size();
    for (const AdvertisementPairing& pairing : pairings)
    {
      if (hasAdvertisementPairing(rhs, pairing) == false)
      {
        return false;
      }
    }
  }

  if (lhsAdvertisementCount != rhsAdvertisementCount)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.wormholes.size(); index += 1)
  {
    if (equalWormhole(lhs.wormholes[index], rhs.wormholes[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.whiteholes.size(); index += 1)
  {
    if (equalWhitehole(lhs.whiteholes[index], rhs.whiteholes[index]) == false)
    {
      return false;
    }
  }

  if (lhs.hasCredentialBundle)
  {
    return equalCredentialBundle(lhs.credentialBundle, rhs.credentialBundle);
  }

  return true;
}

static TlsIdentity makeTlsIdentity(void)
{
  TlsIdentity identity;
  identity.name.assign("container.internal"_ctv);
  identity.generation = 7;
  identity.notBeforeMs = 111;
  identity.notAfterMs = 222;
  identity.certPem.assign("cert"_ctv);
  identity.keyPem.assign("key"_ctv);
  identity.chainPem.assign("chain"_ctv);
  identity.dnsSans.push_back("a.internal"_ctv);
  identity.dnsSans.push_back("b.internal"_ctv);
  identity.ipSans.push_back(IPAddress("fd00::1", true));
  identity.tags.push_back("inbound"_ctv);
  return identity;
}

static ApiCredential makeApiCredential(void)
{
  ApiCredential credential;
  credential.name.assign("telnyx_bearer"_ctv);
  credential.provider.assign("telnyx"_ctv);
  credential.generation = 5;
  credential.expiresAtMs = 999;
  credential.activeFromMs = 333;
  credential.sunsetAtMs = 1111;
  credential.material.assign("secret-token"_ctv);
  credential.metadata.insert_or_assign("scope"_ctv, "sms"_ctv);
  credential.metadata.insert_or_assign("region"_ctv, "global"_ctv);
  return credential;
}

static TlsResumptionKeyEpoch makeTlsResumptionKeyEpoch(uint8_t seed)
{
  TlsResumptionKeyEpoch epoch;
  epoch.generation = 9000 + seed;
  epoch.role = (seed % 2) == 0 ? TlsResumptionKeyRole::issueAndAccept : TlsResumptionKeyRole::acceptOnly;
  for (uint32_t index = 0; index < sizeof(epoch.keyID); index += 1)
  {
    epoch.keyID[index] = uint8_t(seed + index);
  }
  for (uint32_t index = 0; index < sizeof(epoch.masterSecret); index += 1)
  {
    epoch.masterSecret[index] = uint8_t(0x80u + seed + index);
  }
  epoch.issueUntilMs = 222'000 + seed;
  epoch.acceptUntilMs = 333'000 + seed;
  return epoch;
}

static TlsResumptionWormholeConfig makeTlsResumptionWormholeConfig(void)
{
  TlsResumptionWormholeConfig config;
  config.alpns.push_back("h3"_ctv);
  config.sniNames.push_back("api.example.com"_ctv);
  return config;
}

static TlsResumptionSnapshot makeTlsResumptionSnapshot(void)
{
  TlsResumptionSnapshot snapshot;
  snapshot.generation = 12'345;
  snapshot.wormholeName.assign("public-api-quic"_ctv);
  snapshot.keyRing.push_back(makeTlsResumptionKeyEpoch(1));
  snapshot.keyRing.push_back(makeTlsResumptionKeyEpoch(2));
  return snapshot;
}

static TlsResumptionApplyResult makeTlsResumptionApplyResult(void)
{
  TlsResumptionApplyResult result;
  result.wormholeName.assign("public-api-quic"_ctv);
  result.generation = 12'346;
  result.success = false;
  result.failureReason.assign("stale generation"_ctv);
  return result;
}

static TlsResumptionApplyAck makeTlsResumptionApplyAck(void)
{
  TlsResumptionApplyAck ack;
  ack.results.push_back(makeTlsResumptionApplyResult());
  return ack;
}

static TlsIdentityApplyResult makeTlsIdentityApplyResult(void)
{
  TlsIdentityApplyResult tls;
  tls.identityName.assign("api-public"_ctv);
  tls.generation = 77;
  tls.success = false;
  tls.failureReason.assign("key rejected"_ctv);
  return tls;
}

static CredentialApplyAck makeCredentialApplyAck(void)
{
  CredentialApplyAck ack;
  ack.tlsResults.push_back(makeTlsIdentityApplyResult());
  ack.resumptionResults.push_back(makeTlsResumptionApplyResult());
  return ack;
}

static ContainerParameters makeContainerParameters(void)
{
  ContainerParameters parameters;
  parameters.uuid = uint128_t(0x1122334455667788ULL);
  parameters.uuid <<= 64;
  parameters.uuid |= uint128_t(0x99AABBCCDDEEFF00ULL);
  parameters.deploymentID = 0x1234000000000055ULL;
  parameters.taskAttemptNumber = 3;
  parameters.memoryMB = 1024;
  parameters.storageMB = 2048;
  parameters.nLogicalCores = 3;
  parameters.isolatedChildCgroups.push_back(120);
  parameters.isolatedChildCgroups.push_back(121);
  parameters.neuronFD = 5;
  parameters.lowCPU = 7;
  parameters.highCPU = 9;
  parameters.advertisesOnPorts[0xABCDEF0000000001ULL] = 19'111;
  parameters.advertisesOnPorts[0xABCDEF0000000002ULL] = 19'112;
  parameters.subscriptionPairings.insert(0xABCDEF0000000003ULL, SubscriptionPairing(uint128_t(11), uint128_t(12), 0xABCDEF0000000003ULL, 3210));
  parameters.subscriptionPairings.insert(0xABCDEF0000000004ULL, SubscriptionPairing(uint128_t(21), uint128_t(22), 0xABCDEF0000000004ULL, 6543));
  parameters.advertisementPairings.insert(0xABCDEF0000000005ULL, AdvertisementPairing(uint128_t(31), uint128_t(32), 0xABCDEF0000000005ULL));
  parameters.private6 = IPPrefix("fd00::10", true, 64);
  parameters.justCrashed = true;
  parameters.datacenterUniqueTag = 17;
  parameters.flags.push_back(44);
  parameters.flags.push_back(55);
  parameters.hasCredentialBundle = true;
  parameters.credentialBundle.bundleGeneration = 1234;
  parameters.credentialBundle.tlsIdentities.push_back(makeTlsIdentity());
  parameters.credentialBundle.apiCredentials.push_back(makeApiCredential());
  parameters.credentialBundle.tlsResumptionSnapshots.push_back(makeTlsResumptionSnapshot());
  return parameters;
}

static Wormhole makeContainerParametersWormhole(void)
{
  Wormhole wormhole = {};
  wormhole.name.assign("public-api-quic"_ctv);
  wormhole.externalAddress = IPAddress("2001:db8::44", true);
  wormhole.deliveryAddress = IPAddress("2001:db8:1::44", true);
  wormhole.externalPort = 443;
  wormhole.containerPort = 8443;
  wormhole.layer4 = IPPROTO_UDP;
  wormhole.isQuic = true;
  wormhole.userCapacity.minimum = 1;
  wormhole.userCapacity.maximum = 32;
  wormhole.hasQuicCidKeyState = true;
  wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
  wormhole.routablePrefixUUID = uint128_t(0xAABBCCDD0011);
  wormhole.hasTlsResumptionConfig = true;
  wormhole.tlsResumption = makeTlsResumptionWormholeConfig();
  wormhole.hasDNSConfig = true;
  wormhole.dns.provider = "cloudflare"_ctv;
  wormhole.dns.credentialName = "cf-prod"_ctv;
  wormhole.dns.zone = "example.com"_ctv;
  wormhole.dns.name = "api.example.com"_ctv;
  wormhole.dns.type = "AAAA"_ctv;
  wormhole.dns.ttl = 300;
  wormhole.quicCidKeyState.rotationHours = 12;
  wormhole.quicCidKeyState.activeKeyIndex = 1;
  wormhole.quicCidKeyState.rotatedAtMs = 123'456'789;
  wormhole.quicCidKeyState.keyMaterialByIndex[0] = uint128_t(0x1111222233334444ULL);
  wormhole.quicCidKeyState.keyMaterialByIndex[1] = uint128_t(0xAAAABBBBCCCCDDDDULL);
  return wormhole;
}

static StatefulMeshRoles makeStatefulMeshRoles(void)
{
  StatefulDeploymentPlan plan = {};
  plan.clientPrefix = MeshServices::generateStatefulService(501, 1);
  plan.siblingPrefix = MeshServices::generateStatefulService(501, 2);
  plan.cousinPrefix = MeshServices::generateStatefulService(501, 3);
  plan.seedingPrefix = MeshServices::generateStatefulService(501, 4);
  plan.shardingPrefix = MeshServices::generateStatefulService(501, 5);
  return StatefulMeshRoles::forShardGroup(plan, 501, 7);
}

static CredentialDelta makeCredentialDelta(void)
{
  CredentialDelta delta;
  delta.bundleGeneration = 4321;
  delta.updatedTls.push_back(makeTlsIdentity());
  delta.removedTlsNames.push_back("old.internal"_ctv);
  delta.updatedApi.push_back(makeApiCredential());
  delta.removedApiNames.push_back("legacy_token"_ctv);
  delta.updatedResumptionSnapshots.push_back(makeTlsResumptionSnapshot());
  delta.removedResumptionWormholeNames.push_back("old-api-quic"_ctv);
  delta.reason.assign("rotation"_ctv);
  return delta;
}

static RoutableResourceLeaseReport makeRoutableResourceLeaseReport(void)
{
  RoutableResourceLeaseReport report = {};
  report.success = true;

  RoutableResourceLease lease = {};
  lease.kind = RoutableResourceLeaseKind::dnsRecord;
  lease.owner.applicationID = 501;
  lease.owner.deploymentID = 6001;
  lease.owner.lineageID = 7001;
  lease.owner.name.assign("api"_ctv);
  lease.registeredPrefixUUID = uint128_t(0x8888);
  lease.address = IPAddress("203.0.113.10", false);
  lease.dnsProvider.assign("cloudflare"_ctv);
  lease.dnsCredentialName.assign("cf-prod"_ctv);
  lease.dnsZone.assign("example.com"_ctv);
  lease.dnsName.assign("api.example.com"_ctv);
  lease.dnsType.assign("A"_ctv);
  lease.dnsTTL = 300;
  report.leases.push_back(std::move(lease));
  return report;
}

template <typename T, typename Equal>
static void expectWireRoundTrip(TestSuite& suite, const T& expected, const char *decodeName, const char *roundTripName, Equal equal)
{
  String encoded;
  BitseryEngine::serialize(encoded, expected);

  T decoded;
  suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), decodeName);
  suite.expect(equal(expected, decoded), roundTripName);
}

// Keep the pre-global-mode layout independent of the new serializer so the
// compatibility test detects changes to any existing stateful-plan byte.
struct LegacyStatefulDeploymentPlan {
  StatefulDeploymentPlan plan = {};
  bool allMasters = false;
};
template<class S> static void serialize(S&& serializer, LegacyStatefulDeploymentPlan& legacy)
{
  auto& plan = legacy.plan;
  serializer.value8b(plan.clientPrefix); serializer.value8b(plan.siblingPrefix);
  serializer.value8b(plan.cousinPrefix); serializer.value8b(plan.seedingPrefix); serializer.value8b(plan.shardingPrefix);
  serializer.value1b(plan.allowUpdateInPlace); serializer.value1b(plan.seedingAlways);
  serializer.value1b(plan.neverShard); serializer.value1b(legacy.allMasters);
}

static DeploymentPlan makeGlobalSingleWriterPlan()
{
  DeploymentPlan plan = {};
  plan.config.applicationID = 42; plan.config.versionID = 7; plan.config.type = ApplicationType::stateful;
  plan.config.nLogicalCores = 1; plan.config.memoryMB = 64; plan.config.storageMB = 64;
  plan.config.containerBlobSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  plan.config.containerBlobBytes = 1;
  plan.isStateful = true; plan.stateful.neverShard = true; plan.stateful.writerMode = StatefulWriterMode::globalSingleWriter;
  // Deliberately use application-owned service IDs, not Truth's defaults.
  plan.stateful.clientPrefix = prodigyRuntimeStatefulServicePrefix(42, 9);
  plan.stateful.siblingPrefix = prodigyRuntimeStatefulServicePrefix(42, 11);
  plan.stateful.cousinPrefix = prodigyRuntimeStatefulServicePrefix(42, 12);
  plan.stateful.seedingPrefix = prodigyRuntimeStatefulServicePrefix(42, 13);
  plan.stateful.shardingPrefix = prodigyRuntimeStatefulServicePrefix(42, 14);
  return plan;
}

static void testGlobalSingleWriterPlan(TestSuite& suite)
{
  static_assert(uint16_t(MothershipTopic::commitGlobalSingleWriterMembership) == 70);
  static_assert(uint16_t(MothershipTopic::globalSingleWriterPlacement) == 71);
  static_assert(uint16_t(MothershipTopic::globalSingleWriterControl) == 72);
  static_assert(uint16_t(NeuronTopic::globalSingleWriterControl) == 76);
  static_assert(uint16_t(ContainerTopic::globalSingleWriterControl) == 33);
  const auto plan = makeGlobalSingleWriterPlan();
  suite.expect(prodigyGlobalSingleWriterPlanValid(plan), "global_single_writer_non_truth_plan_valid");
  String bytes = {}; DeploymentPlan decoded = {};
  BitseryEngine::serialize(bytes, plan);
  suite.expect(BitseryEngine::deserializeSafe(bytes, decoded) && prodigyGlobalSingleWriterPlanValid(decoded) &&
      decoded.stateful.siblingPrefix == plan.stateful.siblingPrefix && decoded.stateful.writerMode == StatefulWriterMode::globalSingleWriter,
      "global_single_writer_non_truth_plan_roundtrip");

  auto reject = [&](DeploymentPlan invalid, const char* name) {
    bytes.clear(); BitseryEngine::serialize(bytes, invalid); decoded = {};
    suite.expect(!prodigyGlobalSingleWriterPlanValid(invalid) && !BitseryEngine::deserializeSafe(bytes, decoded), name);
  };
  auto invalid = plan; invalid.stateful.writerMode = StatefulWriterMode(3); reject(invalid, "global_single_writer_rejects_unknown_mode");
  invalid = plan; invalid.isStateful = false; reject(invalid, "global_single_writer_rejects_stateless_plan");
  invalid = plan; invalid.config.type = ApplicationType::stateless; reject(invalid, "global_single_writer_rejects_stateless_application");
  invalid = plan; invalid.stateful.neverShard = false; reject(invalid, "global_single_writer_rejects_sharding");
  invalid = plan; invalid.horizontalScalers.push_back(HorizontalScaler{}); reject(invalid, "global_single_writer_rejects_horizontal_growth");
  invalid = plan; invalid.useHostNetworkNamespace = true; reject(invalid, "global_single_writer_rejects_host_network");
  invalid = plan; invalid.config.applicationID = 0; reject(invalid, "global_single_writer_rejects_missing_application");
  invalid = plan; invalid.config.versionID = 0; reject(invalid, "global_single_writer_rejects_missing_version");
  invalid = plan; invalid.stateful.siblingPrefix = prodigyRuntimeStatefulServicePrefix(43, 11);
  reject(invalid, "global_single_writer_rejects_foreign_sibling_service");
  invalid = plan; invalid.stateful.clientPrefix = invalid.stateful.siblingPrefix;
  reject(invalid, "global_single_writer_rejects_aliased_service_roles");

  auto publicSibling = plan; publicSibling.whiteholes = {Whitehole{}, Whitehole{}, Whitehole{}};
  ProdigyLocalCousinServicePermission permission = {};
  permission.protocolVersion = ProdigyLocalCousinServicePermission::purposeVersion;
  permission.localHalf = CousinRouteHalf::source; permission.purpose = ProdigyCousinServicePurpose::sibling;
  permission.localApplicationID = permission.peerApplicationID = plan.config.applicationID;
  permission.localDeploymentID = permission.peerDeploymentID = plan.config.deploymentID();
  permission.localCousinServicePrefix = permission.peerCousinServicePrefix = plan.stateful.siblingPrefix;
  permission.permissionUUID = 1; permission.pairUUID = 2; permission.logicalWorkloadUUID = 3; permission.logicalServiceUUID = 4;
  permission.localClusterUUID = 5; permission.peerClusterUUID = 6;
  permission.generation = permission.acceptedAuthorityGeneration = 1;
  permission.slots.insert(0); permission.destinationShardGroups = 1;
  permission.authorizedService = MeshServices::constrainPrefixToGroup(plan.stateful.siblingPrefix, 0);
  permission.baselineLogicalCores = plan.config.nLogicalCores;
  permission.baselineMemoryMB = plan.config.memoryMB; permission.baselineStorageMB = plan.config.storageMB;
  permission.artifactSHA256 = permission.peerArtifactSHA256 = plan.config.containerBlobSHA256;
  permission.artifactBytes = permission.peerArtifactBytes = plan.config.containerBlobBytes;
  String permissionPlanBytes = {}; BitseryEngine::serialize(permissionPlanBytes, plan);
  suite.expect(prodigyComputeSHA256Hex(permissionPlanBytes, permission.canonicalPlanSHA256),
      "global_single_writer_permission_hashes_exact_admitted_plan");
  permission.peerCanonicalPlanSHA256 = permission.canonicalPlanSHA256;
  suite.expect(prodigyLocalCousinServicePermissionValid(permission),
      "global_single_writer_app42_sibling_permission_structurally_valid");
  suite.expect(prodigyCousinPermissionPlanServiceMatches(permission,plan),
      "global_single_writer_app42_sibling_permission_matches_explicit_global_plan");
  auto optedOut = plan; optedOut.stateful.writerMode = StatefulWriterMode::localSingleWriter;
  suite.expect(!prodigyCousinPermissionPlanServiceMatches(permission,optedOut),
      "global_single_writer_app42_sibling_permission_rejects_plan_opt_out");
  ++permission.peerDeploymentID;
  suite.expect(prodigyLocalCousinServicePermissionValid(permission) && !prodigyCousinPermissionPlanServiceMatches(permission,plan),
      "global_single_writer_app42_sibling_permission_requires_same_peer_deployment");
  --permission.peerDeploymentID;
  suite.expect(prodigyGlobalSingleWriterSiblingWhiteholePlanValid(permission,publicSibling),
      "global_single_writer_sibling_pool_uses_admitted_application_prefix");
  ++permission.peerDeploymentID;
  suite.expect(!prodigyGlobalSingleWriterSiblingWhiteholePlanValid(permission,publicSibling),
      "global_single_writer_sibling_pool_rejects_foreign_deployment");
  --permission.peerDeploymentID; publicSibling.whiteholes.push_back(Whitehole{});
  suite.expect(!prodigyGlobalSingleWriterSiblingWhiteholePlanValid(permission,publicSibling),
      "global_single_writer_sibling_pool_remains_bounded");

  auto mode = plan.stateful;
  for (bool allMasters : {false, true}) {
    mode.writerMode = allMasters ? StatefulWriterMode::allMasters : StatefulWriterMode::localSingleWriter;
    LegacyStatefulDeploymentPlan legacy{mode, allMasters}; String oldBytes = {}, newBytes = {};
    BitseryEngine::serialize(oldBytes, legacy); BitseryEngine::serialize(newBytes, mode);
    StatefulDeploymentPlan restored = {}; restored.writerMode = StatefulWriterMode::globalSingleWriter;
    suite.expect(oldBytes == newBytes && BitseryEngine::deserializeSafe(oldBytes, restored) &&
        restored.writerMode == mode.writerMode,
        allMasters ? "all_masters_plan_preserves_legacy_bytes" : "local_writer_plan_preserves_legacy_bytes");
  }
  mode = plan.stateful; bytes.clear(); BitseryEngine::serialize(bytes, mode);
  suite.expect(bytes.size() == 44 && bytes[43] == 2, "global_single_writer_uses_reserved_writer_byte");
  LegacyStatefulDeploymentPlan legacy = {};
  const bool legacyAccepted = BitseryEngine::deserializeSafe(bytes, legacy);
  uint8_t legacyByte = 0; std::memcpy(&legacyByte, &legacy.allMasters, 1);
  suite.expect(legacyAccepted && legacyByte == 2 && ProdigyGlobalSingleWriterMinimumVersion == 67,
      "global_single_writer_requires_version_fence_for_raw_legacy_bool_decoder");
  for (uint8_t unsupported : {uint8_t(3), uint8_t(255)}) {
    auto malformed = bytes; malformed[43] = unsupported;
    StatefulDeploymentPlan restored = {};
    suite.expect(!BitseryEngine::deserializeSafe(malformed, restored), "global_single_writer_rejects_unknown_writer_mode");
  }
  auto local = plan; local.stateful.writerMode = StatefulWriterMode::localSingleWriter;
  suite.expect(!prodigyGlobalSingleWriterPlanValid(local), "global_single_writer_requires_explicit_opt_in");
  local.stateful.allowUpdateInPlace = true;
  suite.expect(!prodigyMaterializedStatefulRecoveryPlansAreCompatible(plan, local),
      "global_single_writer_mode_cannot_change_during_materialized_recovery");
}

static void testWorkerBundleTransitionWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  const auto topic = NeuronTopic::transitionToNewBundle;
  String frame;
  ProdigyWorkerBundleTransitionBinding decoded = {};
  auto decode = [&] {
    auto *message = reinterpret_cast<Message *>(frame.data());
    return decodeWorkerBundleTransitionPayload(message->args, message->terminal(), decoded);
  };
  auto ingress = [&] {
    auto *message = reinterpret_cast<Message *>(frame.data());
    return validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
  };
  Message::construct(frame, topic, legacyWorkerBundleTransition);
  auto *legacy = reinterpret_cast<Message *>(frame.data());
  suite.expect(decode() && ingress() && decoded.empty() &&
      legacy->terminal() - legacy->args == 1 && legacy->args[0] == 1,
      "worker_transition_legacy_wire_is_exact_and_leaves_binding_empty");

  ProdigyWorkerBundleTransitionBinding binding = {};
  binding.operationID = 1;
  binding.sourceBundleSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  binding.targetBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  binding.clusterUUID = 2;
  binding.masterUUID = 3;
  binding.masterBootNs = 4;
  binding.authorityGeneration = 5;
  String encoded;
  BitseryEngine::serialize(encoded, binding);
  frame.clear();
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded);
  suite.expect(decode() && ingress() && decoded == binding, "worker_transition_bound_exact_roundtrip");
  auto *bound = reinterpret_cast<Message *>(frame.data());
  suite.expect(!decodeWorkerBundleTransitionPayload(bound->args, bound->terminal() - 1, decoded),
      "worker_transition_bound_rejects_truncation");
  suite.expect(!validateNeuronPayloadForBrain(bound->topic, bound->args, bound->terminal()),
      "worker_transition_cannot_reverse_direction");
  frame.clear();
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded, uint8_t(0));
  suite.expect(!ingress(), "worker_transition_bound_rejects_extra_argument");
  frame.clear();
  Message::construct(frame, topic, legacyWorkerBundleTransition, encoded);
  suite.expect(!ingress(), "worker_transition_legacy_rejects_extended_payload");
  frame.clear();
  Message::construct(frame, topic, boundWorkerBundleTransition);
  suite.expect(!ingress(), "worker_transition_bound_rejects_missing_binding");
  frame.clear();
  Message::construct(frame, topic, uint8_t(99));
  suite.expect(!ingress(), "worker_transition_rejects_unknown_marker");
  frame.clear();
  Message::construct(frame, topic, solicitWorkerBundleResetReceipt);
  auto *solicitation = reinterpret_cast<Message *>(frame.data());
  uint8_t marker = 0;
  suite.expect(decodeWorkerBundleTransitionPayload(solicitation->args, solicitation->terminal(), decoded, &marker) &&
      decoded.empty() && marker == solicitWorkerBundleResetReceipt &&
      solicitation->terminal() - solicitation->args == 1 && ingress(),
      "worker_reset_solicitation_is_exact_legacy_sized_noop_marker");
  suite.expect(!validateNeuronPayloadForBrain(solicitation->topic, solicitation->args, solicitation->terminal()),
      "worker_reset_solicitation_cannot_be_replayed_as_the_reply");

  frame.clear();
  Message::construct(frame, topic, solicitWorkerBundleResetReceipt, encoded);
  auto *ready = reinterpret_cast<Message *>(frame.data());
  WorkerBundleResetReceipt receipt;
  suite.expect(decodeWorkerBundleResetReceipt(ready->args, ready->terminal(), receipt) && receipt.binding == binding &&
      receipt.marker == solicitWorkerBundleResetReceipt &&
      validateNeuronPayloadForBrain(ready->topic, ready->args, ready->terminal()) && !ingress(),
      "worker_reset_readiness_receipt_is_exact_and_directional");
  frame.clear();
  Message::construct(frame, topic, workerBundleResetResult, encoded, uint64_t(7), uint8_t(1));
  auto *accepted = reinterpret_cast<Message *>(frame.data());
  suite.expect(decodeWorkerBundleResetReceipt(accepted->args, accepted->terminal(), receipt) &&
      receipt.binding == binding && receipt.sequence == 7 && receipt.applied == 1 && !ingress(),
      "worker_reset_result_echoes_exact_binding_and_sequence");
  frame.clear();
  Message::construct(frame, topic, workerBundleResetResult, encoded, uint64_t(7), uint8_t(2));
  auto *invalid = reinterpret_cast<Message *>(frame.data());
  suite.expect(!decodeWorkerBundleResetReceipt(invalid->args, invalid->terminal(), receipt),
      "worker_reset_result_rejects_nonboolean_status");

  frame.clear();
  Message::construct(frame, topic, retireWorkerBundleResetCarrier, encoded, uint64_t(7));
  auto *retire = reinterpret_cast<Message *>(frame.data());
  uint64_t retireSequence = 0;
  suite.expect(decodeWorkerBundleTransitionPayload(retire->args, retire->terminal(), decoded, &marker, &retireSequence) &&
      decoded == binding && marker == retireWorkerBundleResetCarrier && retireSequence == 7 && ingress() &&
      !validateNeuronPayloadForBrain(retire->topic, retire->args, retire->terminal()),
      "worker_reset_retirement_request_is_exact_and_directional");
  frame.clear();
  Message::construct(frame, topic, retireWorkerBundleResetCarrier, encoded, uint64_t(0));
  auto *zeroRetire = reinterpret_cast<Message *>(frame.data());
  suite.expect(!decodeWorkerBundleTransitionPayload(zeroRetire->args, zeroRetire->terminal(), decoded, &marker, &retireSequence),
      "worker_reset_retirement_request_rejects_zero_sequence");
  frame.clear();
  Message::construct(frame, topic, workerBundleResetRetirementResult, encoded, uint64_t(7), uint8_t(1));
  auto *retired = reinterpret_cast<Message *>(frame.data());
  suite.expect(decodeWorkerBundleResetReceipt(retired->args, retired->terminal(), receipt) &&
      receipt.marker == workerBundleResetRetirementResult && receipt.binding == binding && receipt.sequence == 7 &&
      receipt.applied == 1 && validateNeuronPayloadForBrain(retired->topic, retired->args, retired->terminal()) && !ingress(),
      "worker_reset_retirement_result_is_exact_and_directional");

  ProdigyBoundWorkerSwitchboardReset proof;
  proof.binding = binding;
  proof.machineUUID = 6;
  proof.sequence = 7;
  suite.expect(prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_empty_owner_set_is_well_formed");
  proof.owners.owners.push_back({100, 10, binding.targetBundleSHA256});
  proof.replicatedOwners.push_back({102, 12, binding.sourceBundleSHA256});
  String resetPayload;
  BitseryEngine::serialize(resetPayload, proof);
  ProdigyBoundWorkerSwitchboardReset restored = {};
  suite.expect(BitseryEngine::deserializeSafe(resetPayload, restored) &&
      prodigyBoundWorkerSwitchboardResetValid(restored) && restored.binding == binding &&
      restored.machineUUID == proof.machineUUID && restored.sequence == proof.sequence &&
      restored.owners.owners.size() == 1 && restored.owners.owners.front().containerUUID == 10 &&
      restored.replicatedOwners.size() == 1 && restored.replicatedOwners.front().containerID == 102 &&
      restored.replicatedOwners.front().containerUUID == 12 &&
      restored.replicatedOwners.front().revision == binding.sourceBundleSHA256,
      "worker_reset_proof_roundtrips_local_and_replicated_owners");
  proof.replicatedOwners.front().containerID = 100;
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_rejects_replicated_local_id_collision");
  proof.replicatedOwners.front().containerID = 102;
  proof.replicatedOwners.front().containerUUID = 10;
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_rejects_replicated_local_uuid_collision");
  proof.replicatedOwners.front().containerUUID = 12;
  proof.owners.owners.push_back({101, 10, binding.targetBundleSHA256});
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_proof_rejects_duplicate_owner_uuid");
  proof.owners.owners.back().containerUUID = 11;
  proof.owners.owners.back().containerID = 99;
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_proof_rejects_unordered_owner_ids");
  frame.clear();
  binding.targetBundleSHA256 = binding.sourceBundleSHA256;
  BitseryEngine::serialize(encoded, binding);
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded);
  suite.expect(!ingress(), "worker_transition_rejects_same_source_and_target");
  frame.clear();
  binding.targetBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  binding.authorityGeneration = 0;
  BitseryEngine::serialize(encoded, binding);
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded);
  suite.expect(!ingress(), "worker_transition_rejects_missing_authority");

  frame.clear();
  const String refusal = workerBundlePreparationRefusal(0x7121);
  Message::construct(frame, NeuronTopic::updateBundle, false, binding.targetBundleSHA256, refusal);
  auto *refused = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForBrain(refused->topic, refused->args, refused->terminal()) &&
      refusal != workerBundlePreparationRefusal(0x7122),
      "worker_preparation_refusal_uses_existing_negative_stage_shape_and_exact_operation");
  frame.clear();
  Message::construct(frame, NeuronTopic::updateBundle, true, binding.targetBundleSHA256,
                     workerBundleTransitionStageCapability);
  auto *advertisement = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForBrain(advertisement->topic, advertisement->args, advertisement->terminal()),
      "worker_transition_capability_uses_existing_stage_ack_shape");
}

int main(void)
{
  TestSuite suite;
  testWorkerBundleTransitionWire(suite);
  testGlobalSingleWriterPlan(suite);

  {
    String frame;
    static_assert(uint16_t(NeuronTopic::statefulLocalTopologyHandoff) == uint16_t(NeuronTopic::statefulStoreReseed) + 1);
    static_assert(uint16_t(ContainerTopic::statefulLocalTopologyHandoff) == uint16_t(ContainerTopic::statefulStoreReseed) + 1);
    using namespace ProdigyIngressValidation;

    const auto brainWireAccepted = [&](uint128_t uuid, const String& payload) {
      frame.clear();
      Message::construct(frame, NeuronTopic::statefulLocalTopologyHandoff, uuid, payload);
      auto *message = reinterpret_cast<Message *>(frame.data());
      return validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
             validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    };
    const auto containerWireAccepted = [&](const String& payload) {
      frame.clear();
      Message::construct(frame, ContainerTopic::statefulLocalTopologyHandoff, payload);
      auto *message = reinterpret_cast<Message *>(frame.data());
      return validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
             validateContainerPayloadForHub(message->topic, message->args, message->terminal());
    };
    String payload;
    payload.assign("authority"_ctv);
    suite.expect(brainWireAccepted(1, payload), "local_handoff_bidirectional_neuron_frame");
    suite.expect(containerWireAccepted(payload), "local_handoff_bidirectional_container_frame");
    suite.expect(!brainWireAccepted(0, payload), "local_handoff_neuron_requires_container_uuid");

    frame.clear();
    Message::construct(frame, NeuronTopic::statefulLocalTopologyHandoff, uint128_t(1), payload, uint32_t(123));
    auto *message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
                 !validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
                 "local_handoff_neuron_rejects_trailing_fields");
    frame.clear();
    Message::construct(frame, ContainerTopic::statefulLocalTopologyHandoff, payload, uint32_t(123));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
                 !validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
                 "local_handoff_container_rejects_trailing_fields");
    while (payload.size() < 4097) payload.append('a');
    suite.expect(!brainWireAccepted(1, payload), "local_handoff_neuron_payload_bounded");
    suite.expect(!containerWireAccepted(payload), "local_handoff_container_payload_bounded");
  }

  {
    ProdigyHotRetainedSuccessorBootstrap bootstrap;
    bootstrap.bootstrap.plan.uuid = uint128_t(0x42);
    String bytes;
    BitseryEngine::serialize(bytes, bootstrap);
    ProdigyHotRetainedSuccessorBootstrap decoded;
    (void)BitseryEngine::deserializeSafe(bytes, decoded);
    suite.expect(decoded.bootstrap.plan.uuid == uint128_t(0x42),
                 "hot_retained_bootstrap_reads_the_plan_for_the_supported_version");

    bootstrap.protocolVersion += 1;
    BitseryEngine::serialize(bytes, bootstrap);
    decoded.bootstrap.plan.uuid = uint128_t(0x84);
    suite.expect(!BitseryEngine::deserializeSafe(bytes, decoded) && decoded.bootstrap.plan.uuid == uint128_t(0x84),
                 "hot_retained_bootstrap_rejects_other_versions_before_decoding_the_plan");
  }

  {
    ProdigyMasterAuthorityRuntimeState state = {};
    state.generation = 3;
    String preMarker = {}; BitseryEngine::serialize(preMarker, state);
    ProdigyMasterAuthorityRuntimeState decoded = {};
    String bytes = {};
    ProdigyLocalTopologySiblingReplayMarker marker = {uint64_t(3) << 48 | 9, 701, 41, 42};
    state.localTopologySiblingReplayMarkers.push_back(marker);
    BitseryEngine::serialize(bytes, state);
    suite.expect(BitseryEngine::deserializeSafe(bytes, decoded) &&
                 decoded.localTopologySiblingReplayMarkers == state.localTopologySiblingReplayMarkers,
                 "local_topology_sibling_replay_roundtrip");
    state.localTopologySiblingReplayMarkers[0].targetEpoch = state.localTopologySiblingReplayMarkers[0].sourceEpoch;
    bytes.clear(); BitseryEngine::serialize(bytes, state);
    suite.expect(!BitseryEngine::deserializeSafe(bytes, decoded),
                 "local_topology_sibling_replay_rejects_degenerate_epochs");
    state.localTopologySiblingReplayMarkers.clear();
    String withoutMarker = {}; BitseryEngine::serialize(withoutMarker, state);
    suite.expect(withoutMarker == preMarker, "local_topology_sibling_replay_empty_sidecar_preserves_minimal_wire");
  }

  {
    // Cross-cluster stateless admission and paired source retirement left;
    // their positional Mothership topics stay reserved and are rejected.
    static_assert(uint16_t(MothershipTopic::reserved37) == 37);
    static_assert(uint16_t(MothershipTopic::reserved38) == 38);
    static_assert(uint16_t(MothershipTopic::reserved39) == 39);
    static_assert(uint16_t(MothershipTopic::reserved40) == 40);
    bool rejected = true;
    for (MothershipTopic topic : {MothershipTopic::reserved37, MothershipTopic::reserved38,
                                  MothershipTopic::reserved39, MothershipTopic::reserved40})
    {
      String frame;
      Message::construct(frame, topic, uint8_t(1), uint128_t(1));
      Message *message = reinterpret_cast<Message *>(frame.data());
      rejected = rejected && !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    }
    suite.expect(rejected, "retired_cross_cluster_mothership_topics_rejected");
  }

  {
    // The cross-cluster stateful data authority left; its positional Neuron
    // and container topics stay reserved and every payload is rejected.
    static_assert(uint16_t(NeuronTopic::reserved54) == 54);
    static_assert(uint16_t(ContainerTopic::reserved19) == 19);
    String encoded;
    encoded.assign("payload"_ctv);
    String frame;
    Message::construct(frame, NeuronTopic::reserved54, uint128_t(1), encoded);
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool neuronRejected =
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, ContainerTopic::reserved19, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    const bool containerRejected =
        !ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal());
    suite.expect(neuronRejected && containerRejected, "retired_stateful_data_authority_topics_rejected");
  }

  {
    // The three-site Nametag qualification left; its positional Mothership,
    // Neuron and container topics stay reserved and every payload is rejected.
    static_assert(uint16_t(MothershipTopic::reserved63) == 63);
    static_assert(uint16_t(MothershipTopic::nametagSourceBaseline) == 64);
    static_assert(uint16_t(NeuronTopic::reserved63) == 63);
    static_assert(uint16_t(NeuronTopic::reserved64) == 64);
    static_assert(uint16_t(NeuronTopic::nametagSourceBaseline) == 66);
    static_assert(uint16_t(NeuronTopic::reserved69) == 69);
    static_assert(uint16_t(NeuronTopic::reserved70) == 70);
    static_assert(uint16_t(NeuronTopic::reserved72) == 72);
    static_assert(uint16_t(NeuronTopic::reserved73) == 73);
    static_assert(uint16_t(NeuronTopic::reserved74) == 74);
    static_assert(uint16_t(NeuronTopic::reserved75) == 75);
    static_assert(uint16_t(ContainerTopic::reserved24) == 24);
    static_assert(uint16_t(ContainerTopic::reserved25) == 25);
    static_assert(uint16_t(ContainerTopic::nametagSourceBaseline) == 26);
    static_assert(uint16_t(ContainerTopic::reserved29) == 29);
    static_assert(uint16_t(ContainerTopic::reserved30) == 30);
    static_assert(uint16_t(ContainerTopic::reserved31) == 31);
    static_assert(uint16_t(ContainerTopic::reserved32) == 32);
    String encoded;
    encoded.assign("payload"_ctv);
    String frame;
    Message::construct(frame, MothershipTopic::reserved63, encoded);
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool mothershipRejected =
        !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    bool neuronRejected = true;
    for (NeuronTopic topic : {NeuronTopic::reserved63, NeuronTopic::reserved64, NeuronTopic::reserved69,
                              NeuronTopic::reserved70, NeuronTopic::reserved72, NeuronTopic::reserved73,
                              NeuronTopic::reserved74, NeuronTopic::reserved75})
    {
      frame.clear();
      Message::construct(frame, topic, uint128_t(1), encoded);
      message = reinterpret_cast<Message *>(frame.data());
      neuronRejected = neuronRejected &&
          !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
          !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    }
    bool containerRejected = true;
    for (ContainerTopic topic : {ContainerTopic::reserved24, ContainerTopic::reserved25, ContainerTopic::reserved29,
                                 ContainerTopic::reserved30, ContainerTopic::reserved31, ContainerTopic::reserved32})
    {
      frame.clear();
      Message::construct(frame, topic, encoded);
      message = reinterpret_cast<Message *>(frame.data());
      containerRejected = containerRejected &&
          !ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
          !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal());
    }
    suite.expect(mothershipRejected && neuronRejected && containerRejected,
                 "retired_nametag_qualification_topics_rejected");

    // Seed authority version 5 carried the qualification seed-fault tail. A
    // persisted or delivered v5 authority must fail closed on decode.
    ProdigyStatefulStoreSeedAuthority retired = {};
    retired.protocolVersion = ProdigyStatefulStoreSeedAuthority::retiredQualificationSeedFaultVersion;
    retired.operationUUID = 2; retired.targetContainerUUID = 5; retired.sourceContainerUUID = 8;
    String retiredBytes;
    BitseryEngine::serialize(retiredBytes, retired);
    ProdigyStatefulStoreSeedAuthority retiredDecoded = {};
    suite.expect(!retiredBytes.empty() && !BitseryEngine::deserializeSafe(retiredBytes, retiredDecoded) &&
                 !prodigyStatefulStoreSeedAuthorityValid(retired),
                 "retired_qualification_seed_authority_version_fails_closed");
  }

  {
    Wormhole wormhole = {};
    wormhole.name.assign("cousin"_ctv);
    wormhole.externalAddress = IPAddress("2001:db8::44", true);
    wormhole.externalPort = 8443;
    wormhole.containerPort = 9443;
    wormhole.layer4 = IPPROTO_TCP;
    Vector<Wormhole> wormholes = {wormhole};
    SwitchboardWormholeDesiredState ordinary = {};
    ordinary.wormholes = wormholes;
    String legacy = {}, encoded = {};
    BitseryEngine::serialize(legacy, wormholes);
    suite.expect(prodigyEncodeWormholeDesiredState(ordinary, encoded) && encoded == legacy,
                 "wormhole_desired_ordinary_encoding_preserves_legacy_bytes");
    SwitchboardWormholeDesiredState decoded = {};
    suite.expect(prodigyDecodeWormholeDesiredState(legacy, decoded) && decoded.pairAdmissionTCPPorts.empty() &&
                     decoded.wormholes.size() == 1 && equalWormhole(decoded.wormholes.front(), wormhole),
                 "wormhole_desired_accepts_legacy_ordinary_vector");
    bytell_hash_map<uint64_t, Advertisement> advertisements = {};
    const uint64_t cousinService = MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(17, 3), 0);
    advertisements.emplace(cousinService,
        Advertisement(cousinService, ContainerState::healthy, ContainerState::destroying, 9443));
    SwitchboardWormholeDesiredState protectedState = {};
    suite.expect(prodigyBuildCousinWormholeDesiredState(wormholes, true, cousinService, advertisements, protectedState) &&
                     prodigyWormholeRequiresPairAdmission(protectedState, 9443, IPPROTO_TCP),
                 "wormhole_desired_cousin_definition_protects_before_active_lifecycle_state");
    for (uint64_t service : {
        MeshServices::constrainPrefixToGroup(MeshRegistry::Truth::clients, 0),
        MeshServices::constrainPrefixToGroup(MeshRegistry::Pulse::clients, 0),
        MeshServices::constrainPrefixToGroup(MeshRegistry::Radar::clients, 0),
        MeshServices::constrainPrefixToGroup(MeshRegistry::Hot::clients, 3),
        MeshServices::constrainPrefixToGroup(MeshRegistry::Cold::clients, 7),
        MeshServices::constrainPrefixToGroup(MeshRegistry::Pulse::siblings, 0),
        MeshServices::constrainPrefixToGroup(MeshRegistry::Radar::seeding, 0)}) {
      bytell_hash_map<uint64_t, Advertisement> retained = {};
      retained.emplace(service, Advertisement(service, ContainerState::healthy, ContainerState::destroying, 9443));
      SwitchboardWormholeDesiredState protectedRetained = {};
      suite.expect(prodigyBuildCousinWormholeDesiredState(wormholes, true, 0, retained, protectedRetained) &&
          prodigyWormholeRequiresPairAdmission(protectedRetained, 9443, IPPROTO_TCP),
          "database_client_and_graph_listeners_protected_before_first_publication");
    }
    auto declarations = wormholes;
    declarations.front().externalAddress = {};
    SwitchboardWormholeDesiredState declaredState = {};
    suite.expect(prodigyBuildCousinWormholeDesiredState(declarations, true, cousinService, advertisements, declaredState, false) &&
                     prodigyWormholeRequiresPairAdmission(declaredState, 9443, IPPROTO_TCP) &&
                     !prodigyWormholeDesiredStateValid(declaredState) &&
                     !prodigyEncodeWormholeDesiredState(declaredState, encoded),
                 "wormhole_cousin_declaration_accepts_unallocated_address_but_cannot_publish_it");
    declarations.front().externalAddress = IPAddress("192.0.2.44", false);
    suite.expect(!prodigyBuildCousinWormholeDesiredState(declarations, true, cousinService, advertisements, declaredState, false),
                 "wormhole_cousin_declaration_rejects_explicit_ipv4");
    suite.expect(prodigyEncodeWormholeDesiredState(protectedState, encoded) && encoded != legacy &&
                     prodigyDecodeWormholeDesiredState(encoded, decoded) &&
                     prodigyWormholeRequiresPairAdmission(decoded, 9443, IPPROTO_TCP),
                 "wormhole_desired_protected_envelope_roundtrip");
    Vector<Wormhole> legacyDecoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(encoded, legacyDecoded),
                 "wormhole_desired_legacy_reader_rejects_protected_envelope");
    String ordinaryRevision = {}, protectedRevision = {};
    suite.expect(prodigyComputeWormholeDesiredStateRevision(1, legacy, ordinaryRevision) &&
                     prodigyComputeWormholeDesiredStateRevision(1, encoded, protectedRevision) &&
                     ordinaryRevision != protectedRevision,
                 "wormhole_desired_admission_profile_changes_applied_revision");
    String corrupted = encoded;
    corrupted[1] = 'X';
    suite.expect(!prodigyDecodeWormholeDesiredState(corrupted, decoded),
                 "wormhole_desired_unknown_envelope_never_falls_back_to_public");
    corrupted = encoded;
    corrupted.resize(corrupted.size() - 1);
    suite.expect(!prodigyDecodeWormholeDesiredState(corrupted, decoded),
                 "wormhole_desired_truncated_protected_envelope_rejected");
    auto invalid = protectedState;
    invalid.protocolVersion = 2;
    suite.expect(!prodigyEncodeWormholeDesiredState(invalid, corrupted),
                 "wormhole_desired_unknown_version_rejected");
    String unsupportedBody = {};
    BitseryEngine::serialize(unsupportedBody, invalid);
    const bool unsupportedReserved = corrupted.reserve(sizeof(prodigyWormholeDesiredMagic) + unsupportedBody.size());
    corrupted.append(prodigyWormholeDesiredMagic, sizeof(prodigyWormholeDesiredMagic));
    corrupted.append(unsupportedBody);
    suite.expect(unsupportedReserved && !prodigyDecodeWormholeDesiredState(corrupted, decoded),
                 "wormhole_desired_unknown_received_version_rejected");
    invalid = protectedState;
    invalid.pairAdmissionTCPPorts.push_back(9443);
    suite.expect(!prodigyWormholeDesiredStateValid(invalid), "wormhole_desired_duplicate_protected_port_rejected");
    invalid = protectedState;
    invalid.pairAdmissionTCPPorts.front() = 9444;
    suite.expect(!prodigyWormholeDesiredStateValid(invalid), "wormhole_desired_missing_protected_target_rejected");
    advertisements.emplace(cousinService + 1,
        Advertisement(cousinService + 1, ContainerState::healthy, ContainerState::destroying, 9443));
    suite.expect(!prodigyBuildCousinWormholeDesiredState(wormholes, true, cousinService, advertisements, decoded),
                 "wormhole_desired_rejects_cousin_port_shared_with_another_service");
    advertisements.erase(cousinService + 1);
    wormholes.front().layer4 = IPPROTO_UDP;
    suite.expect(!prodigyBuildCousinWormholeDesiredState(wormholes, true, cousinService, advertisements, decoded),
                 "wormhole_desired_rejects_unsupported_cousin_udp_without_public_fallback");
    wormholes.front() = wormhole;
    wormholes.front().deliveryAddress = IPAddress("2001:db8:1::44", true);
    suite.expect(!prodigyBuildCousinWormholeDesiredState(wormholes, true, cousinService, advertisements, decoded),
                 "wormhole_desired_rejects_translated_protected_endpoint");
  }

  expectWireRoundTrip(suite, makeTlsResumptionKeyEpoch(9), "tls_resumption_key_epoch_decode_state", "tls_resumption_key_epoch_roundtrip_state", prodigyTlsResumptionKeyEpochsEqual);
  expectWireRoundTrip(suite, makeTlsResumptionSnapshot(), "tls_resumption_snapshot_decode_state", "tls_resumption_snapshot_roundtrip_state", prodigyTlsResumptionSnapshotsEqual);
  expectWireRoundTrip(suite, makeTlsResumptionApplyResult(), "tls_resumption_apply_result_decode_state", "tls_resumption_apply_result_roundtrip_state", equalTlsResumptionApplyResult);
  expectWireRoundTrip(suite, makeTlsIdentityApplyResult(), "tls_identity_apply_result_decode_state", "tls_identity_apply_result_roundtrip_state", equalTlsIdentityApplyResult);
  expectWireRoundTrip(suite, makeRoutableResourceLeaseReport(), "routable_resource_lease_report_decode_state", "routable_resource_lease_report_roundtrip_state", equalRoutableResourceLeaseReport);

  {
    ProdigyResumptionRegistry registry;
    TlsResumptionSnapshot snapshot = makeTlsResumptionSnapshot();
    TlsResumptionApplyResult applyResult = {};

    suite.expect(registry.applySnapshot(snapshot, &applyResult), "tls_resumption_registry_applies_valid_snapshot");
    suite.expect(
        applyResult.success &&
            applyResult.wormholeName.equal(snapshot.wormholeName) &&
            applyResult.generation == snapshot.generation &&
            applyResult.failureReason.empty(),
        "tls_resumption_registry_apply_result_has_no_secret_material");
    suite.expect(registry.snapshotsByWormhole.size() == 1, "tls_resumption_registry_stores_by_wormhole");

    const TlsResumptionSnapshot *found = registry.find(snapshot.wormholeName);
    suite.expect(found != nullptr && found->generation == snapshot.generation, "tls_resumption_registry_lookup_matches_bindings");

    const TlsResumptionKeyEpoch *issueKey = registry.currentIssueKey(snapshot.wormholeName, 111'002);
    suite.expect(issueKey != nullptr && issueKey->generation == snapshot.keyRing[1].generation, "tls_resumption_registry_selects_issue_key");

    bool crossThreadFound = false;
    std::thread lookupThread([&]() {
      const TlsResumptionKeyEpoch *threadIssueKey = registry.currentIssueKey(snapshot.wormholeName, 111'002);
      crossThreadFound = threadIssueKey != nullptr && threadIssueKey->generation == snapshot.keyRing[1].generation;
    });
    lookupThread.join();
    suite.expect(crossThreadFound, "tls_resumption_registry_lookup_is_thread_stable");

    const TlsResumptionKeyEpoch *acceptKey = registry.acceptKeyByID(
        snapshot.wormholeName,
        snapshot.keyRing[0].keyID,
        111'001);
    suite.expect(acceptKey != nullptr && acceptKey->generation == snapshot.keyRing[0].generation, "tls_resumption_registry_selects_accept_key_by_id");

    TlsResumptionSnapshot stale = snapshot;
    stale.generation -= 1;
    TlsResumptionApplyResult staleResult = {};
    suite.expect(registry.applySnapshot(stale, &staleResult) == false, "tls_resumption_registry_rejects_stale_generation");
    suite.expect(
        staleResult.success == false &&
            staleResult.failureReason.equal("stale generation"_ctv),
        "tls_resumption_registry_reports_stale_generation");

    TlsResumptionSnapshot invalid = snapshot;
    invalid.wormholeName.assign("invalid-secret"_ctv);
    invalid.generation += 1;
    for (uint8_t& byte : invalid.keyRing[0].masterSecret)
    {
      byte = 0;
    }
    TlsResumptionApplyResult invalidResult = {};
    suite.expect(registry.applySnapshot(invalid, &invalidResult) == false, "tls_resumption_registry_rejects_empty_secret");
    suite.expect(
        invalidResult.success == false &&
            invalidResult.failureReason.equal("epoch master secret required"_ctv),
        "tls_resumption_registry_reports_empty_secret");

    Vector<String> removedWormholeNames = {};
    removedWormholeNames.push_back(snapshot.wormholeName);
    const uint64_t removalGeneration = snapshot.generation + 2;
    Vector<TlsResumptionApplyResult> removalResults;
    suite.expect(registry.applyDelta({}, removedWormholeNames, removalGeneration, &removalResults), "tls_resumption_registry_applies_removal_delta");
    suite.expect(
        removalResults.size() == 1 &&
            removalResults[0].success &&
            removalResults[0].wormholeName.equal(snapshot.wormholeName) &&
            removalResults[0].generation == removalGeneration,
        "tls_resumption_registry_reports_removal_delta");
    suite.expect(registry.find(snapshot.wormholeName) == nullptr, "tls_resumption_registry_removes_wormhole");
  }

  {
    TlsResumptionApplyAck expected = makeTlsResumptionApplyAck();
    String encoded;
    suite.expect(ProdigyWire::serializeTlsResumptionApplyAck(encoded, expected), "tls_resumption_apply_ack_encode_wire");

    TlsResumptionApplyAck decoded;
    suite.expect(ProdigyWire::deserializeTlsResumptionApplyAck(encoded, decoded), "tls_resumption_apply_ack_decode_wire");
    suite.expect(
        decoded.results.size() == 1 &&
            equalTlsResumptionApplyResult(expected.results[0], decoded.results[0]),
        "tls_resumption_apply_ack_roundtrip_wire");

    String frame;
    suite.expect(
        ProdigyWire::constructPackedFrame(frame, ContainerTopic::credentialsRefresh, encoded),
        "tls_resumption_apply_ack_frame_encode_wire");
    Message *message = reinterpret_cast<Message *>(frame.data());

    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
        "tls_resumption_apply_ack_ack_valid_for_neuron");
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()) == false,
        "tls_resumption_apply_ack_ack_not_valid_as_hub_delta");

    TlsResumptionApplyAck decodedFromFrame;
    suite.expect(
        ProdigyWire::deserializeTlsResumptionApplyAckFramePayload(message->args, uint64_t(message->terminal() - message->args), decodedFromFrame),
        "tls_resumption_apply_ack_frame_decode_wire");
    suite.expect(
        decodedFromFrame.results.size() == 1 &&
            equalTlsResumptionApplyResult(expected.results[0], decodedFromFrame.results[0]),
        "tls_resumption_apply_ack_frame_roundtrip_wire");
  }

  {
    CredentialApplyAck expected = makeCredentialApplyAck();
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialApplyAck(encoded, expected), "credential_apply_ack_encode_wire");

    CredentialApplyAck decoded;
    suite.expect(ProdigyWire::deserializeCredentialApplyAck(encoded, decoded), "credential_apply_ack_decode_wire");
    suite.expect(equalCredentialApplyAck(expected, decoded), "credential_apply_ack_roundtrip_wire");

    String frame;
    suite.expect(
        ProdigyWire::constructPackedFrame(frame, ContainerTopic::credentialsRefresh, encoded),
        "credential_apply_ack_frame_encode_wire");
    Message *message = reinterpret_cast<Message *>(frame.data());

    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
        "credential_apply_ack_valid_for_neuron");
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()) == false,
        "credential_apply_ack_not_valid_as_hub_delta");

    CredentialApplyAck decodedFromFrame;
    suite.expect(
        ProdigyWire::deserializeCredentialApplyAckFramePayload(message->args, uint64_t(message->terminal() - message->args), decodedFromFrame),
        "credential_apply_ack_frame_decode_wire");
    suite.expect(equalCredentialApplyAck(expected, decodedFromFrame), "credential_apply_ack_frame_roundtrip_wire");
  }

  {
    ContainerParameters params{};
    params.deploymentID = (uint64_t(42) << 48) | 7;
    auto& group = params.globalSingleWriterMembership;
    group.protocolVersion = 1; group.genesisMemberIDs = {1, 2, 3}; group.highestAllocatedMemberID = 3;
    group.membershipUUID = 15; group.operationUUID = 16; group.localClusterUUID = 17;
    group.deploymentID = params.deploymentID; group.generation = 1; group.expectedCommittedConfigIndex = 22;
    group.expectedCommittedConfigSHA256.assign("1111111111111111111111111111111111111111111111111111111111111111"_ctv);
    for (int i = 1; i <= 3; ++i) {
      GlobalSingleWriterMember member{}; member.memberID = i; member.clusterUUID = group.localClusterUUID;
      member.containerUUID = 100 + i; member.privateIPv6 = IPAddress(uint128_t(i));
      group.members.push_back(member);
    }
    params.uuid = group.members[0].containerUUID;
    String bytes; ContainerParameters decoded{};
    suite.expect(ProdigyWire::serializeContainerParameters(bytes, params) &&
        ProdigyWire::deserializeContainerParameters(bytes, decoded) &&
        decoded.globalSingleWriterMembership.members.size() == 3 && decoded.globalSingleWriterMembership.genesisMemberIDs == group.genesisMemberIDs &&
        decoded.globalSingleWriterMembership.membershipUUID == group.membershipUUID,
        "three non-Truth global identities survive startup wire");
    if (bytes.size()) bytes.resize(bytes.size()-1);
    suite.expect(!ProdigyWire::deserializeContainerParameters(bytes,decoded),"reject truncated global membership projection");
    ProdigyMasterAuthorityRuntimeState state{}, restored{};
    state.generation = 2; state.globalSingleWriterMembershipProjections.push_back(group);
    bytes.clear(); BitseryEngine::serialize(bytes,state);
    suite.expect(BitseryEngine::deserializeSafe(bytes,restored) && restored.globalSingleWriterMembershipProjections.size()==1 &&
        restored.globalSingleWriterMembershipProjections[0].members.size()==3, "durable non-Truth global projection round trip");
    auto secondGroup = group; ++secondGroup.membershipUUID; ++secondGroup.deploymentID;
    for (auto& member : secondGroup.members) {
      member.containerUUID += 100;
      member.privateIPv6 = IPAddress(uint128_t(member.memberID + 100));
    }
    state.globalSingleWriterMembershipProjections.push_back(secondGroup); bytes.clear(); BitseryEngine::serialize(bytes,state);
    suite.expect(BitseryEngine::deserializeSafe(bytes,restored) && restored.globalSingleWriterMembershipProjections.size()==2,
                 "independent global groups share one durable authority");
    state.globalSingleWriterMembershipProjections.back().membershipUUID = group.membershipUUID;
    bytes.clear(); BitseryEngine::serialize(bytes,state);
    suite.expect(!BitseryEngine::deserializeSafe(bytes,restored), "duplicate global group identity is rejected");
    state.globalSingleWriterMembershipProjections.back() = secondGroup;
    state.globalSingleWriterMembershipProjections.back().deploymentID = group.deploymentID;
    bytes.clear(); BitseryEngine::serialize(bytes,state);
    suite.expect(!BitseryEngine::deserializeSafe(bytes,restored), "duplicate global deployment binding is rejected");
    state.globalSingleWriterMembershipProjections.back() = secondGroup;
    state.globalSingleWriterMembershipProjections.back().members[0].containerUUID = group.members[0].containerUUID;
    bytes.clear(); BitseryEngine::serialize(bytes,state);
    suite.expect(!BitseryEngine::deserializeSafe(bytes,restored), "cross-group container identity collision is rejected");
    state.globalSingleWriterMembershipProjections.back() = secondGroup;
    state.globalSingleWriterMembershipProjections.back().members[0].privateIPv6 = group.members[0].privateIPv6;
    bytes.clear(); BitseryEngine::serialize(bytes,state);
    suite.expect(!BitseryEngine::deserializeSafe(bytes,restored), "cross-group endpoint collision is rejected");
    auto unbound = group; unbound.deploymentID = 7;
    suite.expect(!prodigyGlobalSingleWriterMembershipProjectionValid(unbound), "global membership requires application identity");
    unbound = group; unbound.deploymentID = uint64_t(42) << 48;
    suite.expect(!prodigyGlobalSingleWriterMembershipProjectionValid(unbound), "global membership requires exact deployment version");
    suite.expect(!prodigyGlobalSingleWriterLocalMember(group,group.deploymentID+1,params.uuid), "global launch rejects wrong deployment");
    NeuronContainerBootstrap bootstrap = {}, restoredBootstrap = {};
    bootstrap.plan.uuid = params.uuid; bootstrap.plan.config = makeGlobalSingleWriterPlan().config;
    bootstrap.plan.isStateful = true; bootstrap.plan.nShardGroups = 1;
    bootstrap.plan.statefulMeshRoles = StatefulMeshRoles::forShardGroup(makeGlobalSingleWriterPlan().stateful, 42, 0);
    bootstrap.plan.globalSingleWriterMembership = group;
    bytes.clear(); BitseryEngine::serialize(bytes,bootstrap);
    suite.expect(BitseryEngine::deserializeSafe(bytes,restoredBootstrap) &&
        prodigyGlobalSingleWriterContainerPlanValid(restoredBootstrap.plan), "non_truth_global_neuron_bootstrap_roundtrip");
    bootstrap.plan.nShardGroups = 2; bytes.clear(); BitseryEngine::serialize(bytes,bootstrap);
    suite.expect(!BitseryEngine::deserializeSafe(bytes,restoredBootstrap), "global_neuron_bootstrap_rejects_multiple_shards");
    bootstrap.plan.nShardGroups = 1; bootstrap.plan.isStateful = false; bytes.clear(); BitseryEngine::serialize(bytes,bootstrap);
    suite.expect(!BitseryEngine::deserializeSafe(bytes,restoredBootstrap), "global_neuron_bootstrap_rejects_stateless_launch");
    ProdigyGlobalSingleWriterControl report = {};
    report.response = report.success = report.provisioned = true; report.exchangeUUID = 1; report.bootNonce = 2;
    report.membershipUUID = group.membershipUUID; report.operationUUID = group.operationUUID;
    report.localClusterUUID = group.localClusterUUID; report.containerUUID = params.uuid; report.memberID = 1;
    report.deploymentID = group.deploymentID; report.generation = 1; report.committedConfigIndex = report.appliedIndex = 3;
    report.term = 1; report.leaderMemberID = 1; report.members = group.members;
    suite.expect(prodigyGlobalSingleWriterCommittedConfigDigest(report.membershipUUID,report.deploymentID,report.committedConfigIndex,
        report.members,report.committedConfigSHA256) && prodigyGlobalSingleWriterControlReportValid(report),
        "non_truth_committed_quorum_report_valid");
    auto receiptReport = report;
    receiptReport.protocolVersion = 2;
    receiptReport.action = GlobalSingleWriterControlAction::inspectReservation;
    receiptReport.reservationTopic = 1;
    receiptReport.reservationRequestUUID = 71;
    receiptReport.minimumAppliedIndex = receiptReport.appliedIndex;
    receiptReport.reservationFound = true;
    receiptReport.reservationDigest.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    suite.expect(prodigyGlobalSingleWriterControlReportValid(receiptReport),
        "global_receipt_report_v2_preserves_member_bound_applied_proof");
    receiptReport.reservationDigest.clear();
    suite.expect(!prodigyGlobalSingleWriterControlReportValid(receiptReport),
        "global_receipt_report_requires_digest_when_receipt_exists");
    ++report.deploymentID;
    suite.expect(!prodigyGlobalSingleWriterControlReportValid(report), "global report digest binds exact deployment");
    auto successor = group;
    ++successor.generation;
    ++successor.members[0].containerUUID;
    suite.expect(!prodigyGlobalSingleWriterMembershipSuccessor(group, successor), "an existing vote cannot move to another container");
    successor = group;
    successor.genesisMemberIDs = {2, 3, 4};
    suite.expect(!prodigyGlobalSingleWriterMembershipSuccessor(group, successor), "genesis is immutable after replacement");
    successor = group;
    successor.highestAllocatedMemberID = 4;
    successor.retiredMemberIDs = {1};
    successor.members.erase(successor.members.begin());
    auto fresh = group.members[0]; fresh.memberID = 4; fresh.containerUUID = 104; fresh.privateIPv6 = IPAddress(uint128_t(4));
    successor.members.push_back(fresh);
    suite.expect(prodigyGlobalSingleWriterMembershipProjectionValid(successor) && prodigyGlobalSingleWriterMembershipSuccessor(group, successor),
                 "fresh voter supersedes retired binding");
    auto intermediate = successor;
    intermediate.members.back().role = GlobalSingleWriterMemberRole::learner;
    suite.expect(!prodigyGlobalSingleWriterMembershipProjectionValid(intermediate), "two voters require a replacement in progress");
    intermediate.replacementPending = true;
    suite.expect(prodigyGlobalSingleWriterMembershipProjectionValid(intermediate), "removed voter and caught-up learner before promotion");
    successor.retiredMemberIDs.clear();
    auto recycled = group; recycled.highestAllocatedMemberID = 4;
    suite.expect(!prodigyGlobalSingleWriterMembershipSuccessor(successor, recycled), "retired voter remains fenced after cleanup");
    group.retiredMemberIDs.push_back(1); bytes.clear();
    suite.expect(!ProdigyWire::serializeContainerParameters(bytes,params),"retired global voter cannot be projected");
  }

  {
    ContainerParameters expected = makeContainerParameters();
    String encoded;
    suite.expect(ProdigyWire::serializeContainerParameters(encoded, expected), "container_params_encode_wire");

    ContainerParameters decoded;
    suite.expect(ProdigyWire::deserializeContainerParameters(encoded, decoded), "container_params_decode_wire");
    suite.expect(equalContainerParameters(expected, decoded), "container_params_roundtrip_wire");
  }

  {
    ContainerParameters expected = makeContainerParameters();
    expected.subscriptionPairings.clear();
    expected.subscriptionPairings.map[0xABCDEF0000000006ULL] = {};
    String encoded;
    suite.expect(ProdigyWire::serializeContainerParameters(encoded, expected), "container_params_encode_empty_subscription_pairing_bucket");

    ContainerParameters decoded;
    suite.expect(ProdigyWire::deserializeContainerParameters(encoded, decoded), "container_params_decode_empty_subscription_pairing_bucket");
    suite.expect(decoded.subscriptionPairings.map.contains(0xABCDEF0000000006ULL) == false,
                 "container_params_decode_drops_empty_subscription_pairing_bucket");
    suite.expect(equalContainerParameters(expected, decoded), "container_params_empty_subscription_pairing_bucket_semantic_roundtrip");
  }

  {
    ContainerParameters expected = makeContainerParameters();
    expected.advertisementPairings.clear();
    expected.advertisementPairings.map[0xABCDEF0000000007ULL] = {};
    String encoded;
    suite.expect(ProdigyWire::serializeContainerParameters(encoded, expected), "container_params_encode_empty_advertisement_pairing_bucket");

    ContainerParameters decoded;
    suite.expect(ProdigyWire::deserializeContainerParameters(encoded, decoded), "container_params_decode_empty_advertisement_pairing_bucket");
    suite.expect(decoded.advertisementPairings.map.contains(0xABCDEF0000000007ULL) == false,
                 "container_params_decode_drops_empty_advertisement_pairing_bucket");
    suite.expect(equalContainerParameters(expected, decoded), "container_params_empty_advertisement_pairing_bucket_semantic_roundtrip");
  }

  {
    ContainerParameters expected = makeContainerParameters();
    expected.subscriptionPairings.map[0xABCDEF0000000006ULL] = {};
    expected.advertisementPairings.map[0xABCDEF0000000007ULL] = {};
    String encoded;
    suite.expect(ProdigyWire::serializeContainerParameters(encoded, expected), "container_params_encode_mixed_empty_pairing_buckets");

    ContainerParameters decoded;
    suite.expect(ProdigyWire::deserializeContainerParameters(encoded, decoded), "container_params_decode_mixed_empty_pairing_buckets");
    suite.expect(equalContainerParameters(expected, decoded), "container_params_mixed_empty_pairing_buckets_semantic_roundtrip");
  }

  {
    ContainerPlan plan = {};
    ContainerParameters expected = makeContainerParameters();
    suite.expect(plan.statefulStoreSeedAuthority.protocolVersion == 0 &&
                 expected.statefulStoreSeedAuthority.protocolVersion == 0,
                 "container_seed_authority_defaults_absent");
    String encoded;
    BitseryEngine::serialize(encoded, expected);
    ContainerParameters decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) &&
                 decoded.statefulStoreSeedAuthority.protocolVersion == 0,
                 "container_params_absent_authority_roundtrip");

    String authorityTail;
    BitseryEngine::serialize(authorityTail, expected.statefulStoreSeedAuthority);
    suite.expect(encoded.size() >= authorityTail.size(), "container_params_authority_tail_size");
    if (encoded.size() >= authorityTail.size())
    {
      encoded.resize(encoded.size() - authorityTail.size());
      decoded.statefulStoreSeedAuthority.protocolVersion = ProdigyStatefulStoreSeedAuthority::version;
      suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) &&
                   decoded.statefulStoreSeedAuthority.protocolVersion == 0,
                   "container_params_legacy_tail_authority_absent");
    }

    auto& authority = expected.statefulStoreSeedAuthority;
    authority.protocolVersion = ProdigyStatefulStoreSeedAuthority::version;
    authority.authorityGeneration = 1;
    authority.operationUUID = 2;
    authority.applicationID = 5;
    authority.storeKind = DeploymentIdentityStoreKind::graph;
    authority.shardGroup = 0;
    authority.nShardGroups = 1;
    authority.targetClusterUUID = 3;
    authority.targetDeploymentID = 4;
    authority.targetContainerUUID = 5;
    authority.sourceClusterUUID = 6;
    authority.sourceDeploymentID = 7;
    authority.sourceContainerUUID = 8;
    authority.seedGeneration = 9;
    authority.fixtureSHA256.assign("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    authority.expectedCatchupWatermarkSHA256 = authority.fixtureSHA256;
    authority.sourceContentWatermarkSHA256 = authority.fixtureSHA256;
    authority.sourceCatchupWatermarkSHA256 = authority.fixtureSHA256;
    BitseryEngine::serialize(encoded, expected);
    suite.expect(prodigyStatefulStoreSeedAuthorityValid(authority) &&
                 BitseryEngine::deserializeSafe(encoded, decoded) &&
                 prodigyStatefulStoreSeedAuthorityValid(decoded.statefulStoreSeedAuthority) &&
                 decoded.statefulStoreSeedAuthority.targetContainerUUID == authority.targetContainerUUID &&
                 decoded.statefulStoreSeedAuthority.sourceContainerUUID == authority.sourceContainerUUID &&
                 decoded.statefulStoreSeedAuthority.sourceContentWatermarkSHA256 == authority.sourceContentWatermarkSHA256,
                 "container_params_populated_authority_roundtrip");

    auto candidateAuthority = authority;
    candidateAuthority.protocolVersion = ProdigyStatefulStoreSeedAuthority::donorPoolVersion;
    candidateAuthority.sourceClusterUUID = 23;
    candidateAuthority.sourceDeploymentID = 24;
    candidateAuthority.sourceContainerUUID = 25;
    candidateAuthority.expectedCatchupWatermarkSHA256.clear();
    candidateAuthority.sourceBaselineOperationUUID = candidateAuthority.operationUUID;
    candidateAuthority.sourceRequestUUID = 30; candidateAuthority.sourceMemberRequestUUID = 31;
    candidateAuthority.seedRouteUUID = 26; candidateAuthority.cutUUID = 32; candidateAuthority.cutGeneration = 33;
    candidateAuthority.sourceCutScope = ProdigyStatefulStoreSourceCutScope::fullShardGroup;
    candidateAuthority.retainUntilMilliseconds = 22; candidateAuthority.manifestSHA256 = authority.fixtureSHA256;
    ProdigyStatefulStoreSeedCandidateAuthorization remote = {};
    remote.sourceClusterUUID = 23; remote.sourceDeploymentID = 24; remote.sourceContainerUUID = 25;
    remote.seedRouteUUID = 26; remote.targetGatewayMachineUUID = 27; remote.sourceGatewayMachineUUID = 28;
    remote.pairingID = 29; remote.sourceRequestUUID = 30; remote.sourceMemberRequestUUID = 31;
    remote.cutUUID = 32; remote.cutGeneration = 33; remote.leaseGeneration = 4;
    candidateAuthority.candidateAuthorizations.push_back(remote);
    suite.expect(prodigyStatefulStoreSeedAuthorityValid(candidateAuthority),
                 "remote_candidate_requires_session_commitment_and_lease");
    {
      // A donor pool names feeders only: any number of donors is valid with no
      // range assignment, and the pool round-trips exactly at v8.
      auto pool = candidateAuthority;
      auto second = remote; second.sourceContainerUUID = 35; second.pairingID = 36;
      auto third = remote; third.sourceContainerUUID = 37; third.pairingID = 38;
      pool.candidateAuthorizations.push_back(second); pool.candidateAuthorizations.push_back(third);
      String poolEncoded; ProdigyStatefulStoreSeedAuthority poolDecoded;
      suite.expect(prodigyStatefulStoreSeedAuthorityValid(pool) && BitseryEngine::serialize(poolEncoded, pool) &&
                   BitseryEngine::deserializeSafe(poolEncoded, poolDecoded) &&
                   poolDecoded.candidateAuthorizations == pool.candidateAuthorizations &&
                   prodigyStatefulStoreSeedAuthorityValid(poolDecoded),
                   "donor_pool_roundtrips_without_range_assignment");
      auto duplicate = pool; duplicate.candidateAuthorizations[2].pairingID = duplicate.candidateAuthorizations[1].pairingID;
      suite.expect(!prodigyStatefulStoreSeedAuthorityValid(duplicate), "donor_pool_rejects_duplicate_pairing");

      // A retained v7 record still decodes; its range words are consumed and
      // discarded, and the decoded authority is never valid.
      auto legacy = pool; legacy.protocolVersion = ProdigyStatefulStoreSeedAuthority::candidateAuthorizationVersion;
      String legacyEncoded; ProdigyStatefulStoreSeedAuthority legacyDecoded;
      suite.expect(BitseryEngine::serialize(legacyEncoded, legacy) && legacyEncoded.size() == poolEncoded.size() + 3 * 8 &&
                   BitseryEngine::deserializeSafe(legacyEncoded, legacyDecoded) &&
                   legacyDecoded.candidateAuthorizations == pool.candidateAuthorizations &&
                   legacyDecoded.protocolVersion == ProdigyStatefulStoreSeedAuthority::candidateAuthorizationVersion &&
                   !prodigyStatefulStoreSeedAuthorityValid(legacyDecoded),
                   "legacy_range_block_authority_decodes_but_is_invalid");
    }
    candidateAuthority.candidateAuthorizations.front().leaseGeneration = 0;
    suite.expect(!prodigyStatefulStoreSeedAuthorityValid(candidateAuthority),
                 "remote_candidate_rejects_missing_session_lease");
  }

  {
    ContainerParameters expected = makeContainerParameters();
    expected.wormholes.push_back(makeContainerParametersWormhole());

    String encoded;
    BitseryEngine::serialize(encoded, expected);
    int fd = Memfd::create("test.container.params"_ctv);
    suite.expect(fd >= 0 && Memfd::writeAll(fd, encoded), "container_params_full_payload_memfd_write");

    char fdText[32] = {};
    snprintf(fdText, sizeof(fdText), "%d", fd);
    setenv("PRODIGY_PARAMS_FD", fdText, 1);

    char arg0[] = "prodigy_wire_unit";
    char *argv[] = {arg0, nullptr};
    ContainerParameters decoded;
    suite.expect(
        ProdigyWire::readContainerParametersFromProcessArgs(1, argv, decoded),
        "container_params_process_args_decode_full_wormhole_payload");
    suite.expect(equalContainerParameters(expected, decoded), "container_params_process_args_full_wormhole_roundtrip");

    unsetenv("PRODIGY_PARAMS_FD");
    if (fd >= 0)
    {
      close(fd);
    }
  }

  {
    StatefulMeshRoles roles = makeStatefulMeshRoles();
    suite.expect(roles.classify(roles.client) == StatefulMeshRole::client, "stateful_mesh_roles_classify_client");
    suite.expect(roles.classify(roles.sibling) == StatefulMeshRole::sibling, "stateful_mesh_roles_classify_sibling");
    suite.expect(roles.classify(roles.cousin) == StatefulMeshRole::cousin, "stateful_mesh_roles_classify_cousin");
    suite.expect(roles.classify(roles.seeding) == StatefulMeshRole::seeding, "stateful_mesh_roles_classify_seeding");
    suite.expect(roles.classify(roles.sharding) == StatefulMeshRole::sharding, "stateful_mesh_roles_classify_sharding");
  }

  {
    CredentialBundle expected = makeContainerParameters().credentialBundle;
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialBundle(encoded, expected), "credential_bundle_encode_wire");

    CredentialBundle decoded;
    suite.expect(ProdigyWire::deserializeCredentialBundle(encoded, decoded), "credential_bundle_decode_wire");
    suite.expect(equalCredentialBundle(expected, decoded), "credential_bundle_roundtrip_wire");

    CredentialBundle invalidRole = expected;
    invalidRole.tlsResumptionSnapshots[0].keyRing[0].role = TlsResumptionKeyRole(99);
    suite.expect(
        ProdigyWire::serializeCredentialBundle(encoded, invalidRole) == false,
        "credential_bundle_rejects_invalid_tls_resumption_key_role");
  }

  {
    CredentialDelta expected = makeCredentialDelta();
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialDelta(encoded, expected), "credential_delta_encode_wire");

    CredentialDelta decoded;
    suite.expect(ProdigyWire::deserializeCredentialDelta(encoded, decoded), "credential_delta_decode_wire");
    suite.expect(equalCredentialDelta(expected, decoded), "credential_delta_roundtrip_wire");
  }

  {
    String encoded;
    suite.expect(
        ProdigyWire::serializeResourceDeltaPayload(encoded, uint16_t(4), uint32_t(1024), uint32_t(2048), true, uint32_t(30)),
        "resource_delta_encode_wire");

    uint16_t logicalCores = 0;
    uint32_t memoryMB = 0;
    uint32_t storageMB = 0;
    bool isDownscale = false;
    uint32_t graceSeconds = 0;
    suite.expect(
        ProdigyWire::deserializeResourceDeltaPayload(encoded.data(), encoded.size(), logicalCores, memoryMB, storageMB, isDownscale, graceSeconds),
        "resource_delta_decode_wire");
    suite.expect(
        logicalCores == 4 && memoryMB == 1024 && storageMB == 2048 && isDownscale && graceSeconds == 30,
        "resource_delta_roundtrip_wire");
  }

  {
    String encoded;
    suite.expect(
        ProdigyWire::serializeAdvertisementPairingPayload(
            encoded,
            uint128_t(0x101),
            uint128_t(0x202),
            0xABCD000000000111ULL,
            uint16_t(0xABCD),
            true),
        "advertisement_pairing_encode_wire");

    uint128_t secret = 0;
    uint128_t address = 0;
    uint64_t service = 0;
    uint16_t applicationID = 0;
    bool activate = false;
    suite.expect(
        ProdigyWire::deserializeAdvertisementPairingPayload(encoded.data(), encoded.size(), secret, address, service, applicationID, activate),
        "advertisement_pairing_decode_wire");
    suite.expect(
        secret == uint128_t(0x101) &&
            address == uint128_t(0x202) &&
            service == 0xABCD000000000111ULL &&
            applicationID == uint16_t(0xABCD) &&
            activate,
        "advertisement_pairing_roundtrip_wire");
  }

  {
    String encoded;
    suite.expect(
        ProdigyWire::serializeSubscriptionPairingPayload(
            encoded,
            uint128_t(0x505),
            uint128_t(0x606),
            0x4321000000000333ULL,
            uint16_t(19'111),
            uint16_t(0x4321),
            false),
        "subscription_pairing_encode_wire");

    uint128_t secret = 0;
    uint128_t address = 0;
    uint64_t service = 0;
    uint16_t port = 0;
    uint16_t applicationID = 0;
    bool activate = true;
    suite.expect(
        ProdigyWire::deserializeSubscriptionPairingPayload(encoded.data(), encoded.size(), secret, address, service, port, applicationID, activate),
        "subscription_pairing_decode_wire");
    suite.expect(
        secret == uint128_t(0x505) &&
            address == uint128_t(0x606) &&
            service == 0x4321000000000333ULL &&
            port == uint16_t(19'111) &&
            applicationID == uint16_t(0x4321) &&
            activate == false,
        "subscription_pairing_roundtrip_wire");
  }

  {
    CredentialDelta expected = makeCredentialDelta();
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialDelta(encoded, expected), "credential_delta_frame_encode_wire_payload");

    String frame;
    suite.expect(
        ProdigyWire::constructPackedFrame(frame, ContainerTopic::credentialsRefresh, encoded),
        "credential_delta_frame_encode_wire");
    Message *message = reinterpret_cast<Message *>(frame.data());

    CredentialDelta decoded;
    suite.expect(
        ProdigyWire::deserializeCredentialDeltaFramePayload(message->args, uint64_t(message->terminal() - message->args), decoded),
        "credential_delta_frame_decode_wire");
    suite.expect(equalCredentialDelta(expected, decoded), "credential_delta_frame_roundtrip_wire");
  }

  {
    TaskExecutionRecord once = {};
    once.executionID = 0x1002000000000003ULL;
    once.applicationID = 0x1002;
    once.versionID = 3;
    once.policy = TaskExecutionPolicy::runOnce;
    once.state = TaskExecutionState::running;
    once.currentAttemptNumber = 1;
    TaskAttemptRecord failed = {};
    failed.attemptNumber = 1;
    failed.state = TaskExecutionState::failed;
    failed.termination.kind = TaskTerminationKind::exited;
    failed.termination.exitCode = 42;
    suite.expect(taskExecutionCommitAttempt(once, failed, 1000), "task_run_once_failure_commits");
    suite.expect(
        once.state == TaskExecutionState::failed &&
            once.attemptsFailed == 1 &&
            once.completedAtMs == 1000 &&
            once.expiresAtMs == 1000 + prodigyTaskExecutionRecordRetentionMs &&
            once.expired(once.expiresAtMs) &&
            once.hasFinalAttempt,
        "task_run_once_failure_is_terminal_and_retained_24h");

    TaskExecutionRecord retry = {};
    retry.policy = TaskExecutionPolicy::untilSucceeded;
    retry.state = TaskExecutionState::running;
    retry.currentAttemptNumber = 1;
    suite.expect(taskExecutionCommitAttempt(retry, failed, 2000), "task_until_success_failure_commits");
    suite.expect(
        retry.state == TaskExecutionState::retrying &&
            retry.attemptsFailed == 1 &&
            retry.terminal() == false &&
            retry.hasLatestNonSuccessAttempt &&
            retry.hasFinalAttempt == false,
        "task_until_success_failure_retries_without_final_record");
    suite.expect(taskExecutionTransition(retry, TaskExecutionState::assigned, 2100), "task_until_success_retry_reassigns");
    suite.expect(taskExecutionTransition(retry, TaskExecutionState::running, 2100), "task_until_success_retry_runs");
    TaskAttemptRecord succeeded = failed;
    succeeded.attemptNumber = 2;
    succeeded.state = TaskExecutionState::succeeded;
    succeeded.termination.exitCode = 0;
    suite.expect(taskExecutionCommitAttempt(retry, succeeded, 3000), "task_until_success_success_commits");
    suite.expect(
        retry.state == TaskExecutionState::succeeded &&
            retry.attemptsSucceeded == 1 &&
            retry.attemptsFailed == 1 &&
            retry.currentAttemptNumber == 2 &&
            retry.hasFinalAttempt,
        "task_until_success_success_finishes_logical_execution");

    TaskExecutionRecord exhausted = {};
    exhausted.policy = TaskExecutionPolicy::untilSucceeded;
    exhausted.state = TaskExecutionState::running;
    exhausted.currentAttemptNumber = prodigyTaskUntilSucceededMaximumAttempts - 1u;
    TaskAttemptRecord finalFailure = failed;
    finalFailure.attemptNumber = prodigyTaskUntilSucceededMaximumAttempts;
    suite.expect(taskExecutionCommitAttempt(exhausted, finalFailure, 3500),
                 "task_until_success_final_allowed_failure_commits");
    suite.expect(exhausted.state == TaskExecutionState::failed &&
                    exhausted.attemptsFailed == 1 &&
                    exhausted.hasFinalAttempt &&
                    exhausted.completedAtMs == 3500 &&
                    exhausted.expiresAtMs == 3500 + prodigyTaskExecutionRecordRetentionMs,
                 "task_until_success_exhaustion_is_terminal_and_retained");
    TaskExecutionRecord exhaustedTerminal = exhausted;
    TaskAttemptRecord forbiddenRetry = finalFailure;
    forbiddenRetry.attemptNumber += 1;
    suite.expect(taskExecutionCommitAttempt(exhausted, forbiddenRetry, 3600) == false && exhausted == exhaustedTerminal,
                 "task_until_success_terminal_execution_rejects_fixture_mutating_retry");

    String encoded;
    BitseryEngine::serialize(encoded, retry);
    TaskExecutionRecord decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) && decoded == retry, "task_execution_record_roundtrip_wire");

    TaskAttemptJournalRecord journal = {};
    journal.deploymentID = once.executionID;
    journal.attemptNumber = 7;
    journal.containerUUID = uint128_t(0x5555);
    journal.state = TaskAttemptJournalState::terminal;
    journal.updatedAtMs = 4000;
    journal.hasTermination = true;
    journal.termination = succeeded.termination;
    encoded.clear();
    BitseryEngine::serialize(encoded, journal);
    TaskAttemptJournalRecord decodedJournal = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decodedJournal) && decodedJournal == journal && journal.terminalOutbox(), "task_attempt_journal_roundtrip_wire");

    String frame;
    Message::construct(frame, MothershipTopic::pullTaskReport, uint64_t(once.executionID));
    Message *message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "task_report_request_valid_for_mothership");

    TaskTermination termination = {};
    termination.kind = TaskTerminationKind::exited;
    termination.result.assign("done"_ctv);
    String serializedTermination;
    BitseryEngine::serialize(serializedTermination, termination);
    frame.clear();
    Message::construct(frame, NeuronTopic::taskAttemptTerminal, once.executionID, uint32_t(7), uint128_t(0x5555), serializedTermination);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "task_attempt_terminal_valid_for_brain");
    frame.clear();
    Message::construct(frame, NeuronTopic::taskAttemptTerminalAck, once.executionID, uint32_t(7));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "task_attempt_terminal_ack_valid_for_neuron");

    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv, true, "0123456789abcdef"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_with_installed_bundle_digest_valid_for_brain");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
                       true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(1));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_accepts_cousin_discovery_capability_tail");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
                       true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(2));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_rejects_unknown_cousin_discovery_capability_tail");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
        true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(3), uint8_t(1), uint8_t(1), uint8_t(3));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_accepts_current_aegis_capabilities");
    for (uint8_t pairVersion : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(3), uint8_t(4)}) {
      frame.clear();
      Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
          true, "0123456789abcdef"_ctv, uint8_t(1), pairVersion);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) ==
          (pairVersion >= 1 && pairVersion <= 3), "neuron_registration_pair_capability_versions");
    }
    for (uint8_t purposeVersion : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(3), uint8_t(4)}) {
      frame.clear();
      Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
          true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(1), uint8_t(1), purposeVersion);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) == (purposeVersion == 2 || purposeVersion == 3),
          "neuron_registration_purpose_capability_versions_after_lifecycle");
      if (purposeVersion == 2 || purposeVersion == 3) {
        frame.clear();
        Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
            true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(1), uint8_t(1), purposeVersion, uint8_t(1));
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
            "neuron_registration_rejects_unrecognized_extra_tail");
      }
    }

    ProdigyCousinDiscoveryQuery cousinQuery = {};
    cousinQuery.permissionUUID = 0x5c11;
    cousinQuery.slot = 7;
    String serializedCousinQuery = {};
    BitseryEngine::serialize(serializedCousinQuery, cousinQuery);
    frame.clear();
    Message::construct(frame, MothershipTopic::pullCousinCounterparts, serializedCousinQuery);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "pull_cousin_counterparts_accepts_bounded_query_envelope");
    String oversizedDiscovery = {};
    const bool oversizedDiscoveryReserved = oversizedDiscovery.reserve(ProdigyCousinDiscoveryMaximumBytes + 1);
    suite.expect(oversizedDiscoveryReserved, "cousin_discovery_oversized_fixture_reserves_payload");
    oversizedDiscovery.resize(ProdigyCousinDiscoveryMaximumBytes + 1);
    frame.clear();
    Message::construct(frame, NeuronTopic::cousinDiscoverySnapshot, oversizedDiscovery);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "cousin_discovery_snapshot_rejects_oversized_envelope");
    frame.clear();
    Message::construct(frame, NeuronTopic::updateBundle, true, "0123456789abcdef"_ctv, ""_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_bundle_stage_digest_ack_valid_for_brain");
    frame.clear();
    Message::construct(frame, NeuronTopic::updateBundle, "bundle"_ctv, "0123456789abcdef"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "neuron_bundle_stage_request_valid_for_neuron");

    // The update request is explicitly framed so a new coordinator never
    // mistakes an unframed legacy bundle for a concurrency-aware request.
    frame.clear();
    Message::construct(
        frame,
        MothershipTopic::updateProdigy,
        ProdigyUpdateSelfConcurrencyRequestTag,
        uint8_t(ProdigyUpdateSelfMinimumConcurrency),
        "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "update_prodigy_concurrency_request_accepts_tag_limit_and_bundle");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "update_prodigy_legacy_bundle_remains_structurally_valid");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, "wrong-update-tag"_ctv,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency), "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_wrong_tag");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency - 1), "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_zero_limit");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMaximumConcurrency + 1), "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_limit_above_two");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_requires_bundle");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency), "bundle"_ctv, "trailing"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_trailing_payload");

    ContainerLogsOperation logs = {};
    logs.requestID = 71;
    logs.applicationID = 16;
    logs.maximumBytes = 4096;
    logs.success = true;
    ContainerLogEntry& logEntry = logs.entries.emplace_back();
    logEntry.machineUUID = uint128_t(0x7111);
    logEntry.containerUUID = uint128_t(0x7222);
    logEntry.capturedAtMs = 7300;
    logEntry.running = true;
    logEntry.standardOutput.assign("stdout\n"_ctv);
    logEntry.standardError.assign("stderr\n"_ctv);
    encoded.clear();
    BitseryEngine::serialize(encoded, logs);
    ContainerLogsOperation decodedLogs = {};
    suite.expect(
        BitseryEngine::deserializeSafe(encoded, decodedLogs) &&
            decodedLogs.requestID == logs.requestID && decodedLogs.applicationID == logs.applicationID &&
            decodedLogs.entries.size() == 1 && decodedLogs.entries[0].machineUUID == logEntry.machineUUID &&
            decodedLogs.entries[0].containerUUID == logEntry.containerUUID &&
            decodedLogs.entries[0].standardOutput.equal(logEntry.standardOutput) &&
            decodedLogs.entries[0].standardError.equal(logEntry.standardError),
        "container_logs_operation_roundtrip_wire");
    frame.clear();
    Message::construct(frame, MothershipTopic::pullContainerLogs, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "container_logs_operation_valid_for_mothership");
    frame.clear();
    Message::construct(frame, NeuronTopic::pullContainerLogs, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
            ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "container_logs_operation_valid_bidirectionally_for_neuron");

    String taskResult;
    taskResult.assign("ok"_ctv);
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(
            uint16_t(ContainerTopic::taskResult),
            reinterpret_cast<uint8_t *>(taskResult.data()),
            reinterpret_cast<uint8_t *>(taskResult.data() + taskResult.size())),
        "task_result_valid_for_neuron");
    // Global single-writer control is a normal bounded exchange at every
    // boundary.  Exercise each production direction with a real encoded
    // request, not a hand-built variable-length payload.
    ProdigyGlobalSingleWriterControl globalControl = {};
    globalControl.action = GlobalSingleWriterControlAction::inspect;
    globalControl.membershipUUID = 1; globalControl.operationUUID = 2;
    globalControl.localClusterUUID = 3; globalControl.containerUUID = 4;
    globalControl.deploymentID = (uint64_t(42) << 48) | 1;
    globalControl.memberID = 1;
    suite.expect(prodigyGlobalSingleWriterControlRequestValid(globalControl), "global_single_writer_control_fixture_is_valid_request");
    auto receiptControl = globalControl;
    receiptControl.protocolVersion = 2;
    receiptControl.action = GlobalSingleWriterControlAction::inspectReservation;
    receiptControl.reservationTopic = 1;
    receiptControl.reservationRequestUUID = 77;
    receiptControl.minimumAppliedIndex = 9;
    suite.expect(prodigyGlobalSingleWriterControlRequestValid(receiptControl),
        "global_receipt_inspection_v2_request_is_member_bound");
    String receiptControlPayload = {};
    ProdigyGlobalSingleWriterControl restoredReceiptControl = {};
    suite.expect(BitseryEngine::serialize(receiptControlPayload, receiptControl) &&
        BitseryEngine::deserializeSafe(receiptControlPayload, restoredReceiptControl) &&
        restoredReceiptControl.protocolVersion == 2 &&
        restoredReceiptControl.action == GlobalSingleWriterControlAction::inspectReservation &&
        restoredReceiptControl.reservationTopic == receiptControl.reservationTopic &&
        restoredReceiptControl.reservationRequestUUID == receiptControl.reservationRequestUUID &&
        restoredReceiptControl.minimumAppliedIndex == receiptControl.minimumAppliedIndex &&
        prodigyGlobalSingleWriterControlRequestValid(restoredReceiptControl),
        "global_receipt_inspection_v2_roundtrips_without_reframing_v1");
    receiptControl.protocolVersion = 1;
    suite.expect(!prodigyGlobalSingleWriterControlRequestValid(receiptControl),
        "global_receipt_inspection_rejects_v1_reflection");
    String globalControlPayload = {};
    suite.expect(BitseryEngine::serialize(globalControlPayload, globalControl), "global_single_writer_control_fixture_encodes");
    frame.clear(); Message::construct(frame, MothershipTopic::globalSingleWriterControl, globalControlPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "global_single_writer_control_mothership_ingress_accepts_encoded_frame");
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() - 1),
                 "global_single_writer_control_mothership_ingress_rejects_truncated_frame");

    frame.clear(); Message::construct(frame, NeuronTopic::globalSingleWriterControl, globalControlPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
                 "global_single_writer_control_neuron_to_brain_accepts_encoded_frame");
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal() - 1),
                 "global_single_writer_control_neuron_to_brain_rejects_truncated_frame");
    frame.clear(); Message::construct(frame, NeuronTopic::globalSingleWriterControl, globalControl.containerUUID, globalControlPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
                 "global_single_writer_control_brain_to_neuron_accepts_encoded_frame");
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal() - 1),
                 "global_single_writer_control_brain_to_neuron_rejects_truncated_frame");

    frame.clear(); Message::construct(frame, ContainerTopic::globalSingleWriterControl, globalControlPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
                 "global_single_writer_control_container_to_neuron_accepts_encoded_frame");
    suite.expect(!ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal() - 1),
                 "global_single_writer_control_container_to_neuron_rejects_truncated_frame");
    suite.expect(ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
                 "global_single_writer_control_neuron_to_container_accepts_encoded_frame");
    suite.expect(!ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal() - 1),
                 "global_single_writer_control_neuron_to_container_rejects_truncated_frame");

    String globalControlAtCap;
    std::array<uint8_t, 16 * 1024> capBytes{};
    globalControlAtCap.assign(capBytes.data(), capBytes.size());
    auto globalControlCapChecks = [&](const char *name, auto topic, auto validator, bool withContainer) {
      frame.clear();
      if (withContainer) Message::construct(frame, topic, globalControl.containerUUID, globalControlAtCap);
      else Message::construct(frame, topic, globalControlAtCap);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(validator(message->topic, message->args, message->terminal()), name);
      globalControlAtCap.append(uint8_t(0));
      frame.clear();
      if (withContainer) Message::construct(frame, topic, globalControl.containerUUID, globalControlAtCap);
      else Message::construct(frame, topic, globalControlAtCap);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!validator(message->topic, message->args, message->terminal()), "global_single_writer_control_rejects_over_16k");
      globalControlAtCap.resize(globalControlAtCap.size() - 1);
    };
    // The two remaining families have distinct direction validators; Mothership
    // is checked explicitly because its topic is not a Neuron/Container enum.
    frame.clear(); Message::construct(frame, MothershipTopic::globalSingleWriterControl, globalControlAtCap);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "global_single_writer_control_mothership_accepts_16k");
    globalControlAtCap.append(uint8_t(0)); frame.clear(); Message::construct(frame, MothershipTopic::globalSingleWriterControl, globalControlAtCap);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "global_single_writer_control_mothership_rejects_over_16k");
    globalControlAtCap.resize(globalControlAtCap.size() - 1);
    globalControlCapChecks("global_single_writer_control_neuron_to_brain_accepts_16k", NeuronTopic::globalSingleWriterControl,
        ProdigyIngressValidation::validateNeuronPayloadForBrain, false);
    globalControlCapChecks("global_single_writer_control_brain_to_neuron_accepts_16k", NeuronTopic::globalSingleWriterControl,
        ProdigyIngressValidation::validateNeuronPayloadForNeuron, true);
    globalControlCapChecks("global_single_writer_control_container_to_neuron_accepts_16k", ContainerTopic::globalSingleWriterControl,
        ProdigyIngressValidation::validateContainerPayloadForNeuron, false);
    globalControlCapChecks("global_single_writer_control_neuron_to_container_accepts_16k", ContainerTopic::globalSingleWriterControl,
        ProdigyIngressValidation::validateContainerPayloadForHub, false);
    String storeReceiptPayload;
    ProdigyStatefulStoreReceipt storeReceipt;
    // A native catch-up receipt uses the authenticated local control stream
    // in a cluster with no enrolled cousins. Routed proofs keep their carrier.
    for (uint32_t version = 1; version <= 7; ++version) {
      auto receipt = storeReceipt;
      receipt.protocolVersion = version;
      suite.expect(receipt.usesLocalSeedPairing() == (version == 5 || version == 6),
                   "store_receipt_uses_local_control_only_for_local_cut_and_native_handoff");
    }
    storeReceipt.protocolVersion = ProdigyStatefulStoreReceipt::localSourceCutVersion;
    suite.expect(BitseryEngine::serialize(storeReceiptPayload, storeReceipt), "local_store_receipt_fixture_encodes");
    frame.clear(); Message::construct(frame, ContainerTopic::statefulStoreReceipt, storeReceiptPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
                 "local_store_receipt_container_to_neuron_accepts_encoded_frame");
    suite.expect(!ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal() - 1),
                 "local_store_receipt_container_to_neuron_rejects_truncated_frame");

    // New control topics use the ordinary bounded variable framing. These
    // tests pass explicit frame bounds so truncation/trailing bytes cannot be
    // hidden by a stale Message::size field.
    ProdigyUpgradeAdmissionObservationRequest upgradeRequest = {};
    upgradeRequest.receiptVersion = 1; upgradeRequest.authorityGeneration = 2;
    upgradeRequest.requesterTransportGeneration = 3; upgradeRequest.masterUUID = 4;
    upgradeRequest.masterBootNs = 5; upgradeRequest.nonce = 6; upgradeRequest.requestedAtMs = 7;
    upgradeRequest.operationID.assignItoh(uint128_t(1));
    upgradeRequest.targetBundleSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    upgradeRequest.targetContractSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
    upgradeRequest.requiredStagingBytes = 4096;
    String upgradePayload = {}; BitseryEngine::serialize(upgradePayload, upgradeRequest);
    frame.clear(); Message::construct(frame, BrainTopic::observeUpgradeAdmission, upgradePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()),
                 "upgrade_observation_request_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() - 1),
                 "upgrade_observation_request_ingress_truncated");
    frame.append(uint8_t(0));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(uint16_t(BrainTopic::observeUpgradeAdmission), message->args,
                 reinterpret_cast<uint8_t *>(frame.data() + frame.size())), "upgrade_observation_request_ingress_trailing");
    ProdigyUpgradeAdmissionPeerObservation upgradeResponse = {}; upgradeResponse.brainUUID=8; upgradeResponse.machineUUID=8;
    upgradeResponse.receiptVersion=1; upgradeResponse.authorityGeneration=2; upgradeResponse.requesterTransportGeneration=3;
    upgradeResponse.masterUUID=4; upgradeResponse.masterBootNs=5; upgradeResponse.nonce=6; upgradeResponse.observedAtMs=7;
    upgradePayload.clear(); BitseryEngine::serialize(upgradePayload, upgradeResponse);
    frame.clear(); Message::construct(frame, BrainTopic::observeUpgradeAdmissionResponse, upgradePayload); message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic,message->args,message->terminal()), "upgrade_observation_response_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic,message->args,message->terminal()-1), "upgrade_observation_response_ingress_truncated");
    frame.clear(); Message::construct(frame, BrainTopic::advertiseCapabilities, uint64_t(1)); message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()), "upgrade_capability_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() - 1), "upgrade_capability_ingress_truncated");
    for (uint8_t response : {uint8_t(0), uint8_t(1)})
    {
      String digest;
      if (response) digest.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
      frame.clear(); Message::construct(frame, BrainTopic::observeAuthorityElection, response, uint64_t(7),
          response ? uint64_t(14) : uint64_t(0), digest);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()),
          "authority_election_frontier_ingress_valid");
      suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() - 1),
          "authority_election_frontier_ingress_truncated");
      suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() + 1),
          "authority_election_frontier_ingress_trailing");
      frame.clear(); Message::construct(frame, BrainTopic::observeAuthorityElection, response, uint64_t(0),
          response ? uint64_t(14) : uint64_t(0), digest);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()),
          "authority_election_frontier_ingress_zero_nonce_rejected");
    }
    ProdigyDeploymentPlacementPolicy placement = {}; placement.applicationID=1; placement.versionID=2;
    placement.operationID.assign("00000000-0000-4000-8000-000000000001"_ctv); placement.eligibleMachineUUIDs.push_back(3);
    String placementPayload = {}; BitseryEngine::serialize(placementPayload, placement);
    frame.clear(); Message::construct(frame, MothershipTopic::commitDeploymentPlacementPolicy, placementPayload); message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic,message->args,message->terminal()), "placement_policy_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic,message->args,message->terminal()-1), "placement_policy_ingress_truncated");

    String lifecyclePayload;
    for (unsigned index = 0; index < 4096; ++index) lifecyclePayload.append('x');
    for (const auto topic : {MothershipTopic::requestTransportCredentialLifecycle, MothershipTopic::pullTransportCredentialLifecycle})
    {
      frame.clear(); Message::construct(frame, topic, lifecyclePayload); message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) &&
          !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() - 1),
          "transport_lifecycle_operator_ingress_accepts_bound_and_rejects_truncation");
      auto oversized = lifecyclePayload; oversized.append('x');
      frame.clear(); Message::construct(frame, topic, oversized); message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
          "transport_lifecycle_operator_ingress_rejects_oversized_payload");
    }
    frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycle, uint128_t(1), lifecyclePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal() - 1),
        "transport_lifecycle_projection_ingress_checks_frame_boundaries");
    frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycle, uint128_t(0), lifecyclePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "transport_lifecycle_projection_ingress_rejects_zero_nonce");
    lifecyclePayload.clear();
    for (unsigned index = 0; index < 1048577; ++index) lifecyclePayload.append('x');
    frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycle, uint128_t(1), lifecyclePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "transport_lifecycle_projection_ingress_rejects_oversized_payload");
    for (const uint8_t invalid : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(3)})
    {
      frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycleAck,
          uint128_t(invalid == 1 ? 0 : 1), uint64_t(invalid == 2 ? 0 : 2), uint8_t(invalid == 3 ? 2 : 1));
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) == (invalid == 0),
          "transport_lifecycle_ack_ingress_checks_nonce_generation_and_boolean");
    }

    ProdigyUpgradeAdmissionReportRequest admissionRequest = {};
    admissionRequest.operationID.assignItoh(uint128_t(1));
    admissionRequest.targetBundleSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    admissionRequest.targetContractSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
    admissionRequest.requiredStagingBytes = 4096;
    String admissionPayload = {}; BitseryEngine::serialize(admissionPayload, admissionRequest);
    frame.clear(); Message::construct(frame, MothershipTopic::pullUpgradeAdmissionReport, admissionPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "upgrade_admission_capacity_request_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() - 1),
                 "upgrade_admission_capacity_request_ingress_truncated");

    ProdigyCrossClusterMasqueGatewayAuthorityQuery gatewayQuery = {};
    gatewayQuery.pairUUID = 7; gatewayQuery.localMachineUUID = 9;
    String gatewayPayload = {}; BitseryEngine::serialize(gatewayPayload, gatewayQuery);
    frame.clear(); Message::construct(frame, MothershipTopic::pullCrossClusterMasqueGatewayAuthority, gatewayPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "cross_cluster_masque_gateway_query_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() - 1),
                 "cross_cluster_masque_gateway_query_ingress_truncated");
    // These are Brain commands, not Neuron receipts. In particular, even an
    // empty gateway snapshot must cross this boundary on an ordinary boot.
    ProdigyCrossClusterMasqueGatewayAuthorityProjection emptyGatewayProjection = {};
    String emptyGatewayPayload = {};
    BitseryEngine::serialize(emptyGatewayPayload, emptyGatewayProjection);
    frame.clear();
    Message::construct(frame, NeuronTopic::crossClusterMasqueGatewayAuthoritySnapshot, emptyGatewayPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(
        message->topic, message->args, message->terminal()), "empty_gateway_snapshot_reaches_neuron_on_boot");
    for (const auto topic : {NeuronTopic::crossClusterMasqueGatewayAuthoritySnapshot,
                            NeuronTopic::statefulStoreSeedAuthority})
    {
      const bool hasContainer = topic != NeuronTopic::crossClusterMasqueGatewayAuthoritySnapshot;
      const uint32_t limit = !hasContainer ? 262144 :
          (topic == NeuronTopic::statefulStoreSeedAuthority ? 16384 : ProdigyCousinSessionMaximumBytes);
      String payload = {};
      payload.reserve(limit + 1);
      payload.resize(limit);
      const auto constructCommand = [&](uint128_t containerUUID) {
        frame.clear();
        if (hasContainer) Message::construct(frame, topic, containerUUID, payload);
        else Message::construct(frame, topic, payload);
        message = reinterpret_cast<Message *>(frame.data());
      };
      constructCommand(1);
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, message->terminal()), "brain_command_ingress_accepts_exact_payload_bound");
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(
          message->topic, message->args, message->terminal()), "brain_command_ingress_rejects_reversed_direction");
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, message->terminal() - 1), "brain_command_ingress_rejects_truncation");
      frame.append(uint8_t(0));
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, reinterpret_cast<uint8_t *>(frame.data() + frame.size())),
          "brain_command_ingress_rejects_trailing_bytes");
      payload.append('x');
      constructCommand(1);
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, message->terminal()), "brain_command_ingress_rejects_oversized_payload");
      if (hasContainer)
      {
        payload.resize(1);
        constructCommand(0);
        suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
            message->topic, message->args, message->terminal()), "brain_command_ingress_rejects_zero_container");
      }
    }
    ProdigyPairPrivateBGPSecretScope liveScope = {};
    liveScope.pairUUID = 7; liveScope.operationUUID = 8; liveScope.keyEpoch = 9; liveScope.tunnelSlot = 1;
    liveScope.clusterUUID = 10; liveScope.machineUUID = 11; liveScope.authorityGeneration = 12; liveScope.gatewayGeneration = 13;
    String privateBGPSecret = {}; for (uint8_t index = 0; index < 32; ++index) privateBGPSecret.append('s');
    String gatewayRootCert = "root-pem"_ctv, gatewayLocalCert = "local-cert-pem"_ctv;
    String gatewayLocalKey = "local-key-pem"_ctv, gatewayPeerDERHex = "aabb"_ctv;
    frame.clear(); Message::construct(frame, NeuronTopic::crossClusterPrivateBGPSecretDelivery,
                                      liveScope.pairUUID, liveScope.operationUUID, liveScope.keyEpoch, liveScope.tunnelSlot,
                                      liveScope.clusterUUID, liveScope.machineUUID, liveScope.authorityGeneration,
                                      liveScope.gatewayGeneration, privateBGPSecret, gatewayRootCert, gatewayLocalCert,
                                      gatewayLocalKey, gatewayPeerDERHex);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
                 "cross_cluster_private_bgp_secret_delivery_ingress_accepts_exact_tls_bundle");
    auto acceptsGatewayMaterial = [&](const String& root, const String& cert, const String& key, const String& peer) {
      frame.clear();
      Message::construct(frame, NeuronTopic::crossClusterPrivateBGPSecretDelivery,
                         liveScope.pairUUID, liveScope.operationUUID, liveScope.keyEpoch, liveScope.tunnelSlot,
                         liveScope.clusterUUID, liveScope.machineUUID, liveScope.authorityGeneration,
                         liveScope.gatewayGeneration, privateBGPSecret, root, cert, key, peer);
      auto *wire = reinterpret_cast<Message *>(frame.data());
      return ProdigyIngressValidation::validateNeuronPayloadForNeuron(wire->topic, wire->args, wire->terminal());
    };
    const String emptyMaterial = {};
    suite.expect(acceptsGatewayMaterial(emptyMaterial, emptyMaterial, emptyMaterial, emptyMaterial),
                 "native_ipv6_private_bgp_delivery_accepts_key_only_frame");
    suite.expect(!acceptsGatewayMaterial(gatewayRootCert, gatewayLocalCert, gatewayLocalKey, emptyMaterial),
                 "private_bgp_delivery_rejects_partial_tls_material");
    frame.clear(); Message::construct(frame, NeuronTopic::crossClusterPrivateBGPSecretDelivery,
                                      liveScope.pairUUID, liveScope.operationUUID, liveScope.keyEpoch, liveScope.tunnelSlot,
                                      liveScope.clusterUUID, liveScope.machineUUID, liveScope.authorityGeneration,
                                      liveScope.gatewayGeneration, privateBGPSecret, gatewayRootCert, gatewayLocalCert,
                                      gatewayLocalKey);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
                 "cross_cluster_private_bgp_secret_delivery_ingress_rejects_missing_tls_field");
    ProdigyCrossClusterMasqueGatewayReadinessQuery readinessQuery = {}; readinessQuery.scope = liveScope;
    String readinessPayload = {}; BitseryEngine::serialize(readinessPayload, readinessQuery);
    frame.clear(); Message::construct(frame, MothershipTopic::pullCrossClusterMasqueGatewayReadiness, readinessPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) &&
                 !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() - 1),
                 "cross_cluster_masque_readiness_query_ingress_is_bounded");
    ProdigyCrossClusterPrivateBGPReadiness privateBGPReadiness = {};
    privateBGPReadiness.scope = liveScope; privateBGPReadiness.peerMachineUUID = 12;
    privateBGPReadiness.localSitePrefix = IPPrefix("fd5a:4d53:1::", true, 96);
    privateBGPReadiness.peerSitePrefix = IPPrefix("fd5a:4d53:2::", true, 96);
    String privateBGPReadinessPayload = {};
    BitseryEngine::serialize(privateBGPReadinessPayload, privateBGPReadiness);
    frame.clear(); Message::construct(frame, NeuronTopic::crossClusterPrivateBGPReadinessReceipt,
                                      privateBGPReadinessPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(
                     message->topic, message->args, message->terminal()) &&
                 !ProdigyIngressValidation::validateNeuronPayloadForBrain(
                     message->topic, message->args, message->terminal() - 1),
                 "cross_cluster_private_bgp_readiness_receipt_ingress_is_bounded");
    String gatewayAuthorityRequest = {};
    gatewayAuthorityRequest.reserve(4097);
    gatewayAuthorityRequest.resize(4096);
    String gatewayArtifactBlob = "artifact"_ctv;
    frame.clear(); Message::construct(frame, MothershipTopic::commitCrossClusterMasqueGatewayAuthority,
                                     gatewayAuthorityRequest, gatewayArtifactBlob);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "cross_cluster_masque_gateway_commit_ingress_accepts_exact_two_bounded_arguments");
    frame.clear(); Message::construct(frame, MothershipTopic::commitCrossClusterMasqueGatewayAuthority,
                                     gatewayAuthorityRequest);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "cross_cluster_masque_gateway_commit_ingress_rejects_missing_artifact");
    frame.clear(); Message::construct(frame, MothershipTopic::commitCrossClusterMasqueGatewayAuthority,
                                     gatewayAuthorityRequest, gatewayArtifactBlob, "trailing"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "cross_cluster_masque_gateway_commit_ingress_rejects_extra_argument");
    gatewayAuthorityRequest.append('r');
    frame.clear(); Message::construct(frame, MothershipTopic::commitCrossClusterMasqueGatewayAuthority,
                                     gatewayAuthorityRequest, gatewayArtifactBlob);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "cross_cluster_masque_gateway_commit_ingress_rejects_oversized_request");

    Vector<uint8_t> oversizedTaskResult;
    oversizedTaskResult.resize(prodigyTaskResultMaxBytes + 1);
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(
            uint16_t(ContainerTopic::taskResult),
            oversizedTaskResult.data(),
            oversizedTaskResult.data() + oversizedTaskResult.size()) == false,
        "task_result_oversize_rejected_for_neuron");
  }

  return (suite.failed == 0) ? 0 : 1;
}
