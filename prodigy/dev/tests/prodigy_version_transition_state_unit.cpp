#include <prodigy/persistent.state.h>
#include <prodigy/cluster.pair.control.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/neuron/neuron.h>
#include <prodigy/version.h>
#include <cstdio>
#include <cstring>

static constexpr auto registrationBundle = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;

// Exercise the initial authenticated carrier emitted by the release's actual
// Neuron. Its peer runs the same bounded ingress decoder as a live Brain.
class RegistrationFixtureNeuron final : public Neuron {
public:
  void pushContainer(Container *) override {}
  void popContainer(Container *) override {}
  bool ensureHostNetworkingReady(String *failure = nullptr) override
  {
    if (failure) failure->clear();
    return true;
  }
  void downloadContainer(CoroutineStack *, uint64_t) override {}

  bool appendRegistration(String& outbound)
  {
    bootTimeMs = 1'700'000'001;
    kernel.assign("6.8.0-transition"_ctv);
    osID.assign("transition-os"_ctv);
    osVersionID.assign("1"_ctv);
    lcsubnet6 = {};
    lcsubnet6.dpfx = 1;
    installedBundleDigest.assign(registrationBundle);
    installedBundleDigestReady = true;
    controlTransportCredentials.enabled = true;
    appendInitialBrainControlFrames(outbound);
    return outbound.empty() == false;
  }
};

static constexpr size_t maximumRegistrationBytes = 4096;

static bool writeRegistrationFrame(const char *path)
{
  RegistrationFixtureNeuron neuron;
  String frame = {};
  if (!neuron.appendRegistration(frame) || frame.size() < Message::headerBytes ||
      frame.size() > maximumRegistrationBytes) return false;
  const auto *message = reinterpret_cast<const Message *>(frame.data());
  if (NeuronTopic(message->topic) != NeuronTopic::registration || message->size != frame.size()) return false;
  FILE *file = std::fopen(path, "wb");
  if (!file) return false;
  const bool wrote = std::fwrite(frame.data(), 1, frame.size(), file) == frame.size();
  return std::fclose(file) == 0 && wrote;
}

static bool readRegistrationFrame(const char *path)
{
  FILE *file = std::fopen(path, "rb");
  if (!file) return false;
  alignas(Message) std::array<uint8_t, maximumRegistrationBytes + 1> frame = {};
  const size_t size = std::fread(frame.data(), 1, frame.size(), file);
  const bool complete = std::feof(file) && !std::ferror(file);
  if (std::fclose(file) != 0 || !complete || size < Message::headerBytes || size > maximumRegistrationBytes) return false;
  auto *message = reinterpret_cast<Message *>(frame.data());
  if (message->size != size || NeuronTopic(message->topic) != NeuronTopic::registration ||
      !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal())) return false;
  uint8_t *cursor = message->args;
  int64_t bootTime = 0;
  bool hasData = false;
  String kernel, os, version, digest;
  Message::extractArg<ArgumentNature::fixed>(cursor, bootTime);
  Message::extractToStringView(cursor, kernel);
  Message::extractToStringView(cursor, os);
  Message::extractToStringView(cursor, version);
  Message::extractArg<ArgumentNature::fixed>(cursor, hasData);
  if (cursor == message->terminal()) return false;
  Message::extractToStringView(cursor, digest);
  return bootTime == 1'700'000'001 && kernel == "6.8.0-transition"_ctv && os == "transition-os"_ctv &&
      version == "1"_ctv && digest == registrationBundle && cursor < message->terminal();
}

static bool makeFederatedState(ProdigyPersistentLocalBrainState& state)
{
  ClusterPairRoot root = {};
  root.firstClusterUUID = 1;
  root.secondClusterUUID = 2;
  root.rootGeneration = 1;
  root.pairUUID = 42;
  for (size_t index = 0; index < root.root.size(); ++index) root.root[index] = uint8_t(index + 1);
  ClusterPairControlEndpoint local = {}, peer = {};
  local.clusterUUID = root.firstClusterUUID;
  local.nodeUUID = 10;
  local.port = 32123;
  peer.clusterUUID = root.secondClusterUUID;
  peer.nodeUUID = 20;
  peer.port = 32123;
  local.role = peer.role = ClusterPairControlNodeRole::switchboard;
  if (!ClusterMachine::parseIPAddressLiteral("fd00::1", local.address) ||
      !ClusterMachine::parseIPAddressLiteral("fd00::2", peer.address)) return false;
  ClusterPairControlResolver sender, receiver;
  if (!clusterPairPrepareControlResolver(root, local, peer, local, peer, 1, "switchboard-pair-control-v1"_ctv, sender) ||
      !clusterPairPrepareControlResolver(root, local, peer, peer, local, 1, "switchboard-pair-control-v1"_ctv, receiver)) return false;
  ProdigyLocalClusterPairControlCredential credential = {};
  credential.initiator = local;
  credential.responder = peer;
  credential.pairUUID = root.pairUUID;
  credential.rootGeneration = root.rootGeneration;
  credential.keyEpoch = 1;
  credential.localClaim = sender.localPublicClaim();
  credential.remoteClaim = receiver.localPublicClaim();
  std::array<uint8_t, 32> key = {};
  uint128_t authenticatedPeer = 0;
  if (!sender.resolve(credential.remoteClaim, key, credential.canonicalContext, authenticatedPeer) ||
      authenticatedPeer != peer.nodeUUID) return false;
  std::memcpy(credential.psk, key.data(), key.size());
  auto& projection = state.clusterPairControlProjection;
  state.uuid = projection.nodeUUID = local.nodeUUID;
  state.ownerClusterUUID = projection.localClusterUUID = local.clusterUUID;
  projection.committedAuthorityGeneration = 7;
  projection.protocolVersion = ProdigyLocalClusterPairControlProjection::federationDiscoveryVersion;
  projection.credentials.push_back(credential);
  ProdigyPairPrivateDiscoveryStatus status = {};
  status.pairUUID = root.pairUUID;
  status.rootGeneration = root.rootGeneration;
  status.peerClusterUUID = peer.clusterUUID;
  status.activationUUID = status.federationActivationUUID = 303;
  status.phase = status.federationPhase = ProdigyPairPrivateDiscoveryPhase::active;
  status.federationDiscoveryActive = true;
  projection.privateDiscoveryStatuses.push_back(status);
  return prodigyLocalClusterPairControlProjectionValid(projection, true);
}

static bool exercise(const String& path, bool write, String& failure)
{
  ProdigyPersistentLocalBrainState expected;
  if (!makeFederatedState(expected)) return false;
  ProdigyPersistentBootState boot = {};
  boot.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  boot.bootstrapConfig.controlSocketPath = "/run/prodigy/control.sock"_ctv;
  if (write) {
    ProdigyPersistentStateStore store(path);
    return store.saveBootState(boot, &failure) && store.saveLocalBrainState(expected, &failure);
  }
  {
    ProdigyPersistentStateStore store(path);
    ProdigyPersistentBootState loadedBoot;
    ProdigyPersistentLocalBrainState loaded;
    if (!store.loadBootState(loadedBoot, &failure) || !(loadedBoot == boot) ||
        !store.loadLocalBrainState(loaded, &failure) || loaded.uuid != expected.uuid ||
        loaded.ownerClusterUUID != expected.ownerClusterUUID ||
        !prodigyLocalClusterPairControlProjectionEqual(loaded.clusterPairControlProjection, expected.clusterPairControlProjection)) return false;
    ++loaded.clusterPairControlProjection.committedAuthorityGeneration;
    if (!store.saveLocalBrainState(loaded, &failure)) return false;
  }
  ++expected.clusterPairControlProjection.committedAuthorityGeneration;
  ProdigyPersistentStateStore reopened(path);
  ProdigyPersistentLocalBrainState restored;
  return reopened.loadLocalBrainState(restored, &failure) && restored.uuid == expected.uuid &&
      restored.ownerClusterUUID == expected.ownerClusterUUID &&
      prodigyLocalClusterPairControlProjectionEqual(restored.clusterPairControlProjection, expected.clusterPairControlProjection);
}

int main(int argc, char **argv)
{
  if (argc == 2 && std::strcmp(argv[1], "version") == 0) {
    std::printf("%llu\n", static_cast<unsigned long long>(ProdigyBinaryVersion));
    return 0;
  }
  if (argc != 3) return 2;
  String failure;
  bool passed;
  if (std::strcmp(argv[1], "write-registration") == 0) passed = writeRegistrationFrame(argv[2]);
  else if (std::strcmp(argv[1], "read-registration") == 0) passed = readRegistrationFrame(argv[2]);
  else if (std::strcmp(argv[1], "write") == 0) passed = exercise(String(argv[2]), true, failure);
  else if (std::strcmp(argv[1], "read-mutate-reopen") == 0) passed = exercise(String(argv[2]), false, failure);
  else return 2;
  if (!passed)
    std::fprintf(stderr, "version %llu %s failed: %s\n", static_cast<unsigned long long>(ProdigyBinaryVersion), argv[1],
                 failure.empty() ? "fixture mismatch" : failure.c_str());
  return passed ? 0 : 1;
}
