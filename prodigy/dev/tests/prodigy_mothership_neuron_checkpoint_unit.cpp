#include <includes.h>
#include <prodigy/mothership/mothership.neuron.checkpoint.h>
#include <services/bitsery.h>
#include <networking/message.h>

#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

class TestSuite {
public:
  int failed = 0;
  void expect(bool value, const char *name)
  {
    std::fprintf(stderr, "%s: %s\n", value ? "PASS" : "FAIL", name);
    failed += value ? 0 : 1;
  }
};

static bool checkpointReady(void *context, ProdigyLocalContainerCheckpoint& checkpoint, String *failure)
{
  bool *called = static_cast<bool *>(context);
  if (!called || checkpoint.plans.size() != 2) { if (failure) failure->assign("unexpected test checkpoint"_ctv); return false; }
  *called = true;
  return true;
}

static bool checkpointPeerPump(ProdigyTransportTLSStream& stream)
{
  if (!stream.prepareTransportTLSSend()) return false;
  while (stream.encryptedBytesToSend() != 0)
  {
    const ssize_t sent = ::send(stream.fd, stream.pBytesToSend(), stream.encryptedBytesToSend(), MSG_NOSIGNAL);
    if (sent <= 0) return false;
    stream.consumeSentBytes(uint32_t(sent), false);
  }
  if (!stream.rBuffer.need(64 * 1024)) return false;
  const ssize_t received = ::recv(stream.fd, stream.rBuffer.pTail(), stream.rBuffer.remainingCapacity(), 0);
  return received > 0 && stream.decryptTransportTLS(uint32_t(received));
}

static bool checkpointPeerSend(ProdigyTransportTLSStream& stream)
{
  if (!stream.prepareTransportTLSSend()) return false;
  while (stream.encryptedBytesToSend() != 0)
  {
    const ssize_t sent = ::send(stream.fd, stream.pBytesToSend(), stream.encryptedBytesToSend(), MSG_NOSIGNAL);
    if (sent <= 0) return false;
    stream.consumeSentBytes(uint32_t(sent), false);
  }
  return true;
}

static bool checkpointCredentialedPeer(int fd, const ProdigyTransportCredentialBootstrap& credentials,
    const String& registration, const String& hardware, const String& upload, bool coalesce)
{
  String prelude = {};
  ProdigyTransportTLSStream stream = {};
  stream.fd = fd;
  if (!prodigyRenderLocalTransportCredentialPrelude(credentials, prelude) ||
      !stream.rBuffer.reserve(128 * 1024) || !stream.wBuffer.reserve(16 * 1024) ||
      !stream.beginTransportAEGISWithPrelude(true, credentials.self.nodeUUID, prelude,
          [credentials](const String& peer, std::array<uint8_t, 32>& psk, String& context, uint128_t& peerUUID) {
            return prodigyResolveTransportCredentialBootstrapPeer(credentials, peer,
                "brain-neuron"_ctv, psk.data(), context, peerUUID);
          })) return false;
  for (uint32_t attempt = 0; attempt < 128; ++attempt)
  {
    if (!stream.isTransportNegotiated())
    {
      if (!checkpointPeerPump(stream)) return false;
      continue;
    }
    if (!stream.wBuffer.need(registration.size() + (coalesce ? hardware.size() + upload.size() : 0))) return false;
    stream.wBuffer.append(registration);
    if (coalesce)
    {
      stream.wBuffer.append(hardware);
      stream.wBuffer.append(upload);
      if (!checkpointPeerSend(stream) || !checkpointPeerPump(stream)) return false;
      String request = {};
      String expectedRequest = {};
      Message::construct(expectedRequest, NeuronTopic::registration, true);
      return mothershipNeuronCheckpointTakeAEGISFrame(stream, request) && request == expectedRequest;
    }
    if (!checkpointPeerPump(stream)) return false;
    String request = {};
    String expectedRequest = {};
    Message::construct(expectedRequest, NeuronTopic::registration, true);
    if (!mothershipNeuronCheckpointTakeAEGISFrame(stream, request) || request != expectedRequest) return false;
    if (!stream.wBuffer.need(hardware.size() + upload.size())) return false;
    stream.wBuffer.append(hardware);
    stream.wBuffer.append(upload);
    return checkpointPeerSend(stream);
  }
  return false;
}

int main()
{
  TestSuite suite;
  String failure = {};
  // A checkpoint inherits the durable Brain credential.  A credentialed
  // Neuron accepts AEGIS, never the historical TLS bootstrap carrier.
  ProdigyTransportCredentialAuthorityRoot authority = {};
  authority.authorityEpoch = 7; authority.keyEpoch = 9; authority.authorityGeneration = 11;
  std::memset(authority.root, 0x5a, sizeof(authority.root));
  ProdigyTransportCredentialEnrollment brain = {};
  brain.operationUUID = 0x7101; brain.nodeUUID = 0x7102; brain.clusterUUID = 0x7103;
  brain.authorityEpoch = authority.authorityEpoch; brain.keyEpoch = authority.keyEpoch;
  brain.authorityGeneration = authority.authorityGeneration;
  brain.role = ProdigyTransportCredentialNodeRole::brain;
  brain.state = ProdigyTransportCredentialEnrollmentState::active;
  auto neuron = brain;
  neuron.operationUUID = 0x7104;
  neuron.role = ProdigyTransportCredentialNodeRole::neuron;
  const Vector<ProdigyTransportCredentialEnrollment> ledger = {brain, neuron};
  ProdigyPersistentLocalBrainState credentialedBrain = {};
  ProdigyTransportCredentialBootstrap credentialedNeuron = {};
  const bool credentialFixture = prodigyBuildLocalTransportCredentialState(authority, ledger, brain.nodeUUID,
      ProdigyTransportCredentialNodeRole::brain, credentialedBrain, authority.authorityGeneration) &&
      prodigyBuildTransportCredentialBootstrap(authority, neuron, ledger, true, credentialedNeuron,
          authority.authorityGeneration);
  ProdigyTransportTLSStream checkpointClient = {};
  failure = {};
  suite.expect(credentialFixture && mothershipNeuronCheckpointBeginAEGIS(checkpointClient, credentialedBrain, &failure) &&
                   checkpointClient.transportAEGISEnabled() && !checkpointClient.transportTLSEnabled() &&
                   !checkpointClient.tlsPeerVerified,
               "credentialed_checkpoint_starts_aegis_without_raw_tls_fallback");
  checkpointClient.reset();
  auto nonBrainCredential = credentialedBrain;
  nonBrainCredential.transportCredentials.self.role = ProdigyTransportCredentialNodeRole::neuron;
  failure = {};
  suite.expect(!mothershipNeuronCheckpointBeginAEGIS(checkpointClient, nonBrainCredential, &failure) && !failure.empty() &&
                   !checkpointClient.transportEncryptionEnabled(),
               "checkpoint_rejects_non_brain_credential_without_tls_fallback");

  ContainerPlan original = {};
  original.uuid = 71;
  original.fragment = 4;
  original.runtimeReady = true;
  original.hasCredentialBundle = true;
  original.credentialBundle.bundleGeneration = 19;
  original.subscriptionPairings[37].push_back(SubscriptionPairing(0x1111, 0x2222, 37, 8080));
  original.advertisementPairings[37].push_back(AdvertisementPairing(0x3333, 0x4444, 37));
  ContainerPlan second = original;
  second.uuid = 72;
  second.credentialBundle.bundleGeneration = 20;
  second.subscriptionPairings[37][0].secret = 0x5555;

  String serialized = {}, serializedSecond = {};
  BitseryEngine::serialize(serialized, original);
  BitseryEngine::serialize(serializedSecond, second);
  struct local_container_subnet6 fragment = {};
  fragment.dpfx = 17;
  fragment.mpfx[0] = 1;
  fragment.mpfx[1] = 2;
  fragment.mpfx[2] = 3;
  String frame = {};
  uint32_t header = Message::appendHeader(frame, NeuronTopic::stateUpload);
  Message::appendAlignedBuffer<Alignment::one>(frame, reinterpret_cast<uint8_t *>(&fragment), sizeof(fragment));
  Message::appendValue(frame, serialized);
  Message::appendValue(frame, serializedSecond);
  Message::finish(frame, header);

  ProdigyLocalContainerCheckpoint checkpoint = {};
  suite.expect(mothershipNeuronCheckpointDecodeStateUpload(frame, checkpoint, &failure), "decodes_live_state_upload");
  suite.expect(checkpoint.datacenterFragment == 17 && checkpoint.machineFragment == 0x010203, "preserves_fragment");
  String decodedFirst = {}, decodedSecond = {};
  if (checkpoint.plans.size() == 2)
  {
    BitseryEngine::serialize(decodedFirst, checkpoint.plans[0]);
    BitseryEngine::serialize(decodedSecond, checkpoint.plans[1]);
  }
  suite.expect(checkpoint.plans.size() == 2 && decodedFirst == serialized && decodedSecond == serializedSecond,
               "preserves_exact_live_pairings_credentials_and_multiple_plans");

  String malformed = frame;
  malformed.resize(sizeof(Message));
  failure.clear();
  suite.expect(mothershipNeuronCheckpointDecodeStateUpload(malformed, checkpoint, &failure) == false && failure.empty() == false,
               "rejects_truncated_state_upload");

  String registration = {};
  Message::construct(registration, NeuronTopic::registration, uint64_t(7), "kernel"_ctv, "os"_ctv, "version"_ctv,
                     true, "checkpoint-bundle"_ctv);
  String hardware = {};
  Message::construct(hardware, NeuronTopic::machineHardwareProfile, "hardware-profile"_ctv);
  auto runCheckpointPeer = [&](bool coalesce, bool expectCapture) {
    int sockets[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) != 0) return false;
    const struct timeval timeout = {2, 0};
    if (setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(sockets[0], SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(sockets[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(sockets[1], SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
    {
      ::close(sockets[0]);
      ::close(sockets[1]);
      return false;
    }
    const pid_t child = ::fork();
    if (child == 0)
    {
      ::close(sockets[0]);
      const bool served = checkpointCredentialedPeer(
          sockets[1], credentialedNeuron, registration, hardware, frame, coalesce);
      ::close(sockets[1]);
      _exit(served ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    if (child < 0) { ::close(sockets[0]); ::close(sockets[1]); return false; }
    ::close(sockets[1]);
    bool readyCalled = false;
    checkpoint = {};
    failure = {};
    const bool captured = mothershipCaptureNeuronCheckpointConnectedAEGIS(credentialedBrain, sockets[0],
        "checkpoint-bundle"_ctv, checkpoint, checkpointReady, &readyCalled, &failure);
    ::close(sockets[0]);
    int status = 0;
    const bool reaped = ::waitpid(child, &status, 0) == child;
    return reaped && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS && captured == expectCapture &&
        readyCalled == expectCapture && (expectCapture ? checkpoint.machineUUID == neuron.nodeUUID : !failure.empty());
  };
  suite.expect(runCheckpointPeer(false, true),
               "credentialed_checkpoint_connected_helper_ignores_validated_hardware_then_completes_upload");
  suite.expect(runCheckpointPeer(true, true),
               "credentialed_checkpoint_connected_helper_sends_request_before_accepting_coalesced_legacy_upload");

  int rawSockets[2] = {-1, -1};
  ProdigyTransportTLSStream credentialedServer = {};
  String serverPrelude = {};
  bool rawRejected = socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, rawSockets) == 0 &&
      fcntl(rawSockets[1], F_SETFL, fcntl(rawSockets[1], F_GETFL, 0) | O_NONBLOCK) == 0;
  if (rawRejected)
  {
    credentialedServer.fd = rawSockets[1]; credentialedServer.rBuffer.reserve(8192);
    rawRejected = prodigyRenderLocalTransportCredentialPrelude(credentialedNeuron, serverPrelude) &&
      credentialedServer.beginTransportAEGISWithPrelude(true, credentialedNeuron.self.nodeUUID, serverPrelude,
      [credentials = credentialedNeuron](const String& peer, std::array<uint8_t, 32>& psk, String& context, uint128_t& peerUUID) {
        return prodigyResolveTransportCredentialBootstrapPeer(credentials, peer,
            "brain-neuron"_ctv, psk.data(), context, peerUUID);
      });
    const uint8_t tlsClientHelloPrefix[] = {0x16, 0x03, 0x03, 0x00, 0x10, 0x01, 0x00, 0x00};
    rawRejected = rawRejected && ::send(rawSockets[0], tlsClientHelloPrefix, sizeof(tlsClientHelloPrefix), MSG_NOSIGNAL) == ssize_t(sizeof(tlsClientHelloPrefix));
    if (rawRejected)
    {
      const ssize_t received = ::recv(rawSockets[1], credentialedServer.rBuffer.pTail(), credentialedServer.rBuffer.remainingCapacity(), 0);
      const bool rejected = received == ssize_t(sizeof(tlsClientHelloPrefix)) && !credentialedServer.decryptTransportTLS(uint32_t(received));
      rawRejected = rejected && !credentialedServer.transportTLSEnabled() && !credentialedServer.tlsPeerVerified;
    }
  }
  suite.expect(rawRejected, "credentialed_checkpoint_server_rejects_raw_tls_without_fallback");
  if (rawSockets[0] >= 0) ::close(rawSockets[0]);
  if (rawSockets[1] >= 0) ::close(rawSockets[1]);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
