// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

enum class ReservedPorts : uint16_t {
  neuron = 312,
  brain = 313,
  mothership = 314,
  // 315 was the retired cross-cluster pair-control listener. Never reuse it.
  // TCP: the link between the master Brains of two clusters of a fleet
  // (prodigy/fleet.link.h), served at the fleet link address of each slice.
  fleet = 316
  // 317 is UDP, never a listener: the wrapper of packets between clusters
  // (switchboard/common/fleet.wrap.h).
};

enum class ApplicationLifetime : uint8_t {
  base,
  canary,
  surge
};

enum class MothershipTopic : uint16_t {
  configure,
  upsertMachineSchemas,
  deltaMachineBudget,
  deleteMachineSchema,
  addMachines,
  spinApplication,
  destroyApplication,
  measureApplication,
  pullClusterReport,
  pullApplicationReport,
  updateProdigy,
  reserveApplicationID,
  // 12 carried the retired named-service reservation; pairing uses only
  // application names and roles. The slot stays reserved (never reuse or
  // renumber); Brain ingress rejects it.
  reserved12,
  upsertTlsVaultFactory,
  upsertApiCredentialSet,
  mintClientTlsIdentity,
  registerRoutableSubnet,
  unregisterRoutableSubnet,
  pullRoutableSubnets,
  pullRoutableResourceLeases,
  upsertDNSBinding,
  deleteDNSBinding,
  pullDNSBindings,
  teardownDNSBindings,
  presentACMEDNS01Challenge,
  cleanupACMEDNS01Challenge,
  importACMELineage,
  // 27 carried the retired Mothership tunnel-provider configuration. The
  // slot stays reserved (never reuse or renumber); Brain ingress rejects it.
  reserved27,
  pullTaskReport,
  pullContainerLogs,
  // Version-scoped recovery for a non-serving stateless rollout head.  Keep
  // this appended: MothershipTopic is a wire enum.
  cancelDeployment,
  // 31 carried the retired materialized stateful recovery. The slot stays
  // reserved (never reuse or renumber); Brain ingress rejects it.
  reserved31,
  credentialExpiryNotices,
  // Versioned separately from ClusterStatusReport so old fixed-order report
  // decoders fail closed instead of accepting shifted fields.
  pullUpgradeAdmissionReport,
  // Durable placement-policy admission is independently framed so unsupported
  // controllers cannot silently accept a shifted deployment request.
  commitDeploymentPlacementPolicy,
  updateProdigyAdmitted,
  // Versioned deployment identity receipt.  Appended so older controllers
  // reject the request rather than decoding a shifted frame.
  pullDeploymentIdentity,
  // 37-40 carried the retired cross-cluster stateless admission and paired
  // source-retirement frames. The slots stay reserved (never reuse or
  // renumber); Brain ingress rejects them.
  reserved37,
  reserved38,
  reserved39,
  reserved40,
  // 41-46 carried the retired cluster-pair enrollment, revocation and epoch
  // rotation frames; 47-49 the retired cross-cluster COUSIN service
  // permission and counterpart frames. The slots stay reserved (never reuse
  // or renumber); Brain ingress rejects them.
  reserved41,
  reserved42,
  reserved43,
  reserved44,
  reserved45,
  reserved46,
  reserved47,
  reserved48,
  reserved49,
  // Durable internal transport credential lifecycle control is independently
  // framed so legacy controllers reject it rather than decoding shifted data.
  requestTransportCredentialLifecycle,
  pullTransportCredentialLifecycle,
  // 52 and 53 carried the retired cross-cluster COUSIN route authority, and
  // 54 the retired kv retained handoff (and earlier the cross-cluster data
  // authority). The slots stay reserved (never reuse or renumber); Brain
  // ingress rejects them.
  reserved52,
  reserved53,
  reserved54,
  // 55-61 carried the retired cross-cluster MASQUE gateway authority, private
  // BGP secret and gateway readiness frames. The slots stay reserved (never
  // reuse or renumber); Brain ingress rejects them.
  reserved55,
  reserved56,
  reserved57,
  reserved58,
  reserved59,
  reserved60,
  reserved61,
  // Delivers the verified stateful-store seed authority of a local reseed.
  applyStatefulStoreSeedAuthority,
  // 63 carried the retired three-site qualification matrix. The slot
  // stays reserved (never reuse or renumber); Brain ingress rejects it.
  reserved63,
  // 64 carried the retired single-site source baseline. The slot stays
  // reserved (never reuse or renumber); Brain ingress rejects it.
  reserved64,
  statefulStoreSourceCut,
  statefulStoreProofRecovery,
  // 67 carried the retired cross-cluster gateway path fault. The slot stays
  // reserved (never reuse or renumber); Brain ingress rejects it.
  reserved67,
  // 68 carried the retired retained stateful re-arm. The slot stays reserved
  // (never reuse or renumber); Brain ingress rejects it.
  reserved68,
  // Read-only inspection and narrowly fenced retirement of a dormant local
  // bundle recovery witness. Appended so older Brains fail closed.
  repairLocalBundleRecoveryWitness,
  // 70-72 carried the retired global single-writer membership, placement and
  // control frames. The slots stay reserved (never reuse or renumber); Brain
  // ingress rejects them.
  reserved70,
  reserved71,
  reserved72,
  statefulStoreReseed,
  // v7 local mesh-pair commitment preflight; request/response share one payload.
  statefulStoreSeedPairingPreflight,
  // Read-only typed serial-rollout receipt log of the coordinating master.
  // Appended so an older Brain rejects the request instead of decoding it.
  pullUpgradeRolloutReport,
  // The master assigns a release's deployment version ID and answers once
  // the reservation is durable on every Brain. Appended so an older Brain
  // rejects the request instead of decoding it.
  reserveDeploymentVersionID,
  // Install (or, with an empty config, remove) the cluster half of the
  // Mothership management endpoint pinned at createCluster. Appended so an
  // older Brain rejects the request instead of decoding it.
  configureManagementEndpoint,
  // 78-80 carried the parked operator push notification directory and
  // provider frames. The slots stay reserved (never reuse or renumber);
  // Brain ingress rejects them.
  reserved78,
  reserved79,
  reserved80,
  listMachinePurchases,
  // 82 carried the retired qualification final-log dispatch. The slot stays
  // reserved (never reuse or renumber); Brain ingress rejects it.
  reserved82,
  resolveMachinePurchase,
  // A cluster removal freezes (or, on failure, unfreezes) every purchase
  // path. Master only; one shared payload for request and reply. Appended
  // so an older Brain rejects the request instead of decoding it.
  freezeProvisioning,
  // Carries an application's issued public certificates from a dev cluster
  // being replaced to its replacement. One shared payload for request and
  // reply. Appended so an older Brain rejects the request.
  transferPublicTlsCertificates,
  // Operator device enrollment, listing and revocation, and the first frame
  // that confines a device's stream to its role. One shared payload for
  // request and reply. Appended so an older Brain rejects the request.
  deviceAccess,
  // Open issues, live load and application metrics for operator devices. One
  // shared payload for request and reply. Appended so an older Brain rejects
  // the request.
  monitorCluster,
  // The pages applications add to the operator apps, and their files and data
  // (OperatorPanelExchange). One shared payload for request and reply.
  // Appended so an older Brain rejects the request.
  panel,
  // Restarts the OS-update rollout after a failed update stopped it. Master
  // only; one shared payload for request and reply. Appended so an older
  // Brain rejects the request.
  resumeOSUpdates,
  // The operator states that a machine that left the cluster will never
  // return, so its credentials end. One shared payload for request and reply.
  // Appended so an older Brain rejects the request.
  confirmMachineGone,
  // Gives a cluster the fleet it belongs to (ProdigyFleetConfigure), or takes
  // it out. One shared payload for request and reply. Appended so an older
  // Brain rejects the request.
  configureFleet,
  // This cluster's view of the fleet: links, pairings and how far behind each
  // replicated application is (ProdigyFleetStatus). One shared payload for
  // request and reply. Appended so an older Brain rejects the request.
  pullFleetStatus,
  // Every application name and ID this cluster has reserved, for the fleet's
  // own reservations. Read only; one shared payload for request and reply.
  // Appended so an older Brain rejects the request.
  pullApplicationIDs,
  // Gives a cluster one signed entry of the fleet's release catalogue
  // (prodigy/fleet.release.h); the clusters pass it on among themselves. One
  // shared payload for request and reply. Appended so an older Brain rejects
  // the request.
  publishFleetRelease,
  // The catalogue this cluster holds and how far each release has got. One
  // shared payload for request and reply. Appended so an older Brain rejects
  // the request.
  pullFleetReleases,
  // Machines are about to leave the cluster: move what they run elsewhere, or
  // keep them after all (ProdigyMachinesLeave). One shared payload for request
  // and reply. Appended so an older Brain rejects the request.
  drainMachines,
  // The operator states how many machines of one managed type the cluster
  // should own, and the master orders the missing ones within that type's
  // budget. Master only; one shared payload for request and reply. Appended so
  // an older Brain rejects the request.
  growMachines = 97,
  // Lists the stateful data that members left on their machines, and deletes
  // one named copy. One shared payload for request and reply. Appended so an
  // older Brain rejects the request.
  statefulCopies = 98,
  retireMachineType = 99
};

constexpr static const char *prodigyMothershipTopicName(MothershipTopic topic)
{
  switch (topic)
  {
    case MothershipTopic::configure:
      return "configure";
    case MothershipTopic::upsertMachineSchemas:
      return "upsertMachineSchemas";
    case MothershipTopic::deltaMachineBudget:
      return "deltaMachineBudget";
    case MothershipTopic::deleteMachineSchema:
      return "deleteMachineSchema";
    case MothershipTopic::addMachines:
      return "addMachines";
    case MothershipTopic::spinApplication:
      return "spinApplication";
    case MothershipTopic::destroyApplication:
      return "destroyApplication";
    case MothershipTopic::measureApplication:
      return "measureApplication";
    case MothershipTopic::pullClusterReport:
      return "pullClusterReport";
    case MothershipTopic::pullApplicationReport:
      return "pullApplicationReport";
    case MothershipTopic::updateProdigy:
      return "updateProdigy";
    case MothershipTopic::reserveApplicationID:
      return "reserveApplicationID";
    case MothershipTopic::reserved12:
      return "reserved12";
    case MothershipTopic::upsertTlsVaultFactory:
      return "upsertTlsVaultFactory";
    case MothershipTopic::upsertApiCredentialSet:
      return "upsertApiCredentialSet";
    case MothershipTopic::mintClientTlsIdentity:
      return "mintClientTlsIdentity";
    case MothershipTopic::registerRoutableSubnet:
      return "registerRoutableSubnet";
    case MothershipTopic::unregisterRoutableSubnet:
      return "unregisterRoutableSubnet";
    case MothershipTopic::pullRoutableSubnets:
      return "pullRoutableSubnets";
    case MothershipTopic::pullRoutableResourceLeases:
      return "pullRoutableResourceLeases";
    case MothershipTopic::upsertDNSBinding:
      return "upsertDNSBinding";
    case MothershipTopic::deleteDNSBinding:
      return "deleteDNSBinding";
    case MothershipTopic::pullDNSBindings:
      return "pullDNSBindings";
    case MothershipTopic::teardownDNSBindings:
      return "teardownDNSBindings";
    case MothershipTopic::presentACMEDNS01Challenge:
      return "presentACMEDNS01Challenge";
    case MothershipTopic::cleanupACMEDNS01Challenge:
      return "cleanupACMEDNS01Challenge";
    case MothershipTopic::importACMELineage:
      return "importACMELineage";
    case MothershipTopic::reserved27:
      return "reserved27";
    case MothershipTopic::pullTaskReport:
      return "pullTaskReport";
    case MothershipTopic::pullContainerLogs:
      return "pullContainerLogs";
    case MothershipTopic::cancelDeployment:
      return "cancelDeployment";
    case MothershipTopic::reserved31:
      return "reserved31";
    case MothershipTopic::credentialExpiryNotices:
      return "credentialExpiryNotices";
    case MothershipTopic::pullUpgradeAdmissionReport:
      return "pullUpgradeAdmissionReport";
    case MothershipTopic::pullUpgradeRolloutReport:
      return "pullUpgradeRolloutReport";
    case MothershipTopic::reserveDeploymentVersionID:
      return "reserveDeploymentVersionID";
    case MothershipTopic::configureManagementEndpoint:
      return "configureManagementEndpoint";
    case MothershipTopic::reserved78:
      return "reserved78";
    case MothershipTopic::reserved79:
      return "reserved79";
    case MothershipTopic::reserved80:
      return "reserved80";
    case MothershipTopic::listMachinePurchases:
      return "listMachinePurchases";
    case MothershipTopic::reserved82:
      return "reserved82";
    case MothershipTopic::resolveMachinePurchase:
      return "resolveMachinePurchase";
    case MothershipTopic::confirmMachineGone:
      return "confirmMachineGone";
    case MothershipTopic::statefulCopies:
      return "statefulCopies";
    case MothershipTopic::configureFleet:
      return "configureFleet";
    case MothershipTopic::pullFleetStatus:
      return "pullFleetStatus";
    case MothershipTopic::pullApplicationIDs:
      return "pullApplicationIDs";
    case MothershipTopic::publishFleetRelease:
      return "publishFleetRelease";
    case MothershipTopic::pullFleetReleases:
      return "pullFleetReleases";
    case MothershipTopic::drainMachines:
      return "drainMachines";
    case MothershipTopic::growMachines:
      return "growMachines";
    case MothershipTopic::retireMachineType:
      return "retireMachineType";
    case MothershipTopic::freezeProvisioning:
      return "freezeProvisioning";
    case MothershipTopic::transferPublicTlsCertificates:
      return "transferPublicTlsCertificates";
    case MothershipTopic::deviceAccess:
      return "deviceAccess";
    case MothershipTopic::monitorCluster:
      return "monitorCluster";
    case MothershipTopic::panel:
      return "panel";
    case MothershipTopic::resumeOSUpdates:
      return "resumeOSUpdates";
    case MothershipTopic::commitDeploymentPlacementPolicy:
      return "commitDeploymentPlacementPolicy";
    case MothershipTopic::updateProdigyAdmitted:
      return "updateProdigyAdmitted";
    case MothershipTopic::pullDeploymentIdentity:
      return "pullDeploymentIdentity";
    case MothershipTopic::reserved37:
      return "reserved37";
    case MothershipTopic::reserved38:
      return "reserved38";
    case MothershipTopic::reserved39:
      return "reserved39";
    case MothershipTopic::reserved40:
      return "reserved40";
    case MothershipTopic::reserved41:
      return "reserved41";
    case MothershipTopic::reserved42:
      return "reserved42";
    case MothershipTopic::reserved43:
      return "reserved43";
    case MothershipTopic::reserved44:
      return "reserved44";
    case MothershipTopic::reserved45:
      return "reserved45";
    case MothershipTopic::reserved46:
      return "reserved46";
    case MothershipTopic::reserved47:
      return "reserved47";
    case MothershipTopic::reserved48:
      return "reserved48";
    case MothershipTopic::reserved49:
      return "reserved49";
    case MothershipTopic::requestTransportCredentialLifecycle:
      return "requestTransportCredentialLifecycle";
    case MothershipTopic::pullTransportCredentialLifecycle:
      return "pullTransportCredentialLifecycle";
    case MothershipTopic::reserved52:
      return "reserved52";
    case MothershipTopic::reserved53:
      return "reserved53";
    case MothershipTopic::reserved54:
      return "reserved54";
    case MothershipTopic::reserved55:
      return "reserved55";
    case MothershipTopic::reserved56:
      return "reserved56";
    case MothershipTopic::reserved57:
      return "reserved57";
    case MothershipTopic::reserved58:
      return "reserved58";
    case MothershipTopic::reserved59:
      return "reserved59";
    case MothershipTopic::reserved60:
      return "reserved60";
    case MothershipTopic::reserved61:
      return "reserved61";
    case MothershipTopic::applyStatefulStoreSeedAuthority:
      return "applyStatefulStoreSeedAuthority";
    case MothershipTopic::reserved63:
      return "reserved63";
    case MothershipTopic::reserved64:
      return "reserved64";
    case MothershipTopic::statefulStoreSourceCut:
      return "statefulStoreSourceCut";
    case MothershipTopic::statefulStoreProofRecovery:
      return "statefulStoreProofRecovery";
    case MothershipTopic::reserved67:
      return "reserved67";
    case MothershipTopic::reserved68:
      return "reserved68";
    case MothershipTopic::repairLocalBundleRecoveryWitness:
      return "repairLocalBundleRecoveryWitness";
    case MothershipTopic::reserved70:
      return "reserved70";
    case MothershipTopic::reserved71:
      return "reserved71";
    case MothershipTopic::reserved72:
      return "reserved72";
    case MothershipTopic::statefulStoreReseed:
      return "statefulStoreReseed";
    case MothershipTopic::statefulStoreSeedPairingPreflight:
      return "statefulStoreSeedPairingPreflight";
  }

  return "unknown";
}

enum class BrainTopic : uint16_t {
  cullDeployment,
  reconcileState,
  registration,
  peerAddressCandidates,
  masterMissing,
  peerHeartbeat,
  updateBundle,
  transitionToNewBundle,
  relinquishMasterStatus,
  replicateDeployment,
  replicateBrainConfig,
  replicateClusterTopology,
  replicateApplicationIDReservation,
  replicateApplicationServiceReservation,
  replicateTlsVaultFactory,
  replicateApiCredentialSet,
  replicateMasterAuthorityState,
  replicateMetricsSnapshot,
  reconcileMetrics,
  replicateMetricsAppend,
  reconcileTd,
  replicateTdAppend,
  replicateContainerHealthy,
  replicateContainerRuntimeReady,
  replicateContainerRuntimeState,
  // 25 carried the retired system-container (Mothership tunnel-provider)
  // artifact replication. The slot stays reserved (never reuse or renumber);
  // Brain ingress rejects it.
  reserved25,
  // Append-only durable operator-cancellation replication and acknowledgement.
  replicateDeploymentCancellation,
  acknowledgeDeploymentCancellation,
  // Explicit authenticated peer capability acknowledgement; appended to
  // preserve all existing topic values.
  advertiseCapabilities,
  acknowledgeCapabilities,
  // Read-only, generation-fenced release-admission observation exchange.
  observeUpgradeAdmission,
  observeUpgradeAdmissionResponse,
  // Authenticated, nonce-bound durable frontier read for master election.
  observeAuthorityElection,
  // Request and response share the application ID enrollment envelope.
  enrollApplicationIDs,
  // Every container the master has, for a peer that reconciled with it.
  retainContainerRuntimeStates,
  // Every machine with an OS update command out, from the master to a peer
  // that reconciled with it, and once from that peer to the next master.
  replicateIssuedOSUpdates,
  // The master's ProdigyFleetState, whole, to every peer that acknowledged
  // ProdigyFleetCapability.
  replicateFleetState,
  // Entries of the fleet's release catalogue, to every peer that acknowledged
  // ProdigyFleetCapability (prodigy/fleet.release.h).
  replicateFleetCatalogue
};

enum class NeuronTopic : uint16_t {
  spinContainer,
  killContainer,
  advertisementPairing,
  subscriptionPairing,
  adjustContainerResources,
  containerHealthy,
  containerFailed,
  registration,
  machineHardwareProfile,
  requestContainerBlob,
  assignFragment,
  changeContainerLifetime,
  containerResourcesAdjusted,
  ping,
  pong,
  stateUpload,
  hardwareFailure,
  updateOS,
  replicateDeployment,
  spotTerminationImminent,
  containerStatistics,
  containerRuntimeReady,
  refreshContainerCredentials,
  refreshContainerWormholes,
  configureRuntimeEnvironment,
  resetSwitchboardState,
  configureSwitchboardRoutableSubnets,
  configureSwitchboardHostedIngressPrefixes,
  configureSwitchboardOverlayRoutes,
  openSwitchboardWormholes,
  closeSwitchboardWormholesToContainer,
  openSwitchboardWhiteholes,
  closeSwitchboardWhiteholesToContainer,
  taskAttemptTerminal,
  taskAttemptTerminalAck,
  pullContainerLogs,
  // Brain -> Neuron bundle staging command; Neuron echoes only after the
  // exact requested digest has been staged.
  updateBundle,
  transitionToNewBundle,
  transportCredentialPeers,
  transportCredentialPeersAck,
  // 40-42 carried the retired cluster-pair control credentials and epoch
  // status; 43-51 the retired cross-cluster COUSIN discovery, session and
  // admission frames. The slots stay reserved (never reuse or renumber);
  // ingress rejects them.
  reserved40,
  reserved41,
  reserved42,
  reserved43,
  reserved44,
  reserved45,
  reserved46,
  reserved47,
  reserved48,
  reserved49,
  reserved50,
  reserved51,
  transportCredentialLifecycle,
  transportCredentialLifecycleAck,
  // 54 carried the retired cross-cluster stateful data authority. The slot
  // stays reserved (never reuse or renumber); Brain ingress rejects it.
  reserved54,
  // 55-58 carried the retired cross-cluster MASQUE gateway authority snapshot
  // and private BGP secret delivery, revocation and withdrawal; 59 the
  // retired cross-cluster single-writer mesh receipt. The slots stay reserved
  // (never reuse or renumber); ingress rejects them.
  reserved55,
  reserved56,
  reserved57,
  reserved58,
  reserved59,
  // Native stateful-store observation, relayed unchanged by Neuron.
  statefulStoreReceipt,
  statefulStoreSeedAuthority,
  // 62 and 65 carried the retired cross-cluster gateway and private BGP
  // readiness receipts; 63, 64, 69, 70 and 72-75 the retired three-site
  // qualification; 71 the retired cross-cluster gateway path fault;
  // 76 the retired global single-writer control. The slots stay reserved
  // (never reuse or renumber); ingress rejects them.
  reserved62,
  reserved63,
  reserved64,
  reserved65,
  // 66 carried the retired single-site source baseline (reserved, never reused).
  reserved66,
  statefulStoreSourceCut,
  statefulStoreProofRecovery,
  reserved69,
  reserved70,
  reserved71,
  reserved72,
  reserved73,
  reserved74,
  reserved75,
  reserved76,
  statefulStoreReseed,
  // 78 carried the retired local topology handoff. The slot stays reserved
  // (never reuse or renumber); ingress rejects it.
  reserved78 = 78,
  stopDrainedReplacement = 79,
  // 80 carried the retired kv retained handoff member control. The slot stays
  // reserved (never reuse or renumber); ingress rejects it.
  reserved80 = 80,
  // Brain -> Neuron: replace the binary of an existing stateful member in
  // its own container.  Neuron -> Brain: the exact outcome, sent before any
  // health report from the restarted process.  prodigy/container.inplace.update.h
  updateContainerInPlace = 81,
  // Brain -> Neuron: recipientUUID(16) notice(variable) tells one local
  // stateful member that another member of its application is permanently
  // retired. Neuron -> Brain: recipientUUID(16) ack(variable) relays that
  // member's acknowledgement.
  statefulMemberRetired = 82,
  // Brain -> Neuron only: containerUUID(16) then the 18-byte
  // ContainerTopic::singleHolder body, relayed to that container.
  singleHolder = 83,
  // Brain -> Neuron (empty): this Brain records inventory failures. Sent only
  // to a Neuron attesting the Brain's own bundle.
  // Neuron -> Brain: an incomplete MachineHardwareProfile naming why the
  // collection failed, sent only after that request on the same stream.
  machineHardwareInventoryFailure = 84,
  // Brain -> Neuron: after a spin, confirm when this container's process
  // starts (sent only to a Neuron registered at the Brain's binary version).
  // Neuron -> Brain: the process started. A launch that fails answers through
  // containerFailed or taskAttemptTerminal instead. Brain bounds the wait.
  containerLaunched = 85,
  // Brain -> Neuron: SwitchboardManagementEndpointDelivery. Sent by the
  // master to its own machine's Neuron only: install the Mothership
  // management endpoint address on lo and admit sibling-encapsulated TCP to
  // it; an empty payload removes both. Appended; an older Neuron rejects it.
  configureManagementEndpointDelivery = 86,
  // Brain -> Neuron only: containerUUID(16) then the encoded
  // StatefulShardGroups (prodigy/stateful.shard.groups.h), relayed unchanged
  // to that container. No reply.
  statefulShardGroups = 87,
  // 88 carried the retired qualification final-log stop. Never reuse it.
  // Neuron -> Brain only: containerUUID(16), the container's
  // ContainerTopic::recoveryProgress payload unchanged, then lastAdvanceMs
  // (i64, 0 = none yet). prodigy/wire.h. No reply.
  containerRecoveryProgress = 89,
  // 90 is reserved for lane P-C.
  // Neuron -> Brain only: containerUUID(16) service(8) advertisement(1). The
  // Neuron refused this pairing activation because the container cannot be
  // told the peer (prodigy/sdk/WIRE.md pairing frame). No reply.
  pairingActivationRefused = 91,
  // 92 carried the retired conditional handoff. The slot stays reserved
  // (never reuse or renumber); ingress rejects it.
  reserved92 = 92,
  // Brain -> Neuron, empty: this Brain accepts the topic back; sent only to a
  // Neuron running the Brain's own bundle. Neuron -> Brain, only once asked on
  // this connection: containerUUID(16) and the container's
  // ProdigyCredentialFailure, sent again to every master.
  containerCredentialFailing = 93,
  // Brain -> Neuron, empty: answer with this machine's load now; sent only to
  // a Neuron running the Brain's own bundle, and only while an operator
  // device keeps asking. Neuron -> Brain: one MachineLoadSample.
  machineLoad = 94,
  // Brain -> Neuron: containerUUID(16) requestID(8), under the same rule.
  // Neuron -> Brain: containerUUID(16) requestID(8) then the container's
  // metrics unchanged, or nothing if it offers none.
  applicationMetrics = 95,
  // Brain -> Neuron: containerUUID(16) requestID(8) request{4}, under the same
  // rule and only for a container whose plan declares a panel.
  // Neuron -> Brain: containerUUID(16) requestID(8) answer{4}. Both bodies
  // pass unchanged between the Brain and the container.
  panel = 96,
  // Brain -> Neuron: containerUUID(16) then the 36-byte notice of
  // ContainerTopic::pairingHandover; only to a Neuron running the Brain's own
  // bundle. Neuron -> Brain: containerUUID(16) retiring(16) confirmed(1): 1
  // when the container is done with that pairing, 0 at once when it does not
  // take part in handovers.
  pairingHandover = 97,
  // Brain -> Neuron, empty: this Brain accepts the topic back; sent only to a
  // Neuron running the Brain's own bundle. Neuron -> Brain, only once asked on
  // this connection: containerUUID(16) reason{4}. The running container has
  // had no control connection for some time, and why; empty once it has one.
  containerControlAbsent = 98,
  // Brain -> Neuron, after a complete replay of the wormholes: containerIDs{4},
  // the uint32 ID of every container whose wormholes the master still knows.
  // Routing rows that the Neuron took over from its previous process for any
  // other container have no owner left. No reply.
  switchboardWormholeContainers = 99,
  // Both ways: containerUUID(16) peerAddress(16). The Brain asks whether the
  // container can send to the peer. The Neuron repeats the frame once the
  // container's encapsulation table reaches it, and says nothing before that.
  // A question ends with the connection that carried it.
  pairingForwarding = 100,
  // Brain -> Neuron: step(1) owners{4}, the SwitchboardReplayOwners it names. It
  // stands in for resetSwitchboardState on a new control stream: the routing
  // rows of the last stream serve on until the replay between the first and
  // the last of these frames claims them. No reply.
  switchboardReplay = 101,
  // Brain -> Neuron: request{4}, a ProdigyStatefulCopyRequest: which stateful
  // storage does this machine still hold that no container owns, and which of
  // it may go now. Neuron -> Brain: list{4}, a ProdigyStatefulCopyList.
  statefulCopies = 103,
  // Brain -> Neuron: one ProdigyFleetRouting{4}, whole each time; only to a
  // Neuron running the Brain's own bundle. Neuron -> Brain: generation(8) once
  // the host programs hold it, before which no pairing with another cluster is
  // announced to a container on that machine.
  fleetRouting = 104,
  // Brain -> Neuron: containerUUID(16) body{4}, the body of
  // ContainerTopic::fleetClusters, under the same rule.
  fleetClusters = 105,
  // Neuron -> Brain: containerUUID(16) body{4}, the body of
  // ContainerTopic::cousinProgress, only once this connection's Brain sent
  // fleetRouting.
  cousinProgress = 106,
  // Neuron -> Brain, only once this connection's Brain sent fleetRouting: the
  // prefixes this machine announces over established BGP sessions now.
  fleetAnnouncing = 107,
  // Brain -> Neuron: the shares of new connections that the copies behind each
  // public port take, as one variable field (prodigy/ingress.weights.h). It
  // replaces the former table. No reply.
  switchboardIngressWeights = 108,
  // Brain -> Neuron: containerUUID(16) perSecond(4) limitMs(4): have the
  // container move its clients to other copies. The Neuron's clock runs from
  // the first request, so the Brain may repeat it. With limitMs 0 nothing
  // begins: the Brain only asks how it stands. With both 0 the container
  // serves normally again, and there is no answer. Neuron -> Brain:
  // containerUUID(16) state(1) remaining(4), a ProdigyClientHandover::State
  // and the clients that are left, or ProdigyClientHandover::uncounted. A
  // container that takes part and was not asked yet is running.
  clientHandover = 109
};

enum class SwitchboardReplayStep : uint8_t {
  // The replay begins. Rows of a container outside the list close now.
  beginComplete = 0,
  // The replay begins, but the master does not know every container yet. Rows
  // of a container in the list close now.
  beginPartial = 1,
  // The replay is complete. Rows that it did not claim close, except those of
  // a container in the list.
  end = 2
};

enum class ContainerTopic : uint16_t {
  none = 0,
  ping,
  pong,
  stop,
  advertisementPairing,
  subscriptionPairing,
  healthy,
  message,
  resourceDelta,
  datacenterUniqueTag,
  statistics,
  resourceDeltaAck,
  credentialsRefresh,
  wormholesRefresh,
  runtimeReady,
  taskResult,
  // 16-18 carried the retired cross-cluster COUSIN session request, command
  // and acknowledgement; 19 the retired cross-cluster stateful data
  // authority; 20 the retired COUSIN reverse-carrier frame; 21 the retired
  // cross-cluster single-writer mesh receipt. The slots stay reserved (never
  // reuse or renumber); ingress rejects them.
  reserved16,
  reserved17,
  reserved18,
  reserved19,
  reserved20,
  reserved21,
  statefulStoreReceipt,
  statefulStoreSeedAuthority,
  // 24, 25 and 29-32 carried the retired three-site qualification;
  // 33 the retired global single-writer control. The slots stay reserved
  // (never reuse or renumber); ingress rejects them.
  reserved24,
  reserved25,
  // 26 carried the retired single-site source baseline (reserved, never reused).
  reserved26,
  statefulStoreSourceCut,
  statefulStoreProofRecovery,
  reserved29,
  reserved30,
  reserved31,
  reserved32,
  reserved33,
  statefulStoreReseed,
  // 35 carried the retired local topology handoff. Ingress rejects it; the
  // name stays while a store still names it, and the slot is never reused.
  statefulLocalTopologyHandoff = 35,
  // 36 carried the retired single-application graceful-drain capability and receipt.
  // Every application now drains on the ordinary stop topic, bounded by
  // prodigyStatelessStopTimeoutSeconds. The slot stays reserved (never reuse
  // or renumber); ingress rejects it.
  reserved36 = 36,
  // Neuron -> container: the fixed retirement notice of another member of the
  // container's stateful application. Container -> Neuron: the fixed
  // acknowledgement of one notice.
  statefulMemberRetired = 37,
  // Neuron -> Container only: the member's status for one of its
  // single-holder advertisements, { version=2 u8, role u8, is_holder u8,
  // reserved u8, shard_group u32, generation u64 } (16 bytes).
  // prodigy/single.holder.wire.h
  singleHolder = 38,
  // Neuron -> Container only: the encoded StatefulShardGroups, the current
  // shard-group count of the member's deployment. No reply.
  statefulShardGroups = 39,
  // Container -> Neuron only: ProdigyRecoveryProgress { version=1 u8,
  // phase u8, value u64, total u64, reasonLength u16, reason }. A health
  // deadline then bounds a lack of progress, not the recovery's total time.
  // Phase held (200) reports "held, needs an operator". No reply.
  recoveryProgress = 40,
  // 41 carried the retired conditional handoff. The slot stays reserved
  // (never reuse or renumber); ingress rejects it.
  reserved41 = 41,
  // Container -> Neuron only: one ProdigyCredentialFailure (prodigy/wire.h).
  // An older Neuron closes the stream on it, so a container sends it only
  // after this connection's Neuron answered a ping with a pong naming
  // ProdigyNeuronCapabilityCredentialFailing. No reply.
  credentialFailing = 42,
  // Container -> Neuron, empty: this container answers metric requests. Like
  // credentialFailing it is sent only after a pong naming
  // ProdigyNeuronCapabilityApplicationMetrics. Neuron -> Container:
  // requestID(8). Container -> Neuron: requestID(8) then its metrics
  // (ProdigyWire::serializeApplicationMetrics).
  applicationMetrics = 43,
  // Neuron -> Container: requestID(8) then a ProdigyPanelRequest, only if the
  // plan declares a panel. Container -> Neuron: requestID(8) then a
  // ProdigyPanelAnswer (ProdigyWire::serializePanelAnswer).
  panel = 44,
  // Container -> Neuron, empty: this container takes part in pairing
  // handovers. Sent only after a pong naming
  // ProdigyNeuronCapabilityPairingHandover. Neuron -> Container:
  // retiring(16) replacement(16) deadlineMs(4): move from one subscription
  // pairing to the other. Container -> Neuron: retiring(16), no longer in use.
  pairingHandover = 45,
  // Neuron -> Container: the clusters of the fleet
  // (prodigy/fleet.container.wire.h), whole each time. Sent only to a
  // container whose plan has a fleet section.
  fleetClusters = 46,
  // Container -> Neuron: how far one of its shard group's cousin streams has
  // got (prodigy/fleet.container.wire.h). Sent only after fleetClusters. No
  // reply.
  cousinProgress = 47,
  // Container -> Neuron, empty: this container can move its clients to other
  // copies before it stops. Sent only after a pong naming
  // ProdigyNeuronCapabilityClientHandover. Neuron -> Container: perSecond(4)
  // remainingMs(4): close about that many idle clients a second so that they
  // connect to another copy; the container gets no new connections meanwhile.
  // remainingMs 0: stop closing them, the container stays. Container ->
  // Neuron: remaining(4), the clients that are left; 0 when it is done.
  clientHandover = 48
};

enum class PulseTopic : uint16_t {
  matrix,
  push,
  sum_matrix,
  avg_matrix,
  sum_row,
  avg_row,
  percentile_matrix,
  percentile_row,
  settle = 8,
  sum_groups,
  push_rows
};

enum class ApplicationType : uint64_t {
  stateless = 0,
  stateful,
  tunnel,
  task
};

enum class TaskExecutionPolicy : uint8_t {
  runOnce = 0,
  untilSucceeded
};

enum class TaskExecutionState : uint8_t {
  accepted = 0,
  assigned,
  running,
  retrying,
  succeeded,
  failed,
  cancelled,
  lost
};

enum class TaskAttemptJournalState : uint8_t {
  accepted = 0,
  running,
  terminal,
  acknowledged
};

enum class TaskTerminationKind : uint8_t {
  none = 0,
  exited,
  signaled,
  oomKilled,
  startupFailed,
  placementFailed,
  cancelled,
  lost
};

enum class MachineLifetime : uint8_t {
  spot,
  ondemand,
  reserved,
  owned
};

enum class SpinApplicationResponseCode : uint8_t {
  invalidPlan,
  okay,
  progress,
  failed,
  finished
};

enum class CancelDeploymentResult : uint8_t {
  rejected = 0,
  accepted = 1,
  alreadyAccepted = 2,
  completed = 3
};

enum class CancelDeploymentPhase : uint8_t {
  none = 0,
  accepted = 1,
  containersTerminated = 2,
  successorStarted = 3,
  completed = 4
};

constexpr static const char *prodigyCancelDeploymentResultName(CancelDeploymentResult result)
{
  switch (result)
  {
    case CancelDeploymentResult::rejected: return "rejected";
    case CancelDeploymentResult::accepted: return "accepted";
    case CancelDeploymentResult::alreadyAccepted: return "alreadyAccepted";
    case CancelDeploymentResult::completed: return "completed";
  }
  return "rejected";
}

constexpr static const char *prodigyCancelDeploymentPhaseName(CancelDeploymentPhase phase)
{
  switch (phase)
  {
    case CancelDeploymentPhase::none: return "none";
    case CancelDeploymentPhase::accepted: return "accepted";
    case CancelDeploymentPhase::containersTerminated: return "containersTerminated";
    case CancelDeploymentPhase::successorStarted: return "successorStarted";
    case CancelDeploymentPhase::completed: return "completed";
  }
  return "none";
}

enum class ContainerState : uint8_t {
  none = 0,
  planned,
  scheduled,
  healthy,
  crashedRestarting,
  aboutToDestroy,
  destroying,
  destroyed
};

enum class SubscriptionNature : uint8_t {
  none,
  any,
  exclusiveSome,
  all
};

enum class DeploymentState : uint8_t {
  none,
  waitingToDeploy,
  canaries,
  deploying,
  running,
  decommissioning,
  failed
};

enum class ScalingDimension : uint8_t {
  cpu,
  memory,
  storage,
  runtimeIngressQueueWaitComposite,
  runtimeIngressHandlerComposite
};

using ResourceType = ScalingDimension;
