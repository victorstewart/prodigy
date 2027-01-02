// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

package neuronhub

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf8"
)

const (
	SDKVersion          = "2.0.0"
	WireSeries          = "WIRE_V3"
	WireProtocolVersion = uint32(9)
	frameHeaderSize     = 8
	frameAlignment      = 16
)

// Decoder limits shared by every Prodigy SDK. A frame larger than
// MaxMessageFrameBytes (the neuron's own control-frame ceiling) is rejected
// before its body is buffered, and a collection count is rejected before any
// allocation when it exceeds MaxWireCollectionElements or when the remaining
// payload is too short to encode that many elements.
const (
	MaxMessageFrameBytes      = 256 * 1024 * 1024
	MaxWireCollectionElements = 16 * 1024
)

// Smallest wire encoding of one element of each decoded collection.
const (
	wireStringMinBytes                = 4  // u32 length
	wireStringPairMinBytes            = 8  // two strings
	wireIPAddressMinBytes             = 17 // 16 bytes + bool
	wireTLSIdentityMinBytes           = 52 // 4 strings, u64, 2 i64, 3 arrays
	wireAPICredentialMinBytes         = 48 // 3 strings, u64, 3 i64, map
	wireTLSResumptionKeyEpochMinBytes = 73 // u64, u8, 16, 32, 2 i64
	wireTLSResumptionSnapshotMinBytes = 16 // u64, string, array
	wireOwnServiceBytes               = 7  // u8 role, u32, u16
	wireFlagMinBytes                  = 8  // u64
	// A pairing tail with a 1-byte peer name.
	wirePairingTailMinBytes = PairingTailFixedBytes + 1
)

const (
	maxIsolatedChildCgroups = 64
	// Bits 1-5 of OwnRoles; bits 0, 6 and 7 must be zero.
	ownRolesMask = uint8(0x3E)
)

var (
	containerParametersMagic = [8]byte{'P', 'R', 'D', 'P', 'A', 'R', '0', '4'}
	credentialBundleMagic    = [8]byte{'P', 'R', 'D', 'B', 'U', 'N', '0', '1'}
	credentialDeltaMagic     = [8]byte{'P', 'R', 'D', 'D', 'E', 'L', '0', '1'}
)

type U128 [16]byte

type IPAddress struct {
	Address [16]byte
	IsIPv6  bool
}

type IPPrefix struct {
	Address [16]byte
	CIDR    uint8
	IsIPv6  bool
}

type TlsIdentity struct {
	Name        string
	Generation  uint64
	NotBeforeMs int64
	NotAfterMs  int64
	CertPEM     string
	KeyPEM      string
	ChainPEM    string
	DNSSANs     []string
	IPSANs      []IPAddress
	Tags        []string
}

type ApiCredential struct {
	Name         string
	Provider     string
	Generation   uint64
	ExpiresAtMs  int64
	ActiveFromMs int64
	SunsetAtMs   int64
	Material     string
	Metadata     map[string]string
}

type TlsResumptionKeyEpoch struct {
	Generation    uint64
	Role          uint8
	KeyID         [16]byte
	MasterSecret  [32]byte
	IssueUntilMs  int64
	AcceptUntilMs int64
}

type TlsResumptionSnapshot struct {
	Generation   uint64
	WormholeName string
	KeyRing      []TlsResumptionKeyEpoch
}

type CredentialBundle struct {
	TLSIdentities          []TlsIdentity
	APICredentials         []ApiCredential
	TLSResumptionSnapshots []TlsResumptionSnapshot
	BundleGeneration       uint64
}

type CredentialDelta struct {
	BundleGeneration               uint64
	UpdatedTLS                     []TlsIdentity
	RemovedTLSNames                []string
	UpdatedAPI                     []ApiCredential
	RemovedAPINames                []string
	UpdatedResumptionSnapshots     []TlsResumptionSnapshot
	RemovedResumptionWormholeNames []string
	Reason                         string
}

// ServiceRole is the one role numbering every Prodigy application sees,
// mirrored from prodigy/sdk/cpp/prodigy_service_role.h. A container learns
// each peer as (application name, role, shard group) and never as a number.
type ServiceRole uint8

const (
	ServiceRoleClients  ServiceRole = 1
	ServiceRoleSiblings ServiceRole = 2
	ServiceRoleCousins  ServiceRole = 3
	ServiceRoleSeeding  ServiceRole = 4
	ServiceRoleSharding ServiceRole = 5
)

// NoShardGroup marks a stateless application's service, or a peer that has
// no shard group.
const NoShardGroup = uint32(0xFFFFFFFF)

const MaxApplicationNameBytes = 96

// Valid reports whether role is one of the five roles; zero and 6-255 are
// invalid on the wire.
func (role ServiceRole) Valid() bool {
	return role >= ServiceRoleClients && role <= ServiceRoleSharding
}

// Bit is this role's bit in ContainerParameters.OwnRoles.
func (role ServiceRole) Bit() uint8 {
	return 1 << uint8(role)
}

// ApplicationNameValid reports whether name is 1-96 bytes of [A-Za-z0-9_.-]
// that do not start with a digit.
func ApplicationNameValid(name []byte) bool {
	if len(name) == 0 || len(name) > MaxApplicationNameBytes || (name[0] >= '0' && name[0] <= '9') {
		return false
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// OwnService is one service this member advertises: its role, its shard group
// (NoShardGroup when stateless) and its port.
type OwnService struct {
	Role       ServiceRole
	ShardGroup uint32
	Port       uint16
}

const (
	PairingFrameVersion    = 2
	PairingFrameFixedBytes = 47 // the peer name follows
	PairingTailFixedBytes  = PairingFrameFixedBytes - 2
)

// Pairing is one pairing, delivered on topic 4 (advertisement) or 5
// (subscription) and in the startup arrays. In a subscriber's pairing the peer
// is the advertiser: its application, the role it advertises, and its group.
// In an advertiser's pairing the peer is the subscriber's application, and
// Role and ServiceShardGroup say which of this member's own services it is
// for; PeerShardGroup is the subscriber's own group.
type Pairing struct {
	Activate bool
	Role     ServiceRole
	// ServiceShardGroup is the paired service's group, or NoShardGroup for a
	// stateless advertiser.
	ServiceShardGroup uint32
	// PeerShardGroup is the peer member's own group, or NoShardGroup if the
	// peer is stateless.
	PeerShardGroup uint32
	// Port is the advertiser's port.
	Port                uint16
	Secret              U128
	Address             U128 // the peer container's address
	PeerApplicationName string
}

// AdvertisementPairing and SubscriptionPairing share one record; the topic
// supplies the meaning.
type AdvertisementPairing = Pairing
type SubscriptionPairing = Pairing

// ResourceDeltaPhase orders one resize operation on ContainerTopicResourceDelta,
// both directions. The Neuron sends a request with the target; the container
// answers with the same DeltaID and adopted (what it now uses; it may answer
// more than once as adoption progresses), rejected, or deferred (grant fine,
// adoption pending).
type ResourceDeltaPhase uint8

const (
	ResourceDeltaPhaseRequest ResourceDeltaPhase = iota
	ResourceDeltaPhaseAdopted
	ResourceDeltaPhaseRejected
	ResourceDeltaPhaseDeferred
)

type ResourceDeltaCPUMode uint8

const (
	ResourceDeltaCPUModeDedicated ResourceDeltaCPUMode = iota
	ResourceDeltaCPUModeShared
)

// ResourceDeltaReasonCode says why a store rejected or deferred: unspecified;
// relaunch required (only a relaunch at the new size can do this); below
// allocated (the target is below what the store has allocated).
type ResourceDeltaReasonCode uint8

const (
	ResourceDeltaReasonUnspecified ResourceDeltaReasonCode = iota
	ResourceDeltaReasonRelaunchRequired
	ResourceDeltaReasonBelowAllocated
)

const (
	ResourceDeltaVersion        = 2
	ResourceDeltaMaxReasonBytes = 256
)

type ResourceDelta struct {
	Phase   ResourceDeltaPhase
	DeltaID uint64
	CPUMode ResourceDeltaCPUMode
	// Dedicated: whole cores. Shared: the core hint only; CPUMillis is the grant.
	LogicalCores uint16
	CPUMillis    uint32
	MemoryMB     uint32
	StorageMB    uint32
	// Dedicated: the inclusive CPU range of the grant. Shared: 0, 0.
	LowCPU       uint16
	HighCPU      uint16
	IsDownscale  bool
	GraceSeconds uint32
	// Rejected and deferred only; unspecified otherwise.
	ReasonCode ResourceDeltaReasonCode
	Reason     string
}

// ResizeAdoptionDeclaration is the payload of every ready frame
// (ContainerTopicHealthy): whether this container answers resizes and, when
// it does, how long the Neuron waits for an answer that is not deferred.
type ResizeAdoptionDeclaration struct {
	AcknowledgesResize     bool
	AdoptionTimeoutSeconds uint16
}

const (
	ResizeAdoptionDeclarationVersion    = 1
	ResizeAdoptionDefaultTimeoutSeconds = 30
	ResizeAdoptionMaxTimeoutSeconds     = 600
)

// StatefulMemberRetirement reports that another member of this container's
// stateful application is permanently retired: its identity never returns.
// Restarts, in-place updates and transient disconnects never produce one. A
// non-zero replacement names the member that took its place; that member's
// pairings were delivered first.
type StatefulMemberRetirement struct {
	Sequence                 uint64
	ContainerUUID            U128
	Address                  U128
	ShardGroup               uint32
	ReplacementContainerUUID U128
	ReplacementAddress       U128
}

type MetricPair struct {
	Key   uint64
	Value uint64
}

type MessageFrame struct {
	Topic   ContainerTopic
	Payload []byte
}

type FrameDecoder struct {
	buffer []byte
}

type ContainerParameters struct {
	UUID         U128
	MemoryMB     uint32
	StorageMB    uint32
	LogicalCores uint16
	// IsolatedChildCgroups are inherited cgroup FDs supplied by the runtime
	// before the neuron FD.
	IsolatedChildCgroups []int32
	// BackgroundChildCgroup is the background child's inherited cgroup FD,
	// or -1 when there is none.
	BackgroundChildCgroup int32
	NeuronFD              int32
	LowCPU                int32
	HighCPU               int32
	// ApplicationName is this container's own application name.
	ApplicationName string
	// OwnRoles has bit r set when this member holds role r (see
	// ServiceRole.Bit). The sharding bit means the plan is sharded.
	OwnRoles uint8
	// ShardGroup is this member's group, or NoShardGroup when stateless.
	ShardGroup uint32
	// ShardGroups is the plan's group count, or 0 when stateless.
	ShardGroups uint32
	// OwnServices is what this member advertises.
	OwnServices []OwnService
	// The startup pairings; Activate is implied true.
	SubscriptionPairings  []SubscriptionPairing
	AdvertisementPairings []AdvertisementPairing
	Private6              IPPrefix
	JustCrashed           bool
	DatacenterUniqueTag   uint8
	Flags                 []uint64
	CredentialBundle      *CredentialBundle
	TaskAttemptNumber     uint32
}

// HoldsRole reports whether this member holds role.
func (params ContainerParameters) HoldsRole(role ServiceRole) bool {
	return params.OwnRoles&role.Bit() != 0
}

type ContainerTopic uint16

const (
	ContainerTopicNone ContainerTopic = iota
	ContainerTopicPing
	ContainerTopicPong
	ContainerTopicStop
	ContainerTopicAdvertisementPairing
	ContainerTopicSubscriptionPairing
	ContainerTopicHealthy
	ContainerTopicMessage
	ContainerTopicResourceDelta
	ContainerTopicDatacenterUniqueTag
	ContainerTopicStatistics
	_ // 11 carried the retired resource delta ack; never reused, rejected by HandleFrame.
	ContainerTopicCredentialsRefresh
	ContainerTopicWormholesRefresh
	ContainerTopicRuntimeReady
)

// Topics 15-22, 24-26 and 29-36 are not SDK topics (30-36 are
// Prodigy-internal); HandleFrame rejects them as unsupported.

// Neuron -> container stateful-store authority, source cut and proof
// recovery. The SDK accepts them and ignores the body.
const (
	ContainerTopicStatefulStoreSeedAuthority ContainerTopic = 23
	ContainerTopicStatefulStoreSourceCut     ContainerTopic = 27
	ContainerTopicStatefulStoreProofRecovery ContainerTopic = 28
)

const ContainerTopicStatefulMemberRetired ContainerTopic = 37

// ContainerTopicSingleHolder is Neuron -> container only: this member's status
// for one of its single-holder advertisements.
const ContainerTopicSingleHolder ContainerTopic = 38

// ContainerTopicStatefulShardGroups is Neuron -> container only: the member's
// shard group and the deployment's current shard-group count, sent when the
// count grows. No reply; the SDK accepts it and ignores the body.
const ContainerTopicStatefulShardGroups ContainerTopic = 39

// 40 is container -> Neuron recovery progress, which no SDK sends yet.

// 41 carried the retired conditional handoff; never reused, rejected by HandleFrame.

// ContainerTopicCredentialFailing is container -> Neuron only: a delivered
// credential does not work.
const ContainerTopicCredentialFailing ContainerTopic = 42

// ContainerTopicApplicationMetrics carries an application's own metrics. This
// SDK does not offer them yet, so the Neuron never asks; it accepts the topic
// and ignores the body.
const ContainerTopicApplicationMetrics ContainerTopic = 43

// ContainerTopicPanel is a read of a panel the deployment plan declares. This
// SDK does not answer it yet; it accepts the topic and ignores the body.
const ContainerTopicPanel ContainerTopic = 44

// ContainerTopicPairingHandover goes both ways. Container -> Neuron it is empty
// (this container takes part) or the retiring secret (it no longer uses that
// pairing); Neuron -> container it is a PairingHandover.
const ContainerTopicPairingHandover ContainerTopic = 45

const (
	// ContainerTopicFleetClusters is Neuron -> container only: a FleetClusters,
	// whole each time.
	ContainerTopicFleetClusters ContainerTopic = 46
	// ContainerTopicCousinProgress is container -> Neuron only: a
	// CousinProgress.
	ContainerTopicCousinProgress ContainerTopic = 47
)

// ContainerTopicClientHandover asks a container to move its clients to other
// copies before it stops. This SDK does not take part yet, so the Neuron never
// asks; it accepts the topic and ignores the body.
const ContainerTopicClientHandover ContainerTopic = 48

// CredentialKind says which delivered credential a failure report names. The
// name is, in order: ApiCredential.Name, TlsIdentity.Name and
// TlsResumptionSnapshot.WormholeName.
type CredentialKind uint8

const (
	CredentialKindAPI           CredentialKind = 1
	CredentialKindTLSIdentity   CredentialKind = 2
	CredentialKindTLSResumption CredentialKind = 3
)

// The bits of the 8 little-endian bytes in the Neuron's pong, which name what
// it accepts. An older Neuron's pong is empty.
const (
	NeuronCapabilityCredentialFailing = uint64(1) << 0
	NeuronCapabilityPairingHandover   = uint64(1) << 2
)

const (
	credentialFailureVersion        = 1
	credentialFailureMaxNameBytes   = 256
	CredentialFailureMaxReasonBytes = 128
	// Reports a hub keeps of one credential, whose oldest makes room, and in all.
	CredentialFailureMaxPerCredential = 4
	CredentialFailureMaxReports       = 256
)

type credentialFailure struct {
	kind       CredentialKind
	name       string
	generation uint64
	payload    []byte
}

// The single-holder notice body: exactly 16 bytes, little-endian, packed:
// version u8 (2), role u8 (1-5), is_holder u8 (0/1), reserved u8 (0),
// shard_group u32, generation u64 (never 0).
const (
	SingleHolderNoticeVersion = 2
	SingleHolderNoticeBytes   = 16
)

type SingleHolderNotice struct {
	Role       ServiceRole
	ShardGroup uint32
	Generation uint64
	IsHolder   bool
}

// SingleHolderState is this member's latest status for one single-holder
// advertisement. Before the first notice it is unknown, generation 0 and not
// the holder.
type SingleHolderState struct {
	Known      bool
	Generation uint64
	IsHolder   bool
}

// DecodeSingleHolderNotice is strict: exactly 16 bytes, version 2, a role of
// 1-5, is_holder 0 or 1, reserved 0 and a nonzero generation.
func DecodeSingleHolderNotice(payload []byte) (SingleHolderNotice, error) {
	if len(payload) != SingleHolderNoticeBytes {
		return SingleHolderNotice{}, fmt.Errorf("prodigy: single holder notice length %d", len(payload))
	}
	if payload[0] != SingleHolderNoticeVersion {
		return SingleHolderNotice{}, fmt.Errorf("prodigy: unsupported single holder notice version %d", payload[0])
	}
	role := ServiceRole(payload[1])
	if !role.Valid() {
		return SingleHolderNotice{}, fmt.Errorf("prodigy: invalid single holder role %d", payload[1])
	}
	if payload[2] > 1 {
		return SingleHolderNotice{}, fmt.Errorf("prodigy: invalid single holder flag %d", payload[2])
	}
	if payload[3] != 0 {
		return SingleHolderNotice{}, errors.New("prodigy: single holder reserved byte must be zero")
	}
	notice := SingleHolderNotice{
		Role:       role,
		ShardGroup: binary.LittleEndian.Uint32(payload[4:8]),
		Generation: binary.LittleEndian.Uint64(payload[8:16]),
		IsHolder:   payload[2] == 1,
	}
	if notice.Generation == 0 {
		return SingleHolderNotice{}, errors.New("prodigy: single holder notice needs a nonzero generation")
	}
	return notice, nil
}

func EncodeSingleHolderNotice(notice SingleHolderNotice) []byte {
	payload := make([]byte, SingleHolderNoticeBytes)
	payload[0] = SingleHolderNoticeVersion
	payload[1] = byte(notice.Role)
	if notice.IsHolder {
		payload[2] = 1
	}
	binary.LittleEndian.PutUint32(payload[4:8], notice.ShardGroup)
	binary.LittleEndian.PutUint64(payload[8:16], notice.Generation)
	return payload
}

// The pairing handover notice body: exactly 36 bytes, packed: retiring secret,
// replacement secret, deadline_ms u32 little-endian.
const (
	PairingHandoverNoticeBytes   = 36
	PairingHandoverMaxDeadlineMs = 600000
)

// PairingHandover names, by their secrets, the subscription pairing Prodigy is
// about to revoke and the one that takes over from it. Prodigy waits at most
// DeadlineMs for the confirmation.
type PairingHandover struct {
	Retiring    U128
	Replacement U128
	DeadlineMs  uint32
}

// DecodePairingHandoverNotice is strict: exactly 36 bytes, two different
// nonzero secrets and a deadline of 1..600000 ms.
func DecodePairingHandoverNotice(payload []byte) (PairingHandover, error) {
	if len(payload) != PairingHandoverNoticeBytes {
		return PairingHandover{}, fmt.Errorf("prodigy: pairing handover length %d", len(payload))
	}
	handover := PairingHandover{DeadlineMs: binary.LittleEndian.Uint32(payload[32:36])}
	copy(handover.Retiring[:], payload[0:16])
	copy(handover.Replacement[:], payload[16:32])
	var zero U128
	if handover.Retiring == zero || handover.Replacement == zero || handover.Retiring == handover.Replacement {
		return PairingHandover{}, errors.New("prodigy: a pairing handover needs two different nonzero secrets")
	}
	if handover.DeadlineMs == 0 || handover.DeadlineMs > PairingHandoverMaxDeadlineMs {
		return PairingHandover{}, fmt.Errorf("prodigy: pairing handover deadline %d outside 1..%d ms", handover.DeadlineMs, PairingHandoverMaxDeadlineMs)
	}
	return handover, nil
}

// PairingHandoverDispatch is an optional Dispatch extension for a hub that
// called DeclarePairingHandover. Prodigy moves this container from the
// subscription pairing retiring to replacement, which it activated before.
// Send new work on the replacement, finish what is in flight on the retiring
// pairing, close that connection and call ConfirmPairingHandover; Prodigy then
// revokes it, and after deadlineMs without a confirmation it does so anyway.
// If the replacement is revoked first, use the retiring pairing as before.
type PairingHandoverDispatch interface {
	PairingHandover(hub *NeuronHub, retiring U128, replacement U128, deadlineMs uint32)
}

// FleetClusterState is where a cluster stands in its fleet. A joining cluster
// takes no traffic at the shared client addresses yet, and a draining one has
// stopped taking it. Both still replicate.
type FleetClusterState uint8

const (
	FleetClusterJoining  FleetClusterState = 1
	FleetClusterServing  FleetClusterState = 2
	FleetClusterDraining FleetClusterState = 3
)

// The fleet notice body: 44 + 4n bytes, little-endian, packed: version u8 (1),
// local_tag u8, history_percent u8 (1-100), count u8, roster_generation u64
// (never 0), retired_tags 32 bytes, then count of { tag u8, state u8,
// reachable u8, replicates u8 } by ascending tag.
const (
	FleetClustersNoticeVersion    = 1
	FleetClustersNoticeFixedBytes = 44
)

type FleetCluster struct {
	// Tag is the cluster's datacenter tag.
	Tag   uint8
	State FleetClusterState
	// Reachable is what this container's cluster sees of its link: a hint,
	// never a vote.
	Reachable bool
	// Replicates tells whether this store's cousins there exchange writes with
	// it.
	Replicates bool
}

// FleetClusters is the clusters of this container's fleet. A store keeps the
// writes that a replicating cluster has not confirmed, reachable or not, up to
// HistoryPercent of its storage, and drops them once that cluster is retired.
// It never waits for one.
type FleetClusters struct {
	// LocalTag is this container's own cluster. Once that was removed from the
	// fleet it is retired and missing from Clusters, and nothing replicates.
	LocalTag         uint8
	HistoryPercent   uint8
	RosterGeneration uint64
	// RetiredTags has one bit for each tag whose cluster left for good; see
	// Retired.
	RetiredTags [32]byte
	// Clusters is ascending by tag, with this container's own among them.
	Clusters []FleetCluster
}

// Retired tells whether the cluster of tag has left the fleet for good.
func (notice FleetClusters) Retired(tag uint8) bool {
	return notice.RetiredTags[tag>>3]&(1<<(tag&7)) != 0
}

// DecodeFleetClustersNotice is strict: exactly 44 + 4n bytes, version 1, and a
// roster in which every listed tag is nonzero, ascending and not retired. The
// own cluster is listed without replicating, or it is retired and nothing
// replicates.
func DecodeFleetClustersNotice(payload []byte) (FleetClusters, error) {
	if len(payload) < FleetClustersNoticeFixedBytes || len(payload) != FleetClustersNoticeFixedBytes+4*int(payload[3]) {
		return FleetClusters{}, fmt.Errorf("prodigy: fleet notice length %d", len(payload))
	}
	if payload[0] != FleetClustersNoticeVersion {
		return FleetClusters{}, fmt.Errorf("prodigy: unsupported fleet notice version %d", payload[0])
	}
	notice := FleetClusters{
		LocalTag:         payload[1],
		HistoryPercent:   payload[2],
		RosterGeneration: binary.LittleEndian.Uint64(payload[4:12]),
		Clusters:         make([]FleetCluster, 0, payload[3]),
	}
	copy(notice.RetiredTags[:], payload[12:FleetClustersNoticeFixedBytes])
	if notice.LocalTag == 0 || notice.HistoryPercent == 0 || notice.HistoryPercent > 100 ||
		notice.RosterGeneration == 0 || notice.Retired(0) {
		return FleetClusters{}, errors.New("prodigy: invalid fleet notice")
	}

	removed := notice.Retired(notice.LocalTag)
	localListed := false
	previous := uint8(0)
	for entry := payload[FleetClustersNoticeFixedBytes:]; len(entry) != 0; entry = entry[4:] {
		cluster := FleetCluster{Tag: entry[0], State: FleetClusterState(entry[1]), Reachable: entry[2] == 1, Replicates: entry[3] == 1}
		local := cluster.Tag == notice.LocalTag
		if cluster.Tag <= previous || notice.Retired(cluster.Tag) ||
			cluster.State < FleetClusterJoining || cluster.State > FleetClusterDraining ||
			entry[2] > 1 || entry[3] > 1 || (cluster.Replicates && (local || removed)) {
			return FleetClusters{}, fmt.Errorf("prodigy: invalid fleet cluster %d", cluster.Tag)
		}
		localListed = localListed || local
		previous = cluster.Tag
		notice.Clusters = append(notice.Clusters, cluster)
	}
	if localListed == removed {
		return FleetClusters{}, errors.New("prodigy: fleet notice does not list its own cluster")
	}
	return notice, nil
}

// FleetClustersDispatch is an optional Dispatch extension. FleetClusters gets
// the clusters of the fleet, whole each time; only a container whose plan has a
// fleet section hears it, on every Neuron connection and on every change.
// NeuronHub.FleetClusters already returns this notice. Treat it as read-only.
type FleetClustersDispatch interface {
	FleetClusters(hub *NeuronHub, notice FleetClusters)
}

// CousinStreamState is where one stream between a shard group and its cousin
// in another cluster stands.
type CousinStreamState uint8

const (
	// CousinStreamWaiting: no cousin of that cluster is connected.
	CousinStreamWaiting CousinStreamState = 1
	// CousinStreamCopying: taking or giving a full copy.
	CousinStreamCopying CousinStreamState = 2
	// CousinStreamStreaming: following writes.
	CousinStreamStreaming CousinStreamState = 3
	// CousinStreamBehind: past its history, so the cousin must take a fresh
	// copy.
	CousinStreamBehind CousinStreamState = 4
)

const (
	CousinProgressVersion = 1
	CousinProgressBytes   = 20
)

// CousinProgress is how far one stream of this container's shard group has
// got. Exactly one of the two tags is this container's own cluster. Only the
// sending side knows BytesBehind and OldestWaitingMs; a receiving store leaves
// them 0.
type CousinProgress struct {
	FromTag         uint8
	ToTag           uint8
	State           CousinStreamState
	BytesBehind     uint64
	OldestWaitingMs uint64
}

// SingleHolderDispatch is an optional Dispatch extension. When the hub's
// Dispatch implements it, SingleHolder receives this member's status for its
// single-holder service (role, shardGroup). Prodigy pairs subscribers of other
// applications only with the holder; the generation grows on every holder
// change.
type SingleHolderDispatch interface {
	SingleHolder(hub *NeuronHub, role ServiceRole, shardGroup uint32, generation uint64, isHolder bool)
}

type Dispatch interface {
	EndOfDynamicArgs(hub *NeuronHub)
	BeginShutdown(hub *NeuronHub)
	AdvertisementPairing(hub *NeuronHub, pairing AdvertisementPairing)
	SubscriptionPairing(hub *NeuronHub, pairing SubscriptionPairing)
	// ResourceDelta delivers a resize request. A hub that called
	// DeclareResizeAdoption answers it, now or later, with AdoptResourceDelta,
	// RejectResourceDelta or DeferResourceDelta and the request's DeltaID;
	// otherwise the Neuron's own step has completed it and hub.Parameters
	// already show the target.
	ResourceDelta(hub *NeuronHub, delta ResourceDelta)
	CredentialsRefresh(hub *NeuronHub, delta CredentialDelta)
	WormholesRefresh(hub *NeuronHub, payload []byte)
	MessageFromProdigy(hub *NeuronHub, payload []byte)
	// StatefulMemberRetired reports that another member of this container's
	// stateful application is permanently retired; its identity never
	// returns. Restarts, in-place updates and transient disconnects never
	// produce one. A non-zero replacement names the member that took its
	// place; its pairings were delivered first. Return true once durably
	// applied to auto-acknowledge (HandleFrame then returns the ack among its
	// outbound frames); return false to acknowledge later with
	// NeuronHub.AcknowledgeStatefulMemberRetired. Until acknowledged Prodigy
	// redelivers to each new process incarnation, so apply idempotently.
	StatefulMemberRetired(hub *NeuronHub, retirement StatefulMemberRetirement) bool
}

type DispatchBase struct{}

func (DispatchBase) EndOfDynamicArgs(*NeuronHub)                                {}
func (DispatchBase) BeginShutdown(*NeuronHub)                                   {}
func (DispatchBase) AdvertisementPairing(*NeuronHub, AdvertisementPairing)      {}
func (DispatchBase) SubscriptionPairing(*NeuronHub, SubscriptionPairing)        {}
func (DispatchBase) ResourceDelta(*NeuronHub, ResourceDelta)                    {}
func (DispatchBase) CredentialsRefresh(*NeuronHub, CredentialDelta)             {}
func (DispatchBase) WormholesRefresh(*NeuronHub, []byte)                        {}
func (DispatchBase) MessageFromProdigy(*NeuronHub, []byte)                      {}
func (DispatchBase) SingleHolder(*NeuronHub, ServiceRole, uint32, uint64, bool) {}
func (DispatchBase) PairingHandover(*NeuronHub, U128, U128, uint32)             {}
func (DispatchBase) FleetClusters(*NeuronHub, FleetClusters)                    {}

// StatefulMemberRetired defaults to not acknowledging the retirement.
func (DispatchBase) StatefulMemberRetired(*NeuronHub, StatefulMemberRetirement) bool { return false }

type NeuronHub struct {
	FD                        int
	file                      *os.File
	Dispatch                  Dispatch
	Parameters                ContainerParameters
	autoCredentialsRefreshAck bool
	shutdownRequested         atomic.Bool
	closed                    atomic.Bool
	// state guards singleHolderStates and the pending resize with its answer:
	// the reader updates them while other goroutines ask and answer. It is held
	// for no call into the application and no write.
	state              sync.Mutex
	singleHolderStates map[singleHolderKey]SingleHolderState
	// Set by DeclareResizeAdoption; zero declares that this container does
	// not answer resizes.
	resizeAdoptionTimeoutSeconds uint16
	// The pending request and this container's latest answer to it. The
	// answer is re-sent after every ready frame and on a repeated request, so
	// an adoption finished while disconnected is still heard.
	pendingResourceDelta      *ResourceDelta
	pendingResourceDeltaReply []byte
	// connection guards FD, file and the two latches: the reader re-attaches
	// while other goroutines send.
	connection sync.Mutex
	// The listening socket a restarted Neuron connects to, from
	// PRODIGY_NEURON_LISTENER_FD, valid only when hasListener is set.
	listenerFD          int
	hasListener         bool
	readyLatched        bool
	runtimeReadyLatched bool
	// While a Reattach waits on the listener: the eventfd Close signals to
	// end that wait.
	reattaching  bool
	reattachWake int
	// Every credential reported failing, oldest first, guarded by connection
	// like the rest. A new Neuron connection hears all of them again; the first
	// credentialFailuresSent went out on this one.
	credentialFailures              []credentialFailure
	credentialFailuresSent          int
	neuronCapabilitiesAsked         bool
	neuronAcceptsCredentialFailures bool
	// Set by DeclarePairingHandover; every new connection hears it again.
	pairingHandoverDeclared      bool
	pairingHandoverDeclaredHere  bool
	neuronAcceptsPairingHandover bool
	// The latest fleet notice, nil before the first, and whether this
	// connection carried one.
	fleetClusters         *FleetClusters
	fleetClustersReceived bool
}

type singleHolderKey struct {
	role       ServiceRole
	shardGroup uint32
}

// SingleHolderState returns the status of one of this member's advertised
// services, by role and shard group. Before the first notice it is unknown
// (and not the holder).
func (hub *NeuronHub) SingleHolderState(role ServiceRole, shardGroup uint32) SingleHolderState {
	hub.state.Lock()
	defer hub.state.Unlock()
	return hub.singleHolderStates[singleHolderKey{role: role, shardGroup: shardGroup}]
}

func NewNeuronHub(dispatch Dispatch, args []string) (*NeuronHub, error) {
	if args == nil {
		args = os.Args
	}

	params, err := LoadContainerParametersFromEnvOrArgs(args)
	if err != nil {
		return nil, err
	}

	return NewNeuronHubFromParameters(dispatch, params)
}

func NewEventLoopNeuronHub(dispatch Dispatch, args []string) (*NeuronHub, error) {
	return NewBorrowedNeuronHub(dispatch, args)
}

func NewBorrowedNeuronHub(dispatch Dispatch, args []string) (*NeuronHub, error) {
	if args == nil {
		args = os.Args
	}

	params, err := LoadContainerParametersFromEnvOrArgs(args)
	if err != nil {
		return nil, err
	}

	return NewBorrowedNeuronHubFromParameters(dispatch, params)
}

func NewNeuronHubFromParameters(dispatch Dispatch, params ContainerParameters) (*NeuronHub, error) {
	if dispatch == nil {
		return nil, errors.New("prodigy: dispatch is nil")
	}
	if params.NeuronFD < 0 {
		return nil, fmt.Errorf("prodigy: invalid neuron fd %d", params.NeuronFD)
	}
	if err := syscall.SetNonblock(int(params.NeuronFD), false); err != nil {
		return nil, fmt.Errorf("prodigy: set blocking on neuron fd %d: %w", params.NeuronFD, err)
	}

	listenerFD, err := NeuronListenerFDFromEnvironment()
	if err != nil {
		return nil, err
	}

	file := os.NewFile(uintptr(params.NeuronFD), "prodigy-neuron")
	if file == nil {
		return nil, fmt.Errorf("prodigy: failed to wrap neuron fd %d", params.NeuronFD)
	}

	return &NeuronHub{
		FD:          int(params.NeuronFD),
		file:        file,
		listenerFD:  listenerFD,
		hasListener: listenerFD >= 0,
		Dispatch:    dispatch,
		Parameters:  params,
	}, nil
}

// ErrNoNeuronListener reports a re-attach without PRODIGY_NEURON_LISTENER_FD.
var ErrNoNeuronListener = errors.New("prodigy: no neuron listener to re-attach on")

// NeuronListenerFDFromEnvironment returns the listening socket a restarted
// Neuron connects to, named by PRODIGY_NEURON_LISTENER_FD, or -1 when the
// variable is unset or empty. A set value must be decimal digits naming an
// open, listening AF_UNIX stream socket; anything else is an error, as the
// native hub refuses to start without a valid listener.
func NeuronListenerFDFromEnvironment() (int, error) {
	text := os.Getenv("PRODIGY_NEURON_LISTENER_FD")
	if text == "" {
		return -1, nil
	}
	fd := 0
	for _, digit := range []byte(text) {
		if digit < '0' || digit > '9' || fd > (math.MaxInt32-int(digit-'0'))/10 {
			return -1, fmt.Errorf("prodigy: invalid PRODIGY_NEURON_LISTENER_FD %q", text)
		}
		fd = fd*10 + int(digit-'0')
	}
	if !validNeuronListenerFD(fd) {
		return -1, fmt.Errorf("prodigy: PRODIGY_NEURON_LISTENER_FD %d is not a listening unix stream socket", fd)
	}
	return fd, nil
}

func NewEventLoopNeuronHubFromParameters(dispatch Dispatch, params ContainerParameters) (*NeuronHub, error) {
	return NewBorrowedNeuronHubFromParameters(dispatch, params)
}

func NewBorrowedNeuronHubFromParameters(dispatch Dispatch, params ContainerParameters) (*NeuronHub, error) {
	if dispatch == nil {
		return nil, errors.New("prodigy: dispatch is nil")
	}

	return &NeuronHub{
		FD:         int(params.NeuronFD),
		file:       nil,
		Dispatch:   dispatch,
		Parameters: params,
	}, nil
}

func (value U128) IPv6Addr() (netip.Addr, error) {
	addr, ok := netip.AddrFromSlice(value[:])
	if !ok || !addr.Is6() || addr.IsUnspecified() {
		return netip.Addr{}, errors.New("prodigy: invalid IPv6 address")
	}

	return addr, nil
}

func (pairing SubscriptionPairing) Target() (netip.AddrPort, error) {
	addr, err := pairing.Address.IPv6Addr()
	if err != nil {
		return netip.AddrPort{}, err
	}

	return netip.AddrPortFrom(addr, pairing.Port), nil
}

func (pairing AdvertisementPairing) PeerAddr() (netip.Addr, error) {
	return pairing.Address.IPv6Addr()
}

// WithResizeAdoption declares resize adoption; see DeclareResizeAdoption. An
// out-of-range timeout leaves the hub undeclared.
func (hub *NeuronHub) WithResizeAdoption(timeoutSeconds uint16) *NeuronHub {
	if hub == nil {
		return nil
	}

	_ = hub.DeclareResizeAdoption(timeoutSeconds)
	return hub
}

func (hub *NeuronHub) WithCredentialsRefreshAck() *NeuronHub {
	if hub == nil {
		return nil
	}

	hub.autoCredentialsRefreshAck = true
	return hub
}

func (hub *NeuronHub) WithAutoAcks() *NeuronHub {
	if hub == nil {
		return nil
	}

	return hub.WithCredentialsRefreshAck()
}

func (hub *NeuronHub) ShutdownRequested() bool {
	if hub == nil {
		return false
	}

	return hub.shutdownRequested.Load()
}

func (hub *NeuronHub) Close() error {
	if hub == nil {
		return nil
	}
	hub.closed.Store(true)
	hub.connection.Lock()
	defer hub.connection.Unlock()
	if hub.reattaching {
		// End a Reattach waiting on the listener; it installs nothing.
		signalReattachWake(hub.reattachWake)
	}
	if hub.file == nil {
		return nil
	}

	err := hub.file.Close()
	hub.file = nil
	return err
}

// Run reads frames until it has handled a stop frame, then returns nil. When
// the Neuron connection is lost before stop and PRODIGY_NEURON_LISTENER_FD
// names a listener, it re-attaches (see Reattach) and keeps reading;
// otherwise it returns the error, io.EOF for a clean end of stream.
func (hub *NeuronHub) Run() error {
	for {
		err := hub.RunOnce()
		for err != nil && hub.canReattachAfter(err) {
			err = hub.Reattach()
		}
		if err != nil {
			return err
		}
		if hub.ShutdownRequested() {
			return nil
		}
	}
}

func (hub *NeuronHub) currentFile() *os.File {
	hub.connection.Lock()
	defer hub.connection.Unlock()
	return hub.file
}

func (hub *NeuronHub) RunOnce() error {
	if hub == nil {
		return errors.New("prodigy: hub is not initialized")
	}
	file := hub.currentFile()
	if file == nil {
		return errors.New("prodigy: hub is not initialized")
	}

	frame, err := ReadMessageFrame(file)
	if err != nil {
		return err
	}

	outbound, err := hub.HandleFrame(frame)
	if err != nil {
		return err
	}
	for _, response := range outbound {
		if err := hub.SendFrame(response); err != nil {
			return err
		}
	}
	return nil
}

func (hub *NeuronHub) HandleFrame(frame MessageFrame) ([]MessageFrame, error) {
	var outbound []MessageFrame

	switch frame.Topic {
	case ContainerTopicNone:
		hub.Dispatch.EndOfDynamicArgs(hub)
		return outbound, nil
	case ContainerTopicPing:
		return []MessageFrame{{Topic: ContainerTopicPing}}, nil
	case ContainerTopicPong:
		if len(frame.Payload) == 8 {
			capabilities := binary.LittleEndian.Uint64(frame.Payload)
			hub.connection.Lock()
			defer hub.connection.Unlock()
			if capabilities&NeuronCapabilityCredentialFailing != 0 {
				hub.neuronAcceptsCredentialFailures = true
				outbound = hub.credentialFailureFramesLocked()
			}
			if capabilities&NeuronCapabilityPairingHandover != 0 {
				hub.neuronAcceptsPairingHandover = true
				outbound = append(outbound, hub.pairingHandoverDeclarationFramesLocked()...)
			}
		}
		return outbound, nil
	case ContainerTopicRuntimeReady:
		return outbound, nil
	case ContainerTopicStatefulStoreSeedAuthority, ContainerTopicStatefulStoreSourceCut,
		ContainerTopicStatefulStoreProofRecovery, ContainerTopicStatefulShardGroups,
		ContainerTopicApplicationMetrics, ContainerTopicPanel, ContainerTopicClientHandover:
		return outbound, nil
	case ContainerTopicStop:
		hub.shutdownRequested.Store(true)
		hub.Dispatch.BeginShutdown(hub)
		return outbound, nil
	case ContainerTopicAdvertisementPairing:
		pairing, err := DecodePairingPayload(frame.Payload)
		if err != nil {
			return nil, err
		}
		hub.Dispatch.AdvertisementPairing(hub, pairing)
		return outbound, nil
	case ContainerTopicSubscriptionPairing:
		pairing, err := DecodePairingPayload(frame.Payload)
		if err != nil {
			return nil, err
		}
		hub.Dispatch.SubscriptionPairing(hub, pairing)
		return outbound, nil
	case ContainerTopicHealthy:
		return outbound, nil
	case ContainerTopicMessage:
		hub.Dispatch.MessageFromProdigy(hub, cloneBytes(frame.Payload))
		return outbound, nil
	case ContainerTopicResourceDelta:
		request, err := DecodeResourceDeltaPayload(frame.Payload)
		if err != nil {
			return nil, err
		}
		if request.Phase != ResourceDeltaPhaseRequest {
			return outbound, nil
		}
		// The Neuron re-sends a pending request on every connection. The same
		// DeltaID is the same resize: repeat the latest answer.
		hub.state.Lock()
		if hub.pendingResourceDelta != nil && request.DeltaID == hub.pendingResourceDelta.DeltaID {
			if hub.pendingResourceDeltaReply != nil {
				outbound = append(outbound, MessageFrame{
					Topic:   ContainerTopicResourceDelta,
					Payload: cloneBytes(hub.pendingResourceDeltaReply),
				})
			}
			hub.state.Unlock()
			return outbound, nil
		}
		pending := request
		hub.pendingResourceDelta = &pending
		hub.pendingResourceDeltaReply = nil
		hub.state.Unlock()
		if hub.resizeAdoptionTimeoutSeconds == 0 {
			// Undeclared: the Neuron's own step completed the resize.
			hub.applyResourceDelta(request)
		}
		hub.Dispatch.ResourceDelta(hub, request)
		return outbound, nil
	case ContainerTopicDatacenterUniqueTag:
		if len(frame.Payload) != 1 {
			return nil, fmt.Errorf("prodigy: datacenterUniqueTag payload length %d", len(frame.Payload))
		}
		hub.Parameters.DatacenterUniqueTag = frame.Payload[0]
		return outbound, nil
	case ContainerTopicStatistics:
		return outbound, nil
	case ContainerTopicCredentialsRefresh:
		if len(frame.Payload) == 0 {
			return outbound, nil
		}
		delta, err := DecodeCredentialDelta(frame.Payload)
		if err != nil {
			return nil, err
		}
		hub.forgetRedeliveredCredentialFailures(delta)
		hub.Dispatch.CredentialsRefresh(hub, delta)
		if hub.autoCredentialsRefreshAck {
			outbound = append(outbound, MessageFrame{
				Topic:   ContainerTopicCredentialsRefresh,
				Payload: nil,
			})
		}
		return outbound, nil
	case ContainerTopicWormholesRefresh:
		hub.Dispatch.WormholesRefresh(hub, cloneBytes(frame.Payload))
		return outbound, nil
	case ContainerTopicStatefulMemberRetired:
		retirement, err := DecodeStatefulMemberRetirementPayload(frame.Payload)
		if err != nil {
			return nil, err
		}
		if hub.Dispatch.StatefulMemberRetired(hub, retirement) {
			payload, err := BuildStatefulMemberRetiredAckPayload(retirement)
			if err != nil {
				return nil, err
			}
			outbound = append(outbound, MessageFrame{
				Topic:   ContainerTopicStatefulMemberRetired,
				Payload: payload,
			})
		}
		return outbound, nil
	case ContainerTopicSingleHolder:
		notice, err := DecodeSingleHolderNotice(frame.Payload)
		if err != nil {
			return nil, err
		}
		hub.state.Lock()
		if hub.singleHolderStates == nil {
			hub.singleHolderStates = make(map[singleHolderKey]SingleHolderState)
		}
		key := singleHolderKey{role: notice.Role, shardGroup: notice.ShardGroup}
		hub.singleHolderStates[key] = SingleHolderState{Known: true, Generation: notice.Generation, IsHolder: notice.IsHolder}
		hub.state.Unlock()
		if target, ok := hub.Dispatch.(SingleHolderDispatch); ok {
			target.SingleHolder(hub, notice.Role, notice.ShardGroup, notice.Generation, notice.IsHolder)
		}
		return outbound, nil
	case ContainerTopicPairingHandover:
		handover, err := DecodePairingHandoverNotice(frame.Payload)
		if err != nil {
			return nil, err
		}
		if target, ok := hub.Dispatch.(PairingHandoverDispatch); ok {
			target.PairingHandover(hub, handover.Retiring, handover.Replacement, handover.DeadlineMs)
		}
		return outbound, nil
	case ContainerTopicFleetClusters:
		notice, err := DecodeFleetClustersNotice(frame.Payload)
		if err != nil {
			return nil, err
		}
		hub.connection.Lock()
		hub.fleetClusters = &notice
		hub.fleetClustersReceived = true
		hub.connection.Unlock()
		if target, ok := hub.Dispatch.(FleetClustersDispatch); ok {
			target.FleetClusters(hub, notice)
		}
		return outbound, nil
	default:
		return nil, fmt.Errorf("prodigy: unsupported topic %d", frame.Topic)
	}
}

// DeclareResizeAdoption declares that this container answers resizes. Call it
// before SignalReady; the timeout (1..600 s) bounds how long the Neuron waits
// for an answer that is not deferred.
func (hub *NeuronHub) DeclareResizeAdoption(timeoutSeconds uint16) error {
	if timeoutSeconds == 0 || timeoutSeconds > ResizeAdoptionMaxTimeoutSeconds {
		return fmt.Errorf("prodigy: resize adoption timeout %d outside 1..%d seconds", timeoutSeconds, ResizeAdoptionMaxTimeoutSeconds)
	}
	hub.resizeAdoptionTimeoutSeconds = timeoutSeconds
	return nil
}

func (hub *NeuronHub) ResizeAdoptionDeclaration() ResizeAdoptionDeclaration {
	if hub.resizeAdoptionTimeoutSeconds == 0 {
		return ResizeAdoptionDeclaration{AcknowledgesResize: false, AdoptionTimeoutSeconds: ResizeAdoptionDefaultTimeoutSeconds}
	}
	return ResizeAdoptionDeclaration{AcknowledgesResize: true, AdoptionTimeoutSeconds: hub.resizeAdoptionTimeoutSeconds}
}

// ReadyFrames returns the ready frame, then the latest answer to the pending
// resize.
func (hub *NeuronHub) ReadyFrames() ([]MessageFrame, error) {
	declaration, err := EncodeResizeAdoptionDeclaration(hub.ResizeAdoptionDeclaration())
	if err != nil {
		return nil, err
	}
	frames := []MessageFrame{{Topic: ContainerTopicHealthy, Payload: declaration}}
	hub.state.Lock()
	defer hub.state.Unlock()
	if hub.pendingResourceDeltaReply != nil {
		frames = append(frames, MessageFrame{Topic: ContainerTopicResourceDelta, Payload: cloneBytes(hub.pendingResourceDeltaReply)})
	}
	return frames, nil
}

// SignalReady latches readiness, so every Neuron connection re-attached later
// receives the ready frames again, then sends them.
func (hub *NeuronHub) SignalReady() error {
	frames, err := hub.ReadyFrames()
	if err != nil {
		return err
	}
	hub.connection.Lock()
	defer hub.connection.Unlock()
	hub.readyLatched = true
	return hub.writeFramesLocked(frames)
}

// SignalRuntimeReady latches runtime readiness, so every Neuron connection
// re-attached later receives runtimeReady again, then sends it.
func (hub *NeuronHub) SignalRuntimeReady() error {
	hub.connection.Lock()
	defer hub.connection.Unlock()
	hub.runtimeReadyLatched = true
	return hub.writeFramesLocked([]MessageFrame{{Topic: ContainerTopicRuntimeReady}})
}

// ReportCredentialFailing tells Prodigy that a delivered credential does not
// work: the provider refused it, or it cannot be loaded. name and generation
// are the delivered credential's own; reason is a short text without
// credential material (cut to 128 bytes). Call it on every failure: each
// (kind, name, generation) is sent once per Neuron connection. Prodigy
// answers, when it holds a generation this container has not reported, with an
// ordinary CredentialsRefresh; that one may be older than the failing one.
// Report only a refusal of the credential itself, never a timeout or an
// outage.
func (hub *NeuronHub) ReportCredentialFailing(kind CredentialKind, name string, generation uint64, reason string) error {
	payload, err := BuildCredentialFailingPayload(kind, name, generation, reason)
	if err != nil {
		return err
	}
	hub.connection.Lock()
	defer hub.connection.Unlock()
	same, oldest := 0, 0
	for index, reported := range hub.credentialFailures {
		if reported.kind != kind || reported.name != name {
			continue
		}
		if reported.generation == generation {
			return nil
		}
		if same == 0 {
			oldest = index
		}
		same++
	}
	if same == CredentialFailureMaxPerCredential {
		hub.credentialFailures = append(hub.credentialFailures[:oldest], hub.credentialFailures[oldest+1:]...)
		if oldest < hub.credentialFailuresSent {
			hub.credentialFailuresSent--
		}
	} else if len(hub.credentialFailures) == CredentialFailureMaxReports {
		return errors.New("too many credential failures are outstanding")
	}
	hub.credentialFailures = append(hub.credentialFailures, credentialFailure{kind: kind, name: name, generation: generation, payload: payload})
	return hub.writeFramesLocked(hub.credentialFailureFramesLocked())
}

// neuronCapabilitiesFramesLocked asks, once per connection, what the Neuron
// accepts: an older one closes the stream on an unknown topic, so whatever
// needs a capability follows the pong that names it.
func (hub *NeuronHub) neuronCapabilitiesFramesLocked() []MessageFrame {
	if hub.neuronCapabilitiesAsked {
		return nil
	}
	hub.neuronCapabilitiesAsked = true
	return []MessageFrame{{Topic: ContainerTopicPing}}
}

// credentialFailureFramesLocked returns the reports this connection has not
// carried.
func (hub *NeuronHub) credentialFailureFramesLocked() []MessageFrame {
	if hub.credentialFailuresSent == len(hub.credentialFailures) {
		return nil
	}
	if !hub.neuronAcceptsCredentialFailures {
		return hub.neuronCapabilitiesFramesLocked()
	}
	var frames []MessageFrame
	for _, failure := range hub.credentialFailures[hub.credentialFailuresSent:] {
		frames = append(frames, MessageFrame{Topic: ContainerTopicCredentialFailing, Payload: failure.payload})
	}
	hub.credentialFailuresSent = len(hub.credentialFailures)
	return frames
}

// forgetRedeliveredCredentialFailures drops the reports about every generation
// delta delivers: a credential delivered again may fail again.
func (hub *NeuronHub) forgetRedeliveredCredentialFailures(delta CredentialDelta) {
	delivered := func(failure credentialFailure) bool {
		switch failure.kind {
		case CredentialKindAPI:
			for _, value := range delta.UpdatedAPI {
				if value.Name == failure.name && value.Generation == failure.generation {
					return true
				}
			}
		case CredentialKindTLSIdentity:
			for _, value := range delta.UpdatedTLS {
				if value.Name == failure.name && value.Generation == failure.generation {
					return true
				}
			}
		case CredentialKindTLSResumption:
			for _, value := range delta.UpdatedResumptionSnapshots {
				if value.WormholeName == failure.name && value.Generation == failure.generation {
					return true
				}
			}
		}
		return false
	}
	hub.connection.Lock()
	defer hub.connection.Unlock()
	var kept []credentialFailure
	sent := 0
	for index, failure := range hub.credentialFailures {
		if delivered(failure) {
			continue
		}
		if index < hub.credentialFailuresSent {
			sent++
		}
		kept = append(kept, failure)
	}
	hub.credentialFailures = kept
	hub.credentialFailuresSent = sent
}

// DeclarePairingHandover tells Prodigy that this container handles pairing
// handover notices; see PairingHandoverDispatch. Call it once: every later
// Neuron connection hears it again, and an older Neuron never does.
func (hub *NeuronHub) DeclarePairingHandover() error {
	hub.connection.Lock()
	defer hub.connection.Unlock()
	hub.pairingHandoverDeclared = true
	return hub.writeFramesLocked(hub.pairingHandoverDeclarationFramesLocked())
}

// pairingHandoverDeclarationFramesLocked returns the declaration if this
// connection has not carried it.
func (hub *NeuronHub) pairingHandoverDeclarationFramesLocked() []MessageFrame {
	if !hub.pairingHandoverDeclared || hub.pairingHandoverDeclaredHere {
		return nil
	}
	if !hub.neuronAcceptsPairingHandover {
		return hub.neuronCapabilitiesFramesLocked()
	}
	hub.pairingHandoverDeclaredHere = true
	return []MessageFrame{{Topic: ContainerTopicPairingHandover}}
}

// ConfirmPairingHandover tells Prodigy that this container no longer uses the
// pairing retiring. A connection that has not carried the declaration sends
// nothing, and Prodigy revokes at the deadline.
func (hub *NeuronHub) ConfirmPairingHandover(retiring U128) error {
	payload, err := BuildPairingHandoverConfirmPayload(retiring)
	if err != nil {
		return err
	}
	hub.connection.Lock()
	defer hub.connection.Unlock()
	if !hub.pairingHandoverDeclaredHere {
		return nil
	}
	return hub.writeFramesLocked([]MessageFrame{{Topic: ContainerTopicPairingHandover, Payload: payload}})
}

// FleetClusters returns the latest fleet notice, and false before the first
// one. It outlives a lost Neuron connection. Treat it as read-only.
func (hub *NeuronHub) FleetClusters() (FleetClusters, bool) {
	hub.connection.Lock()
	defer hub.connection.Unlock()
	if hub.fleetClusters == nil {
		return FleetClusters{}, false
	}
	return *hub.fleetClusters, true
}

// ReportCousinProgress tells Prodigy how far one cousin stream of this
// container's shard group has got: at most once a second for each stream while
// it changes, and every 30 seconds while it does not. It sends nothing before
// this connection has carried a fleet notice, so report again after the next
// one.
func (hub *NeuronHub) ReportCousinProgress(progress CousinProgress) error {
	payload, err := BuildCousinProgressPayload(progress)
	if err != nil {
		return err
	}
	hub.connection.Lock()
	defer hub.connection.Unlock()
	if !hub.fleetClustersReceived {
		return nil
	}
	return hub.writeFramesLocked([]MessageFrame{{Topic: ContainerTopicCousinProgress, Payload: payload}})
}

// NeuronListenerFD returns the listener from PRODIGY_NEURON_LISTENER_FD, or -1.
func (hub *NeuronHub) NeuronListenerFD() int {
	if hub == nil || !hub.hasListener {
		return -1
	}
	return hub.listenerFD
}

// isNeuronConnectionLoss reports an end of the Neuron stream: EOF, a reset
// or broken connection, or a stream already closed by a re-attach.
func isNeuronConnectionLoss(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ENOTCONN) || errors.Is(err, os.ErrClosed)
}

func (hub *NeuronHub) canReattachAfter(err error) bool {
	return hub.hasListener && !hub.shutdownRequested.Load() && !hub.closed.Load() && isNeuronConnectionLoss(err)
}

// Reattach waits for the next Neuron connection on the listener from
// PRODIGY_NEURON_LISTENER_FD and makes it the hub's stream, as the native hub
// does after a Neuron restart: the old stream is closed, a partially read
// frame is dropped, and the new stream first receives the ready frames (with
// the latest pending resize answer) if SignalReady was called, then
// runtimeReady if SignalRuntimeReady was called, then one ping if a credential
// was reported failing or DeclarePairingHandover was called (the reports and the
// declaration follow its pong). Run and the Reactor call it
// on connection loss; callers driving RunOnce themselves call it when RunOnce
// returns an end-of-stream error before a stop frame.
func (hub *NeuronHub) Reattach() error {
	if hub == nil {
		return errors.New("prodigy: hub is not initialized")
	}
	if !hub.hasListener {
		return ErrNoNeuronListener
	}

	// Close signals wake to end the wait; a hub closed before or during it
	// installs nothing.
	wake, err := newReattachWake()
	if err != nil {
		return fmt.Errorf("prodigy: reattach wake: %w", err)
	}
	hub.connection.Lock()
	if hub.closed.Load() || hub.reattaching {
		hub.connection.Unlock()
		_ = syscall.Close(wake)
		if hub.closed.Load() {
			return os.ErrClosed
		}
		return errors.New("prodigy: a reattach is already waiting")
	}
	hub.reattaching = true
	hub.reattachWake = wake
	hub.connection.Unlock()

	fd, err := acceptNeuronConnection(hub.listenerFD, wake)

	hub.connection.Lock()
	defer hub.connection.Unlock()
	hub.reattaching = false
	hub.reattachWake = -1
	_ = syscall.Close(wake)
	if err != nil {
		return fmt.Errorf("prodigy: accept neuron connection: %w", err)
	}
	if hub.closed.Load() {
		_ = syscall.Close(fd)
		return os.ErrClosed
	}
	file := os.NewFile(uintptr(fd), "prodigy-neuron")
	if file == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("prodigy: failed to wrap neuron fd %d", fd)
	}

	readyFrames, err := hub.ReadyFrames()
	if err != nil {
		_ = file.Close()
		return err
	}

	if hub.file != nil {
		_ = hub.file.Close()
	}
	hub.file = file
	hub.FD = fd
	var replay []MessageFrame
	if hub.readyLatched {
		replay = append(replay, readyFrames...)
	}
	if hub.runtimeReadyLatched {
		replay = append(replay, MessageFrame{Topic: ContainerTopicRuntimeReady})
	}
	hub.credentialFailuresSent = 0
	hub.neuronCapabilitiesAsked = false
	hub.neuronAcceptsCredentialFailures = false
	hub.pairingHandoverDeclaredHere = false
	hub.neuronAcceptsPairingHandover = false
	hub.fleetClustersReceived = false
	replay = append(replay, hub.credentialFailureFramesLocked()...)
	replay = append(replay, hub.pairingHandoverDeclarationFramesLocked()...)
	for _, frame := range replay {
		encoded := BuildMessageFrame(frame.Topic, frame.Payload)
		if encoded == nil {
			return fmt.Errorf("prodigy: frame payload of %d bytes exceeds limit", len(frame.Payload))
		}
		if err := writeAll(file, encoded); err != nil {
			return err
		}
	}
	return nil
}

func (hub *NeuronHub) Healthy() error {
	return hub.SignalReady()
}

func (hub *NeuronHub) PublishStatistic(metric MetricPair) error {
	return hub.PublishStatistics([]MetricPair{metric})
}

// PublishStatistics splits more pairs than one frame may carry into several
// frames, in order.
func (hub *NeuronHub) PublishStatistics(metrics []MetricPair) error {
	if hub == nil {
		return errors.New("prodigy: hub is not initialized")
	}
	hub.connection.Lock()
	defer hub.connection.Unlock()
	return hub.writeFramesLocked(statisticsFrames(metrics))
}

// statisticsFrames makes one empty frame of no metrics.
func statisticsFrames(metrics []MetricPair) []MessageFrame {
	var frames []MessageFrame
	for {
		count := min(len(metrics), MaxMetricPairsPerFrame)
		frames = append(frames, MessageFrame{Topic: ContainerTopicStatistics, Payload: encodeMetricPairs(metrics[:count])})
		metrics = metrics[count:]
		if len(metrics) == 0 {
			return frames
		}
	}
}

func (hub *NeuronHub) Statistics(metrics []MetricPair) error {
	return hub.PublishStatistics(metrics)
}

// PendingResourceDelta returns the pending resize request, if any.
func (hub *NeuronHub) PendingResourceDelta() (ResourceDelta, bool) {
	hub.state.Lock()
	defer hub.state.Unlock()
	if hub.pendingResourceDelta == nil {
		return ResourceDelta{}, false
	}
	return *hub.pendingResourceDelta, true
}

// answerResourceDelta answers the pending request; the answer echoes the
// request's CPU mode, CPU range, IsDownscale and GraceSeconds. Adopted carries
// what the container now uses and may be sent more than once as adoption
// progresses; the latest wins.
func (hub *NeuronHub) answerResourceDelta(deltaID uint64, answer ResourceDelta) error {
	payload, err := hub.latchResourceDeltaAnswer(deltaID, answer)
	if err != nil {
		return err
	}
	return hub.sendFrame(ContainerTopicResourceDelta, payload)
}

func (hub *NeuronHub) latchResourceDeltaAnswer(deltaID uint64, answer ResourceDelta) ([]byte, error) {
	hub.state.Lock()
	defer hub.state.Unlock()
	pending := hub.pendingResourceDelta
	if pending == nil || deltaID != pending.DeltaID {
		return nil, fmt.Errorf("prodigy: no pending resource delta %d", deltaID)
	}
	answer.DeltaID = pending.DeltaID
	answer.CPUMode = pending.CPUMode
	answer.LowCPU = pending.LowCPU
	answer.HighCPU = pending.HighCPU
	answer.IsDownscale = pending.IsDownscale
	answer.GraceSeconds = pending.GraceSeconds
	payload, err := EncodeResourceDeltaPayload(answer)
	if err != nil {
		return nil, err
	}
	if answer.Phase == ResourceDeltaPhaseAdopted {
		hub.applyResourceDelta(answer)
	}
	hub.pendingResourceDeltaReply = payload
	return payload, nil
}

func (hub *NeuronHub) AdoptResourceDelta(deltaID uint64, logicalCores uint16, cpuMillis, memoryMB, storageMB uint32) error {
	answer, pending := hub.PendingResourceDelta()
	if !pending {
		return fmt.Errorf("prodigy: no pending resource delta %d", deltaID)
	}
	answer.Phase = ResourceDeltaPhaseAdopted
	answer.LogicalCores = logicalCores
	answer.CPUMillis = cpuMillis
	answer.MemoryMB = memoryMB
	answer.StorageMB = storageMB
	answer.ReasonCode = ResourceDeltaReasonUnspecified
	answer.Reason = ""
	return hub.answerResourceDelta(deltaID, answer)
}

// RejectResourceDelta rejects the pending request. code says why in
// machine-readable form: relaunch required when only a relaunch at the new
// size can do it, below allocated when the target is below what the store has
// allocated.
func (hub *NeuronHub) RejectResourceDelta(deltaID uint64, reason string, code ResourceDeltaReasonCode) error {
	return hub.reasonedResourceDeltaAnswer(deltaID, ResourceDeltaPhaseRejected, reason, code)
}

// DeferResourceDelta answers that the grant is fine and adoption is pending;
// AdoptResourceDelta follows later with the same DeltaID.
func (hub *NeuronHub) DeferResourceDelta(deltaID uint64, reason string, code ResourceDeltaReasonCode) error {
	return hub.reasonedResourceDeltaAnswer(deltaID, ResourceDeltaPhaseDeferred, reason, code)
}

func (hub *NeuronHub) reasonedResourceDeltaAnswer(deltaID uint64, phase ResourceDeltaPhase, reason string, code ResourceDeltaReasonCode) error {
	answer, pending := hub.PendingResourceDelta()
	if !pending {
		return fmt.Errorf("prodigy: no pending resource delta %d", deltaID)
	}
	answer.Phase = phase
	answer.ReasonCode = code
	answer.Reason = reason
	return hub.answerResourceDelta(deltaID, answer)
}

func (hub *NeuronHub) applyResourceDelta(delta ResourceDelta) {
	hub.Parameters.LogicalCores = delta.LogicalCores
	hub.Parameters.MemoryMB = delta.MemoryMB
	hub.Parameters.StorageMB = delta.StorageMB
	if delta.CPUMode == ResourceDeltaCPUModeDedicated {
		hub.Parameters.LowCPU = int32(delta.LowCPU)
		hub.Parameters.HighCPU = int32(delta.HighCPU)
	}
}

func (hub *NeuronHub) AcknowledgeCredentialsRefresh() error {
	return hub.sendEmpty(ContainerTopicCredentialsRefresh)
}

func (hub *NeuronHub) AcknowledgeCredentialsRefreshPayload(payload []byte) error {
	return hub.sendFrame(ContainerTopicCredentialsRefresh, payload)
}

func (hub *NeuronHub) CredentialsRefreshAck() error {
	return hub.AcknowledgeCredentialsRefresh()
}

// AcknowledgeStatefulMemberRetired acknowledges a retirement the application
// has durably applied. Needed only when Dispatch.StatefulMemberRetired
// returned false.
func (hub *NeuronHub) AcknowledgeStatefulMemberRetired(retirement StatefulMemberRetirement) error {
	payload, err := BuildStatefulMemberRetiredAckPayload(retirement)
	if err != nil {
		return err
	}
	return hub.sendFrame(ContainerTopicStatefulMemberRetired, payload)
}

func (hub *NeuronHub) sendEmpty(topic ContainerTopic) error {
	return hub.sendFrame(topic, nil)
}

func (hub *NeuronHub) SendFrame(frame MessageFrame) error {
	if hub == nil || hub.currentFile() == nil {
		return errors.New("prodigy: hub has no owned transport")
	}
	return hub.sendFrame(frame.Topic, frame.Payload)
}

func (hub *NeuronHub) sendFrame(topic ContainerTopic, payload []byte) error {
	if hub == nil {
		return errors.New("prodigy: hub is not initialized")
	}
	hub.connection.Lock()
	defer hub.connection.Unlock()
	return hub.writeFramesLocked([]MessageFrame{{Topic: topic, Payload: payload}})
}

// writeFramesLocked writes frames to the current stream. While the Neuron is
// gone and a re-attach will follow, a frame is dropped rather than failed:
// the re-attached stream receives the latched ready and runtimeReady frames,
// and nothing else the native hub would have kept is lost.
func (hub *NeuronHub) writeFramesLocked(frames []MessageFrame) error {
	if hub.file == nil {
		return errors.New("prodigy: hub is not initialized")
	}
	for _, frame := range frames {
		encoded := BuildMessageFrame(frame.Topic, frame.Payload)
		if encoded == nil {
			return fmt.Errorf("prodigy: frame payload of %d bytes exceeds limit", len(frame.Payload))
		}
		if err := writeAll(hub.file, encoded); err != nil {
			if hub.canReattachAfter(err) {
				return nil
			}
			return err
		}
	}
	return nil
}

func LoadContainerParametersFromFD(fd int) (ContainerParameters, error) {
	data, err := readAllFromFD(fd)
	if err != nil {
		return ContainerParameters{}, err
	}
	return DecodeContainerParameters(data)
}

func LoadContainerParametersFromEnv() (ContainerParameters, error) {
	fdText := os.Getenv("PRODIGY_PARAMS_FD")
	if fdText == "" {
		return ContainerParameters{}, errors.New("prodigy: missing PRODIGY_PARAMS_FD")
	}

	fd, err := strconv.Atoi(fdText)
	if err != nil {
		return ContainerParameters{}, fmt.Errorf("prodigy: invalid PRODIGY_PARAMS_FD %q: %w", fdText, err)
	}

	// Once it has yielded valid parameters the descriptor is known to be the
	// one they came in: it holds the credential bundle's private keys, so
	// close it rather than leave it open (and inheritable) for the life of
	// the process, and unset the variable, whose number the next descriptor
	// opened may reuse. A failed load leaves both alone: the number may not
	// be the parameters' descriptor.
	params, err := LoadContainerParametersFromFD(fd)
	if err != nil {
		return ContainerParameters{}, err
	}
	_ = syscall.Close(fd)
	_ = os.Unsetenv("PRODIGY_PARAMS_FD")
	return params, nil
}

func LoadContainerParametersFromEnvOrArgs(args []string) (ContainerParameters, error) {
	if fdText := os.Getenv("PRODIGY_PARAMS_FD"); fdText != "" {
		return LoadContainerParametersFromEnv()
	}

	if len(args) > 1 {
		return DecodeContainerParameters([]byte(args[1]))
	}

	return ContainerParameters{}, errors.New("prodigy: missing startup parameters")
}

// DecodeContainerParameters accepts only compact PRDPAR04 startup parameters.
func DecodeContainerParameters(data []byte) (ContainerParameters, error) {
	decoder := newDecoder(data)
	if err := decoder.expectMagic(containerParametersMagic); err != nil {
		return ContainerParameters{}, err
	}

	var params ContainerParameters
	var err error
	if params.UUID, err = decoder.u128(); err != nil {
		return ContainerParameters{}, err
	}
	if params.MemoryMB, err = decoder.u32(); err != nil {
		return ContainerParameters{}, err
	}
	if params.StorageMB, err = decoder.u32(); err != nil {
		return ContainerParameters{}, err
	}
	if params.LogicalCores, err = decoder.u16(); err != nil {
		return ContainerParameters{}, err
	}
	cgroupCount, err := decoder.u8()
	if err != nil {
		return ContainerParameters{}, err
	}
	if cgroupCount > maxIsolatedChildCgroups {
		return ContainerParameters{}, fmt.Errorf("prodigy: %d isolated child cgroups exceeds limit %d", cgroupCount, maxIsolatedChildCgroups)
	}
	params.IsolatedChildCgroups = make([]int32, int(cgroupCount))
	for index := range params.IsolatedChildCgroups {
		if params.IsolatedChildCgroups[index], err = decoder.i32(); err != nil {
			return ContainerParameters{}, err
		}
		if params.IsolatedChildCgroups[index] < 3 {
			return ContainerParameters{}, fmt.Errorf("prodigy: invalid isolated child cgroup fd %d", params.IsolatedChildCgroups[index])
		}
	}
	if params.BackgroundChildCgroup, err = decoder.i32(); err != nil {
		return ContainerParameters{}, err
	}
	if params.BackgroundChildCgroup != -1 && params.BackgroundChildCgroup < 3 {
		return ContainerParameters{}, fmt.Errorf("prodigy: invalid background child cgroup fd %d", params.BackgroundChildCgroup)
	}
	if params.NeuronFD, err = decoder.i32(); err != nil {
		return ContainerParameters{}, err
	}
	if params.LowCPU, err = decoder.i32(); err != nil {
		return ContainerParameters{}, err
	}
	if params.HighCPU, err = decoder.i32(); err != nil {
		return ContainerParameters{}, err
	}

	if params.ApplicationName, err = decoder.applicationName(); err != nil {
		return ContainerParameters{}, err
	}
	if params.OwnRoles, err = decoder.u8(); err != nil {
		return ContainerParameters{}, err
	}
	if params.OwnRoles&^ownRolesMask != 0 {
		return ContainerParameters{}, fmt.Errorf("prodigy: invalid own roles %#x", params.OwnRoles)
	}
	if params.ShardGroup, err = decoder.u32(); err != nil {
		return ContainerParameters{}, err
	}
	if params.ShardGroups, err = decoder.u32(); err != nil {
		return ContainerParameters{}, err
	}

	ownServiceCount, err := decoder.collectionCount(wireOwnServiceBytes)
	if err != nil {
		return ContainerParameters{}, err
	}
	params.OwnServices = make([]OwnService, int(ownServiceCount))
	for index := range params.OwnServices {
		if params.OwnServices[index].Role, err = decoder.serviceRole(); err != nil {
			return ContainerParameters{}, err
		}
		if params.OwnServices[index].ShardGroup, err = decoder.u32(); err != nil {
			return ContainerParameters{}, err
		}
		if params.OwnServices[index].Port, err = decoder.u16(); err != nil {
			return ContainerParameters{}, err
		}
	}

	if params.SubscriptionPairings, err = decoder.pairingTails(); err != nil {
		return ContainerParameters{}, err
	}
	if params.AdvertisementPairings, err = decoder.pairingTails(); err != nil {
		return ContainerParameters{}, err
	}

	if params.Private6, err = decoder.ipPrefix(); err != nil {
		return ContainerParameters{}, err
	}
	if params.JustCrashed, err = decoder.boolean(); err != nil {
		return ContainerParameters{}, err
	}
	if params.DatacenterUniqueTag, err = decoder.u8(); err != nil {
		return ContainerParameters{}, err
	}

	flagCount, err := decoder.collectionCount(wireFlagMinBytes)
	if err != nil {
		return ContainerParameters{}, err
	}
	params.Flags = make([]uint64, int(flagCount))
	for index := range params.Flags {
		if params.Flags[index], err = decoder.u64(); err != nil {
			return ContainerParameters{}, err
		}
	}

	hasBundle, err := decoder.boolean()
	if err != nil {
		return ContainerParameters{}, err
	}
	if hasBundle {
		bundle, err := decodeCredentialBundleFromDecoder(decoder)
		if err != nil {
			return ContainerParameters{}, err
		}
		params.CredentialBundle = &bundle
	}

	// deployment_id is carried on the wire but not exposed to applications.
	if _, err = decoder.u64(); err != nil {
		return ContainerParameters{}, err
	}
	if params.TaskAttemptNumber, err = decoder.u32(); err != nil {
		return ContainerParameters{}, err
	}

	if !decoder.done() {
		return ContainerParameters{}, errors.New("prodigy: trailing bytes in container parameters")
	}

	return params, nil
}

func DecodeCredentialBundle(data []byte) (CredentialBundle, error) {
	decoder := newDecoder(data)
	if err := decoder.expectMagic(credentialBundleMagic); err != nil {
		return CredentialBundle{}, err
	}

	bundle, err := decodeCredentialBundleFromDecoder(decoder)
	if err != nil {
		return CredentialBundle{}, err
	}
	if !decoder.done() {
		return CredentialBundle{}, errors.New("prodigy: trailing bytes in credential bundle")
	}
	return bundle, nil
}

func DecodeCredentialDelta(data []byte) (CredentialDelta, error) {
	decoder := newDecoder(data)
	if err := decoder.expectMagic(credentialDeltaMagic); err != nil {
		return CredentialDelta{}, err
	}

	delta, err := decodeCredentialDeltaFromDecoder(decoder)
	if err != nil {
		return CredentialDelta{}, err
	}
	if !decoder.done() {
		return CredentialDelta{}, errors.New("prodigy: trailing bytes in credential delta")
	}
	return delta, nil
}

func resourceDeltaReasoned(phase ResourceDeltaPhase) bool {
	return phase == ResourceDeltaPhaseRejected || phase == ResourceDeltaPhaseDeferred
}

func resourceDeltaCPURangeValid(delta ResourceDelta) bool {
	if delta.CPUMode == ResourceDeltaCPUModeShared {
		return delta.LowCPU == 0 && delta.HighCPU == 0
	}
	return delta.LowCPU <= delta.HighCPU
}

func EncodeResourceDeltaPayload(delta ResourceDelta) ([]byte, error) {
	reasoned := resourceDeltaReasoned(delta.Phase)
	if delta.Phase > ResourceDeltaPhaseDeferred || delta.CPUMode > ResourceDeltaCPUModeShared || delta.DeltaID == 0 ||
		delta.ReasonCode > ResourceDeltaReasonBelowAllocated || len(delta.Reason) > ResourceDeltaMaxReasonBytes ||
		(!reasoned && (len(delta.Reason) > 0 || delta.ReasonCode != ResourceDeltaReasonUnspecified)) ||
		!resourceDeltaCPURangeValid(delta) {
		return nil, errors.New("prodigy: invalid resource delta")
	}

	output := make([]byte, 0, 37+len(delta.Reason))
	output = append(output, ResourceDeltaVersion, byte(delta.Phase))
	output = binary.LittleEndian.AppendUint64(output, delta.DeltaID)
	output = append(output, byte(delta.CPUMode))
	output = binary.LittleEndian.AppendUint16(output, delta.LogicalCores)
	output = binary.LittleEndian.AppendUint32(output, delta.CPUMillis)
	output = binary.LittleEndian.AppendUint32(output, delta.MemoryMB)
	output = binary.LittleEndian.AppendUint32(output, delta.StorageMB)
	output = binary.LittleEndian.AppendUint16(output, delta.LowCPU)
	output = binary.LittleEndian.AppendUint16(output, delta.HighCPU)
	output = append(output, boolByte(delta.IsDownscale))
	output = binary.LittleEndian.AppendUint32(output, delta.GraceSeconds)
	output = append(output, byte(delta.ReasonCode))
	output = binary.LittleEndian.AppendUint16(output, uint16(len(delta.Reason)))
	output = append(output, delta.Reason...)
	return output, nil
}

func DecodeResourceDeltaPayload(payload []byte) (ResourceDelta, error) {
	decoder := newDecoder(payload)
	var delta ResourceDelta
	invalid := errors.New("prodigy: invalid resource delta")
	version, err := decoder.u8()
	if err != nil {
		return ResourceDelta{}, err
	}
	if version != ResourceDeltaVersion {
		return ResourceDelta{}, fmt.Errorf("prodigy: unsupported resource delta version %d", version)
	}
	phase, err := decoder.u8()
	if err != nil {
		return ResourceDelta{}, err
	}
	if delta.DeltaID, err = decoder.u64(); err != nil {
		return ResourceDelta{}, err
	}
	cpuMode, err := decoder.u8()
	if err != nil {
		return ResourceDelta{}, err
	}
	if phase > uint8(ResourceDeltaPhaseDeferred) || delta.DeltaID == 0 || cpuMode > uint8(ResourceDeltaCPUModeShared) {
		return ResourceDelta{}, invalid
	}
	delta.Phase = ResourceDeltaPhase(phase)
	delta.CPUMode = ResourceDeltaCPUMode(cpuMode)
	if delta.LogicalCores, err = decoder.u16(); err != nil {
		return ResourceDelta{}, err
	}
	if delta.CPUMillis, err = decoder.u32(); err != nil {
		return ResourceDelta{}, err
	}
	if delta.MemoryMB, err = decoder.u32(); err != nil {
		return ResourceDelta{}, err
	}
	if delta.StorageMB, err = decoder.u32(); err != nil {
		return ResourceDelta{}, err
	}
	if delta.LowCPU, err = decoder.u16(); err != nil {
		return ResourceDelta{}, err
	}
	if delta.HighCPU, err = decoder.u16(); err != nil {
		return ResourceDelta{}, err
	}
	if delta.IsDownscale, err = decoder.boolean(); err != nil {
		return ResourceDelta{}, err
	}
	if delta.GraceSeconds, err = decoder.u32(); err != nil {
		return ResourceDelta{}, err
	}
	reasonCode, err := decoder.u8()
	if err != nil {
		return ResourceDelta{}, err
	}
	reasonBytes, err := decoder.u16()
	if err != nil {
		return ResourceDelta{}, err
	}
	if reasonCode > uint8(ResourceDeltaReasonBelowAllocated) || reasonBytes > ResourceDeltaMaxReasonBytes {
		return ResourceDelta{}, invalid
	}
	delta.ReasonCode = ResourceDeltaReasonCode(reasonCode)
	reason, err := decoder.bytes(int(reasonBytes))
	if err != nil {
		return ResourceDelta{}, err
	}
	if !utf8.Valid(reason) {
		return ResourceDelta{}, errors.New("prodigy: resource delta reason is not valid UTF-8")
	}
	delta.Reason = string(reason)
	if !decoder.done() {
		return ResourceDelta{}, errors.New("prodigy: trailing bytes in resource delta")
	}
	if (!resourceDeltaReasoned(delta.Phase) && (reasonBytes > 0 || reasonCode != 0)) || !resourceDeltaCPURangeValid(delta) {
		return ResourceDelta{}, invalid
	}
	return delta, nil
}

func EncodeResizeAdoptionDeclaration(declaration ResizeAdoptionDeclaration) ([]byte, error) {
	timeout := uint16(ResizeAdoptionDefaultTimeoutSeconds)
	if declaration.AcknowledgesResize {
		if declaration.AdoptionTimeoutSeconds == 0 || declaration.AdoptionTimeoutSeconds > ResizeAdoptionMaxTimeoutSeconds {
			return nil, fmt.Errorf("prodigy: resize adoption timeout %d outside 1..%d seconds", declaration.AdoptionTimeoutSeconds, ResizeAdoptionMaxTimeoutSeconds)
		}
		timeout = declaration.AdoptionTimeoutSeconds
	}
	output := []byte{ResizeAdoptionDeclarationVersion, boolByte(declaration.AcknowledgesResize)}
	return binary.LittleEndian.AppendUint16(output, timeout), nil
}

func DecodeResizeAdoptionDeclaration(payload []byte) (ResizeAdoptionDeclaration, error) {
	decoder := newDecoder(payload)
	version, err := decoder.u8()
	if err != nil {
		return ResizeAdoptionDeclaration{}, err
	}
	if version != ResizeAdoptionDeclarationVersion {
		return ResizeAdoptionDeclaration{}, fmt.Errorf("prodigy: unsupported resize adoption declaration version %d", version)
	}
	acknowledges, err := decoder.boolean()
	if err != nil {
		return ResizeAdoptionDeclaration{}, err
	}
	timeout, err := decoder.u16()
	if err != nil {
		return ResizeAdoptionDeclaration{}, err
	}
	if !decoder.done() {
		return ResizeAdoptionDeclaration{}, errors.New("prodigy: trailing bytes in resize adoption declaration")
	}
	if !acknowledges {
		return ResizeAdoptionDeclaration{AcknowledgesResize: false, AdoptionTimeoutSeconds: ResizeAdoptionDefaultTimeoutSeconds}, nil
	}
	if timeout == 0 || timeout > ResizeAdoptionMaxTimeoutSeconds {
		return ResizeAdoptionDeclaration{}, fmt.Errorf("prodigy: resize adoption timeout %d out of range", timeout)
	}
	return ResizeAdoptionDeclaration{AcknowledgesResize: true, AdoptionTimeoutSeconds: timeout}, nil
}

func boolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}

const (
	statefulMemberRetirementVersion     = 2
	statefulMemberRetirementAckVersion  = 1
	statefulMemberRetirementNoticeBytes = 1 + 8 + 16 + 16 + 4 + 16 + 16
	statefulMemberRetirementAckBytes    = 1 + 8 + 16
)

// DecodeStatefulMemberRetirementPayload decodes exactly 77 bytes: version(1)
// = 2, sequence(8) containerUUID(16) address(16) shardGroup(4)
// replacementContainerUUID(16) replacementAddress(16).
func DecodeStatefulMemberRetirementPayload(payload []byte) (StatefulMemberRetirement, error) {
	if len(payload) != statefulMemberRetirementNoticeBytes {
		return StatefulMemberRetirement{}, fmt.Errorf("prodigy: stateful member retirement payload length %d", len(payload))
	}
	if payload[0] != statefulMemberRetirementVersion {
		return StatefulMemberRetirement{}, fmt.Errorf("prodigy: unsupported stateful member retirement version %d", payload[0])
	}

	retirement := StatefulMemberRetirement{
		Sequence:   binary.LittleEndian.Uint64(payload[1:9]),
		ShardGroup: binary.LittleEndian.Uint32(payload[41:45]),
	}
	copy(retirement.ContainerUUID[:], payload[9:25])
	copy(retirement.Address[:], payload[25:41])
	copy(retirement.ReplacementContainerUUID[:], payload[45:61])
	copy(retirement.ReplacementAddress[:], payload[61:77])

	var zero U128
	if retirement.Sequence == 0 ||
		retirement.Sequence == ^uint64(0) ||
		retirement.ContainerUUID == zero ||
		retirement.ReplacementContainerUUID == retirement.ContainerUUID ||
		(retirement.ReplacementContainerUUID == zero && retirement.ReplacementAddress != zero) {
		return StatefulMemberRetirement{}, errors.New("prodigy: invalid stateful member retirement")
	}

	return retirement, nil
}

// BuildStatefulMemberRetiredAckPayload builds version(1) = 1, sequence(8)
// retiredContainerUUID(16).
func BuildStatefulMemberRetiredAckPayload(retirement StatefulMemberRetirement) ([]byte, error) {
	var zero U128
	if retirement.Sequence == 0 || retirement.Sequence == ^uint64(0) || retirement.ContainerUUID == zero {
		return nil, errors.New("prodigy: invalid stateful member retirement acknowledgement")
	}

	payload := make([]byte, statefulMemberRetirementAckBytes)
	payload[0] = statefulMemberRetirementAckVersion
	binary.LittleEndian.PutUint64(payload[1:9], retirement.Sequence)
	copy(payload[9:], retirement.ContainerUUID[:])
	return payload, nil
}

func BuildStatefulMemberRetiredAckFrame(retirement StatefulMemberRetirement) ([]byte, error) {
	payload, err := BuildStatefulMemberRetiredAckPayload(retirement)
	if err != nil {
		return nil, err
	}
	return BuildMessageFrame(ContainerTopicStatefulMemberRetired, payload), nil
}

// BuildCredentialFailingPayload builds version(1) kind(1) generation(8)
// nameLength(2) name reasonLength(2) reason. The reason is cut to 128 bytes.
func BuildCredentialFailingPayload(kind CredentialKind, name string, generation uint64, reason string) ([]byte, error) {
	if kind < CredentialKindAPI || kind > CredentialKindTLSResumption || generation == 0 ||
		len(name) == 0 || len(name) > credentialFailureMaxNameBytes {
		return nil, errors.New("prodigy: invalid credential failure")
	}
	if len(reason) > CredentialFailureMaxReasonBytes {
		reason = reason[:CredentialFailureMaxReasonBytes]
	}

	payload := []byte{credentialFailureVersion, byte(kind)}
	payload = binary.LittleEndian.AppendUint64(payload, generation)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(len(name)))
	payload = append(payload, name...)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(len(reason)))
	return append(payload, reason...), nil
}

func BuildCredentialFailingFrame(kind CredentialKind, name string, generation uint64, reason string) ([]byte, error) {
	payload, err := BuildCredentialFailingPayload(kind, name, generation, reason)
	if err != nil {
		return nil, err
	}
	return BuildMessageFrame(ContainerTopicCredentialFailing, payload), nil
}

// BuildPairingHandoverConfirmPayload builds the 16 bytes of the retiring
// pairing's secret.
func BuildPairingHandoverConfirmPayload(retiring U128) ([]byte, error) {
	if retiring == (U128{}) {
		return nil, errors.New("prodigy: a pairing handover confirmation needs a nonzero secret")
	}
	return cloneBytes(retiring[:]), nil
}

func BuildPairingHandoverConfirmFrame(retiring U128) ([]byte, error) {
	payload, err := BuildPairingHandoverConfirmPayload(retiring)
	if err != nil {
		return nil, err
	}
	return BuildMessageFrame(ContainerTopicPairingHandover, payload), nil
}

// BuildCousinProgressPayload builds version u8 (1), from_tag u8, to_tag u8,
// state u8, bytes_behind u64, oldest_waiting_ms u64.
func BuildCousinProgressPayload(progress CousinProgress) ([]byte, error) {
	if progress.FromTag == 0 || progress.ToTag == 0 || progress.FromTag == progress.ToTag ||
		progress.State < CousinStreamWaiting || progress.State > CousinStreamBehind {
		return nil, errors.New("prodigy: cousin progress needs two different nonzero tags and a valid state")
	}
	payload := make([]byte, CousinProgressBytes)
	payload[0] = CousinProgressVersion
	payload[1] = progress.FromTag
	payload[2] = progress.ToTag
	payload[3] = uint8(progress.State)
	binary.LittleEndian.PutUint64(payload[4:12], progress.BytesBehind)
	binary.LittleEndian.PutUint64(payload[12:20], progress.OldestWaitingMs)
	return payload, nil
}

func BuildCousinProgressFrame(progress CousinProgress) ([]byte, error) {
	payload, err := BuildCousinProgressPayload(progress)
	if err != nil {
		return nil, err
	}
	return BuildMessageFrame(ContainerTopicCousinProgress, payload), nil
}

// DecodePairingPayload is strict: version 2, activate 0 or 1, a role of 1-5,
// reserved 0, a valid peer name of 1-96 bytes, and no byte beyond the name.
func DecodePairingPayload(payload []byte) (Pairing, error) {
	decoder := newDecoder(payload)
	version, err := decoder.u8()
	if err != nil {
		return Pairing{}, err
	}
	if version != PairingFrameVersion {
		return Pairing{}, fmt.Errorf("prodigy: unsupported pairing version %d", version)
	}
	activate, err := decoder.boolean()
	if err != nil {
		return Pairing{}, err
	}
	pairing, err := decoder.pairingTail()
	if err != nil {
		return Pairing{}, err
	}
	if !decoder.done() {
		return Pairing{}, errors.New("prodigy: trailing bytes in pairing")
	}
	pairing.Activate = activate
	return pairing, nil
}

// EncodePairingPayload encodes the pairing frame body (topics 4 and 5).
func EncodePairingPayload(pairing Pairing) ([]byte, error) {
	if !pairing.Role.Valid() {
		return nil, fmt.Errorf("prodigy: invalid service role %d", pairing.Role)
	}
	if !ApplicationNameValid([]byte(pairing.PeerApplicationName)) {
		return nil, errors.New("prodigy: invalid peer application name")
	}
	payload := make([]byte, PairingFrameFixedBytes+len(pairing.PeerApplicationName))
	payload[0] = PairingFrameVersion
	if pairing.Activate {
		payload[1] = 1
	}
	payload[2] = byte(pairing.Role)
	binary.LittleEndian.PutUint32(payload[4:8], pairing.ServiceShardGroup)
	binary.LittleEndian.PutUint32(payload[8:12], pairing.PeerShardGroup)
	binary.LittleEndian.PutUint16(payload[12:14], pairing.Port)
	copy(payload[14:30], pairing.Secret[:])
	copy(payload[30:46], pairing.Address[:])
	payload[46] = byte(len(pairing.PeerApplicationName))
	copy(payload[47:], pairing.PeerApplicationName)
	return payload, nil
}

func decodeCredentialBundleFromDecoder(decoder *byteDecoder) (CredentialBundle, error) {
	tlsCount, err := decoder.collectionCount(wireTLSIdentityMinBytes)
	if err != nil {
		return CredentialBundle{}, err
	}
	bundle := CredentialBundle{
		TLSIdentities:  make([]TlsIdentity, int(tlsCount)),
		APICredentials: nil,
	}
	for index := range bundle.TLSIdentities {
		if bundle.TLSIdentities[index], err = decoder.tlsIdentity(); err != nil {
			return CredentialBundle{}, err
		}
	}

	apiCount, err := decoder.collectionCount(wireAPICredentialMinBytes)
	if err != nil {
		return CredentialBundle{}, err
	}
	bundle.APICredentials = make([]ApiCredential, int(apiCount))
	for index := range bundle.APICredentials {
		if bundle.APICredentials[index], err = decoder.apiCredential(); err != nil {
			return CredentialBundle{}, err
		}
	}

	if bundle.BundleGeneration, err = decoder.u64(); err != nil {
		return CredentialBundle{}, err
	}
	if bundle.TLSResumptionSnapshots, err = decoder.tlsResumptionSnapshots(); err != nil {
		return CredentialBundle{}, err
	}

	return bundle, nil
}

func decodeCredentialDeltaFromDecoder(decoder *byteDecoder) (CredentialDelta, error) {
	var delta CredentialDelta
	var err error
	if delta.BundleGeneration, err = decoder.u64(); err != nil {
		return CredentialDelta{}, err
	}

	updatedTLSCount, err := decoder.collectionCount(wireTLSIdentityMinBytes)
	if err != nil {
		return CredentialDelta{}, err
	}
	delta.UpdatedTLS = make([]TlsIdentity, int(updatedTLSCount))
	for index := range delta.UpdatedTLS {
		if delta.UpdatedTLS[index], err = decoder.tlsIdentity(); err != nil {
			return CredentialDelta{}, err
		}
	}

	if delta.RemovedTLSNames, err = decoder.stringArray(); err != nil {
		return CredentialDelta{}, err
	}

	updatedAPICount, err := decoder.collectionCount(wireAPICredentialMinBytes)
	if err != nil {
		return CredentialDelta{}, err
	}
	delta.UpdatedAPI = make([]ApiCredential, int(updatedAPICount))
	for index := range delta.UpdatedAPI {
		if delta.UpdatedAPI[index], err = decoder.apiCredential(); err != nil {
			return CredentialDelta{}, err
		}
	}

	if delta.RemovedAPINames, err = decoder.stringArray(); err != nil {
		return CredentialDelta{}, err
	}
	if delta.Reason, err = decoder.string(); err != nil {
		return CredentialDelta{}, err
	}
	if delta.UpdatedResumptionSnapshots, err = decoder.tlsResumptionSnapshots(); err != nil {
		return CredentialDelta{}, err
	}
	if delta.RemovedResumptionWormholeNames, err = decoder.stringArray(); err != nil {
		return CredentialDelta{}, err
	}
	return delta, nil
}

// BuildMessageFrame returns nil when the frame would exceed MaxMessageFrameBytes.
func BuildMessageFrame(topic ContainerTopic, payload []byte) []byte {
	if len(payload) > MaxMessageFrameBytes-frameHeaderSize {
		return nil
	}
	total := frameHeaderSize + len(payload)
	padding := (frameAlignment - (total % frameAlignment)) % frameAlignment
	frame := make([]byte, total+padding)

	binary.LittleEndian.PutUint32(frame[0:4], uint32(len(frame)))
	binary.LittleEndian.PutUint16(frame[4:6], uint16(topic))
	frame[6] = byte(padding)
	frame[7] = frameHeaderSize
	copy(frame[8:], payload)
	return frame
}

// BuildReadyFrame builds a ready frame carrying the declaration. A container
// that does not answer resizes passes the zero declaration.
func BuildReadyFrame(declaration ResizeAdoptionDeclaration) ([]byte, error) {
	payload, err := EncodeResizeAdoptionDeclaration(declaration)
	if err != nil {
		return nil, err
	}
	return BuildMessageFrame(ContainerTopicHealthy, payload), nil
}

func BuildRuntimeReadyFrame() []byte {
	return BuildMessageFrame(ContainerTopicRuntimeReady, nil)
}

// MaxMetricPairsPerFrame is the most the Neuron takes in one statistics frame;
// it closes the stream on a larger one.
const MaxMetricPairsPerFrame = 1024

// BuildStatisticsFrame builds one frame and does not split it.
func BuildStatisticsFrame(metrics []MetricPair) []byte {
	return BuildMessageFrame(ContainerTopicStatistics, encodeMetricPairs(metrics))
}

func BuildResourceDeltaFrame(delta ResourceDelta) ([]byte, error) {
	payload, err := EncodeResourceDeltaPayload(delta)
	if err != nil {
		return nil, err
	}
	return BuildMessageFrame(ContainerTopicResourceDelta, payload), nil
}

func BuildCredentialsRefreshAckFrame() []byte {
	return BuildMessageFrame(ContainerTopicCredentialsRefresh, nil)
}

func BuildCredentialsRefreshAckPayloadFrame(payload []byte) []byte {
	return BuildMessageFrame(ContainerTopicCredentialsRefresh, payload)
}

func validateMessageFrameSize(size uint32) error {
	if size < frameHeaderSize {
		return fmt.Errorf("prodigy: invalid frame size %d", size)
	}
	if size > MaxMessageFrameBytes {
		return fmt.Errorf("prodigy: frame size %d exceeds limit %d", size, MaxMessageFrameBytes)
	}
	if size%frameAlignment != 0 {
		return fmt.Errorf("prodigy: frame size %d is not %d-byte aligned", size, frameAlignment)
	}
	return nil
}

func ParseMessageFrame(data []byte) (MessageFrame, error) {
	if len(data) < frameHeaderSize {
		return MessageFrame{}, io.ErrUnexpectedEOF
	}

	size := binary.LittleEndian.Uint32(data[0:4])
	topic := binary.LittleEndian.Uint16(data[4:6])
	padding := int(data[6])
	headerSize := int(data[7])

	if headerSize != frameHeaderSize {
		return MessageFrame{}, fmt.Errorf("prodigy: unexpected header size %d", headerSize)
	}
	if err := validateMessageFrameSize(size); err != nil {
		return MessageFrame{}, err
	}
	if int(size) != len(data) {
		return MessageFrame{}, fmt.Errorf("prodigy: frame size %d does not match buffer length %d", size, len(data))
	}

	bodyLength := int(size) - frameHeaderSize
	if padding > bodyLength {
		return MessageFrame{}, fmt.Errorf("prodigy: invalid frame padding %d for body %d", padding, bodyLength)
	}

	payloadLength := bodyLength - padding
	payload := make([]byte, payloadLength)
	copy(payload, data[frameHeaderSize:frameHeaderSize+payloadLength])

	return MessageFrame{
		Topic:   ContainerTopic(topic),
		Payload: payload,
	}, nil
}

func (decoder *FrameDecoder) Feed(data []byte) ([]MessageFrame, error) {
	decoder.buffer = append(decoder.buffer, data...)
	frames := make([]MessageFrame, 0)
	for {
		frame, consumed, err := tryExtractFrame(decoder.buffer)
		if err != nil {
			return nil, err
		}
		if consumed == 0 {
			return frames, nil
		}
		frames = append(frames, frame)
		decoder.buffer = decoder.buffer[consumed:]
	}
}

func ReadMessageFrame(reader io.Reader) (MessageFrame, error) {
	header := make([]byte, frameHeaderSize)
	if _, err := io.ReadFull(reader, header); err != nil {
		return MessageFrame{}, err
	}

	size := binary.LittleEndian.Uint32(header[0:4])
	padding := int(header[6])
	headerSize := int(header[7])

	if headerSize != frameHeaderSize {
		return MessageFrame{}, fmt.Errorf("prodigy: unexpected header size %d", headerSize)
	}
	if err := validateMessageFrameSize(size); err != nil {
		return MessageFrame{}, err
	}

	bodyLength := int(size) - frameHeaderSize
	if padding > bodyLength {
		return MessageFrame{}, fmt.Errorf("prodigy: invalid frame padding %d for body %d", padding, bodyLength)
	}

	body := make([]byte, bodyLength)
	if _, err := io.ReadFull(reader, body); err != nil {
		return MessageFrame{}, err
	}

	frameData := make([]byte, frameHeaderSize+len(body))
	copy(frameData[:frameHeaderSize], header)
	copy(frameData[frameHeaderSize:], body)
	return ParseMessageFrame(frameData)
}

func encodeMetricPairs(metrics []MetricPair) []byte {
	payload := make([]byte, len(metrics)*16)
	offset := 0
	for _, metric := range metrics {
		binary.LittleEndian.PutUint64(payload[offset:offset+8], metric.Key)
		binary.LittleEndian.PutUint64(payload[offset+8:offset+16], metric.Value)
		offset += 16
	}

	return payload
}

func tryExtractFrame(data []byte) (MessageFrame, int, error) {
	if len(data) < frameHeaderSize {
		return MessageFrame{}, 0, nil
	}

	size := binary.LittleEndian.Uint32(data[0:4])
	headerSize := int(data[7])
	if headerSize != frameHeaderSize {
		return MessageFrame{}, 0, fmt.Errorf("prodigy: unexpected header size %d", headerSize)
	}
	if err := validateMessageFrameSize(size); err != nil {
		return MessageFrame{}, 0, err
	}
	if int(size) > len(data) {
		return MessageFrame{}, 0, nil
	}

	frame, err := ParseMessageFrame(data[:size])
	if err != nil {
		return MessageFrame{}, 0, err
	}
	return frame, int(size), nil
}

func readAllFromFD(fd int) ([]byte, error) {
	if fd < 0 {
		return nil, fmt.Errorf("prodigy: invalid fd %d", fd)
	}

	duplicateFD, err := syscall.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("prodigy: dup fd %d: %w", fd, err)
	}

	file := os.NewFile(uintptr(duplicateFD), "prodigy-params")
	if file == nil {
		_ = syscall.Close(duplicateFD)
		return nil, fmt.Errorf("prodigy: failed to open fd %d", fd)
	}
	defer file.Close()

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("prodigy: seek fd %d: %w", fd, err)
	}

	data, err := io.ReadAll(io.LimitReader(file, MaxMessageFrameBytes+1))
	if err != nil {
		return nil, fmt.Errorf("prodigy: read fd %d: %w", fd, err)
	}
	if len(data) > MaxMessageFrameBytes {
		return nil, fmt.Errorf("prodigy: bootstrap payload on fd %d exceeds limit %d", fd, MaxMessageFrameBytes)
	}
	return data, nil
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		count, err := writer.Write(data)
		if err != nil {
			return err
		}
		if count == 0 {
			return io.ErrShortWrite
		}
		data = data[count:]
	}
	return nil
}

func cloneBytes(input []byte) []byte {
	if len(input) == 0 {
		return nil
	}
	output := make([]byte, len(input))
	copy(output, input)
	return output
}

type byteDecoder struct {
	data []byte
	pos  int
}

func newDecoder(data []byte) *byteDecoder {
	return &byteDecoder{data: data}
}

func (decoder *byteDecoder) done() bool {
	return decoder.pos == len(decoder.data)
}

func (decoder *byteDecoder) expectMagic(expected [8]byte) error {
	bytes, err := decoder.bytes(len(expected))
	if err != nil {
		return err
	}
	if string(bytes) != string(expected[:]) {
		return fmt.Errorf("prodigy: magic mismatch %q", string(bytes))
	}
	return nil
}

func (decoder *byteDecoder) bytes(count int) ([]byte, error) {
	if count < 0 || decoder.pos+count > len(decoder.data) {
		return nil, io.ErrUnexpectedEOF
	}
	start := decoder.pos
	decoder.pos += count
	return decoder.data[start:decoder.pos], nil
}

func (decoder *byteDecoder) u8() (uint8, error) {
	bytes, err := decoder.bytes(1)
	if err != nil {
		return 0, err
	}
	return bytes[0], nil
}

func (decoder *byteDecoder) boolean() (bool, error) {
	value, err := decoder.u8()
	if err != nil {
		return false, err
	}
	switch value {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("prodigy: invalid bool value %d", value)
	}
}

func (decoder *byteDecoder) u16() (uint16, error) {
	bytes, err := decoder.bytes(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(bytes), nil
}

func (decoder *byteDecoder) u32() (uint32, error) {
	bytes, err := decoder.bytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(bytes), nil
}

func (decoder *byteDecoder) collectionCount(minElementBytes int) (uint32, error) {
	count, err := decoder.u32()
	if err != nil {
		return 0, err
	}
	if count > MaxWireCollectionElements {
		return 0, fmt.Errorf("prodigy: collection count %d exceeds limit %d", count, MaxWireCollectionElements)
	}
	if int(count) > (len(decoder.data)-decoder.pos)/minElementBytes {
		return 0, fmt.Errorf("prodigy: collection count %d exceeds remaining payload", count)
	}
	return count, nil
}

func (decoder *byteDecoder) i32() (int32, error) {
	value, err := decoder.u32()
	return int32(value), err
}

func (decoder *byteDecoder) u64() (uint64, error) {
	bytes, err := decoder.bytes(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(bytes), nil
}

func (decoder *byteDecoder) i64() (int64, error) {
	value, err := decoder.u64()
	return int64(value), err
}

func (decoder *byteDecoder) u128() (U128, error) {
	bytes, err := decoder.bytes(16)
	if err != nil {
		return U128{}, err
	}
	var value U128
	copy(value[:], bytes)
	return value, nil
}

func (decoder *byteDecoder) sizedBytes() ([]byte, error) {
	length, err := decoder.u32()
	if err != nil {
		return nil, err
	}
	return decoder.bytes(int(length))
}

// Wire strings are UTF-8. Invalid bytes are a malformed payload, rejected
// like any other defect, so a corrupted key PEM or credential never reaches
// the application as if it were genuine.
func (decoder *byteDecoder) string() (string, error) {
	bytes, err := decoder.sizedBytes()
	if err != nil {
		return "", err
	}
	if !utf8.Valid(bytes) {
		return "", errors.New("prodigy: wire string is not valid UTF-8")
	}
	return string(bytes), nil
}

func (decoder *byteDecoder) stringArray() ([]string, error) {
	count, err := decoder.collectionCount(wireStringMinBytes)
	if err != nil {
		return nil, err
	}
	values := make([]string, int(count))
	for index := range values {
		if values[index], err = decoder.string(); err != nil {
			return nil, err
		}
	}
	return values, nil
}

func (decoder *byteDecoder) serviceRole() (ServiceRole, error) {
	value, err := decoder.u8()
	if err != nil {
		return 0, err
	}
	role := ServiceRole(value)
	if !role.Valid() {
		return 0, fmt.Errorf("prodigy: invalid service role %d", value)
	}
	return role, nil
}

func (decoder *byteDecoder) applicationName() (string, error) {
	length, err := decoder.u8()
	if err != nil {
		return "", err
	}
	name, err := decoder.bytes(int(length))
	if err != nil {
		return "", err
	}
	if !ApplicationNameValid(name) {
		return "", errors.New("prodigy: invalid application name")
	}
	return string(name), nil
}

// pairingTail decodes the pairing body from role onward, as the startup arrays
// carry it; Activate is implied true.
func (decoder *byteDecoder) pairingTail() (Pairing, error) {
	pairing := Pairing{Activate: true}
	var err error
	if pairing.Role, err = decoder.serviceRole(); err != nil {
		return Pairing{}, err
	}
	reserved, err := decoder.u8()
	if err != nil {
		return Pairing{}, err
	}
	if reserved != 0 {
		return Pairing{}, errors.New("prodigy: pairing reserved byte must be zero")
	}
	if pairing.ServiceShardGroup, err = decoder.u32(); err != nil {
		return Pairing{}, err
	}
	if pairing.PeerShardGroup, err = decoder.u32(); err != nil {
		return Pairing{}, err
	}
	if pairing.Port, err = decoder.u16(); err != nil {
		return Pairing{}, err
	}
	if pairing.Secret, err = decoder.u128(); err != nil {
		return Pairing{}, err
	}
	if pairing.Address, err = decoder.u128(); err != nil {
		return Pairing{}, err
	}
	if pairing.PeerApplicationName, err = decoder.applicationName(); err != nil {
		return Pairing{}, err
	}
	return pairing, nil
}

func (decoder *byteDecoder) pairingTails() ([]Pairing, error) {
	count, err := decoder.collectionCount(wirePairingTailMinBytes)
	if err != nil {
		return nil, err
	}
	pairings := make([]Pairing, int(count))
	for index := range pairings {
		if pairings[index], err = decoder.pairingTail(); err != nil {
			return nil, err
		}
	}
	return pairings, nil
}

func (decoder *byteDecoder) skipStringArray() error {
	count, err := decoder.collectionCount(wireStringMinBytes)
	if err != nil {
		return err
	}
	for index := uint32(0); index < count; index += 1 {
		if _, err = decoder.string(); err != nil {
			return err
		}
	}
	return nil
}

func (decoder *byteDecoder) tlsResumptionKeyEpoch() (TlsResumptionKeyEpoch, error) {
	var epoch TlsResumptionKeyEpoch
	var err error
	if epoch.Generation, err = decoder.u64(); err != nil {
		return epoch, err
	}
	if epoch.Role, err = decoder.u8(); err != nil {
		return epoch, err
	}
	if epoch.Role > 1 {
		return epoch, errors.New("prodigy: invalid tls resumption key role")
	}
	keyID, err := decoder.bytes(16)
	if err != nil {
		return epoch, err
	}
	copy(epoch.KeyID[:], keyID)
	secret, err := decoder.bytes(32)
	if err != nil {
		return epoch, err
	}
	copy(epoch.MasterSecret[:], secret)
	if epoch.IssueUntilMs, err = decoder.i64(); err != nil {
		return epoch, err
	}
	epoch.AcceptUntilMs, err = decoder.i64()
	return epoch, err
}

func (decoder *byteDecoder) tlsResumptionSnapshots() ([]TlsResumptionSnapshot, error) {
	count, err := decoder.collectionCount(wireTLSResumptionSnapshotMinBytes)
	if err != nil {
		return nil, err
	}
	snapshots := make([]TlsResumptionSnapshot, int(count))
	for snapshotIndex := uint32(0); snapshotIndex < count; snapshotIndex += 1 {
		snapshot := &snapshots[snapshotIndex]
		if snapshot.Generation, err = decoder.u64(); err != nil {
			return nil, err
		}
		if snapshot.WormholeName, err = decoder.string(); err != nil {
			return nil, err
		}
		keyCount, err := decoder.collectionCount(wireTLSResumptionKeyEpochMinBytes)
		if err != nil {
			return nil, err
		}
		snapshot.KeyRing = make([]TlsResumptionKeyEpoch, int(keyCount))
		for keyIndex := uint32(0); keyIndex < keyCount; keyIndex += 1 {
			if snapshot.KeyRing[keyIndex], err = decoder.tlsResumptionKeyEpoch(); err != nil {
				return nil, err
			}
		}
	}
	return snapshots, nil
}

func (decoder *byteDecoder) ipAddress() (IPAddress, error) {
	raw, err := decoder.bytes(16)
	if err != nil {
		return IPAddress{}, err
	}
	isIPv6, err := decoder.boolean()
	if err != nil {
		return IPAddress{}, err
	}

	var address IPAddress
	copy(address.Address[:], raw)
	address.IsIPv6 = isIPv6
	return address, nil
}

func (decoder *byteDecoder) ipPrefix() (IPPrefix, error) {
	address, err := decoder.ipAddress()
	if err != nil {
		return IPPrefix{}, err
	}
	cidr, err := decoder.u8()
	if err != nil {
		return IPPrefix{}, err
	}

	var prefix IPPrefix
	prefix.Address = address.Address
	prefix.CIDR = cidr
	prefix.IsIPv6 = address.IsIPv6
	return prefix, nil
}

func (decoder *byteDecoder) ipAddressArray() ([]IPAddress, error) {
	count, err := decoder.collectionCount(wireIPAddressMinBytes)
	if err != nil {
		return nil, err
	}
	values := make([]IPAddress, int(count))
	for index := range values {
		if values[index], err = decoder.ipAddress(); err != nil {
			return nil, err
		}
	}
	return values, nil
}

func (decoder *byteDecoder) tlsIdentity() (TlsIdentity, error) {
	var identity TlsIdentity
	var err error
	if identity.Name, err = decoder.string(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.Generation, err = decoder.u64(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.NotBeforeMs, err = decoder.i64(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.NotAfterMs, err = decoder.i64(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.CertPEM, err = decoder.string(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.KeyPEM, err = decoder.string(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.ChainPEM, err = decoder.string(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.DNSSANs, err = decoder.stringArray(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.IPSANs, err = decoder.ipAddressArray(); err != nil {
		return TlsIdentity{}, err
	}
	if identity.Tags, err = decoder.stringArray(); err != nil {
		return TlsIdentity{}, err
	}
	return identity, nil
}

func (decoder *byteDecoder) apiCredential() (ApiCredential, error) {
	var credential ApiCredential
	var err error
	if credential.Name, err = decoder.string(); err != nil {
		return ApiCredential{}, err
	}
	if credential.Provider, err = decoder.string(); err != nil {
		return ApiCredential{}, err
	}
	if credential.Generation, err = decoder.u64(); err != nil {
		return ApiCredential{}, err
	}
	if credential.ExpiresAtMs, err = decoder.i64(); err != nil {
		return ApiCredential{}, err
	}
	if credential.ActiveFromMs, err = decoder.i64(); err != nil {
		return ApiCredential{}, err
	}
	if credential.SunsetAtMs, err = decoder.i64(); err != nil {
		return ApiCredential{}, err
	}
	if credential.Material, err = decoder.string(); err != nil {
		return ApiCredential{}, err
	}

	metadataCount, err := decoder.collectionCount(wireStringPairMinBytes)
	if err != nil {
		return ApiCredential{}, err
	}
	credential.Metadata = make(map[string]string, int(metadataCount))
	for index := uint32(0); index < metadataCount; index += 1 {
		key, err := decoder.string()
		if err != nil {
			return ApiCredential{}, err
		}
		value, err := decoder.string()
		if err != nil {
			return ApiCredential{}, err
		}
		credential.Metadata[key] = value
	}

	return credential, nil
}
