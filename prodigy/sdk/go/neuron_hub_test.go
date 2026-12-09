// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

package neuronhub

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func fixtureBytes(t *testing.T, name string) []byte {
	t.Helper()

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("prodigy: failed to locate test file")
	}

	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "fixtures", name))
	if err != nil {
		t.Fatalf("prodigy: read fixture %s: %v", name, err)
	}

	return data
}

func TestFixtureCredentialBundleDecode(t *testing.T) {
	bundle, err := DecodeCredentialBundle(fixtureBytes(t, "startup.credential_bundle.full.bin"))
	if err != nil {
		t.Fatalf("DecodeCredentialBundle: %v", err)
	}

	if bundle.BundleGeneration != 101 {
		t.Fatalf("bundle generation = %d, want 101", bundle.BundleGeneration)
	}
	if len(bundle.TLSIdentities) != 1 || bundle.TLSIdentities[0].Name != "demo-cert" {
		t.Fatalf("unexpected tls identities: %#v", bundle.TLSIdentities)
	}
	if len(bundle.APICredentials) != 1 || bundle.APICredentials[0].Metadata["scope"] != "demo" {
		t.Fatalf("unexpected api credentials: %#v", bundle.APICredentials)
	}
	if len(bundle.TLSResumptionSnapshots) != 1 ||
		bundle.TLSResumptionSnapshots[0].Generation != 103 ||
		bundle.TLSResumptionSnapshots[0].WormholeName != "public-api-quic" ||
		len(bundle.TLSResumptionSnapshots[0].KeyRing) != 1 {
		t.Fatalf("unexpected tls resumption snapshots: %#v", bundle.TLSResumptionSnapshots)
	}
}

func TestFixtureCredentialDeltaDecode(t *testing.T) {
	delta, err := DecodeCredentialDelta(fixtureBytes(t, "startup.credential_delta.full.bin"))
	if err != nil {
		t.Fatalf("DecodeCredentialDelta: %v", err)
	}

	if delta.BundleGeneration != 102 {
		t.Fatalf("bundle generation = %d, want 102", delta.BundleGeneration)
	}
	if len(delta.RemovedTLSNames) != 1 || delta.RemovedTLSNames[0] != "legacy-cert" {
		t.Fatalf("unexpected removed tls names: %#v", delta.RemovedTLSNames)
	}
	if len(delta.RemovedAPINames) != 1 || delta.RemovedAPINames[0] != "legacy-token" {
		t.Fatalf("unexpected removed api names: %#v", delta.RemovedAPINames)
	}
	if delta.Reason != "fixture-rotation" {
		t.Fatalf("reason = %q, want fixture-rotation", delta.Reason)
	}
	if len(delta.UpdatedResumptionSnapshots) != 1 ||
		delta.UpdatedResumptionSnapshots[0].Generation != 104 ||
		len(delta.RemovedResumptionWormholeNames) != 1 ||
		delta.RemovedResumptionWormholeNames[0] != "legacy-public-api-quic" {
		t.Fatalf(
			"unexpected tls resumption delta: updated=%#v removed=%#v",
			delta.UpdatedResumptionSnapshots,
			delta.RemovedResumptionWormholeNames)
	}
}

func TestFixtureContainerParametersDecode(t *testing.T) {
	params, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}

	if params.MemoryMB != 1536 {
		t.Fatalf("memory = %d, want 1536", params.MemoryMB)
	}
	if len(params.Advertises) != 1 || params.Advertises[0].Port != 24001 {
		t.Fatalf("unexpected advertises: %#v", params.Advertises)
	}
	if len(params.SubscriptionPairings) != 1 || params.SubscriptionPairings[0].ApplicationID != 0x2233 {
		t.Fatalf("unexpected subscription pairings: %#v", params.SubscriptionPairings)
	}
	if len(params.AdvertisementPairings) != 1 || params.AdvertisementPairings[0].ApplicationID != 0x3344 {
		t.Fatalf("unexpected advertisement pairings: %#v", params.AdvertisementPairings)
	}
	if params.DatacenterUniqueTag != 23 {
		t.Fatalf("datacenter tag = %d, want 23", params.DatacenterUniqueTag)
	}
	if params.CredentialBundle == nil || params.CredentialBundle.BundleGeneration != 101 {
		t.Fatalf("unexpected credential bundle: %#v", params.CredentialBundle)
	}
	if len(params.CredentialBundle.TLSResumptionSnapshots) != 1 {
		t.Fatalf("unexpected embedded tls resumption snapshots: %#v", params.CredentialBundle.TLSResumptionSnapshots)
	}
}

func TestFixtureFrames(t *testing.T) {
	frame, err := ParseMessageFrame(fixtureBytes(t, "frame.resource_delta_ack.accepted.bin"))
	if err != nil {
		t.Fatalf("ParseMessageFrame(resource_delta_ack): %v", err)
	}
	if frame.Topic != ContainerTopicResourceDeltaAck {
		t.Fatalf("topic = %d, want %d", frame.Topic, ContainerTopicResourceDeltaAck)
	}
	if len(frame.Payload) != 1 || frame.Payload[0] != 1 {
		t.Fatalf("unexpected payload: %#v", frame.Payload)
	}

	statistics, err := ParseMessageFrame(fixtureBytes(t, "frame.statistics.demo.bin"))
	if err != nil {
		t.Fatalf("ParseMessageFrame(statistics): %v", err)
	}
	if statistics.Topic != ContainerTopicStatistics {
		t.Fatalf("statistics topic = %d, want %d", statistics.Topic, ContainerTopicStatistics)
	}
	if len(statistics.Payload) != 32 {
		t.Fatalf("statistics payload length = %d, want 32", len(statistics.Payload))
	}

	if got := BuildReadyFrame(); string(got) != string(fixtureBytes(t, "frame.healthy.empty.bin")) {
		t.Fatalf("BuildReadyFrame mismatch")
	}
	runtimeReady, err := ParseMessageFrame(BuildRuntimeReadyFrame())
	if err != nil {
		t.Fatalf("ParseMessageFrame(runtimeReady): %v", err)
	}
	if runtimeReady.Topic != ContainerTopicRuntimeReady || len(runtimeReady.Payload) != 0 {
		t.Fatalf("unexpected runtime ready frame: %#v", runtimeReady)
	}
	if got := BuildStatisticsFrame([]MetricPair{{Key: 1, Value: 2}, {Key: 3, Value: 4}}); string(got) != string(fixtureBytes(t, "frame.statistics.demo.bin")) {
		t.Fatalf("BuildStatisticsFrame mismatch")
	}
	if got := BuildResourceDeltaAckFrame(true); string(got) != string(fixtureBytes(t, "frame.resource_delta_ack.accepted.bin")) {
		t.Fatalf("BuildResourceDeltaAckFrame mismatch")
	}
	if got := BuildCredentialsRefreshAckFrame(); string(got) != string(fixtureBytes(t, "frame.credentials_refresh_ack.empty.bin")) {
		t.Fatalf("BuildCredentialsRefreshAckFrame mismatch")
	}
	credentialAck, err := ParseMessageFrame(BuildCredentialsRefreshAckPayloadFrame([]byte("PRDCAC01payload")))
	if err != nil || credentialAck.Topic != ContainerTopicCredentialsRefresh || string(credentialAck.Payload) != "PRDCAC01payload" {
		t.Fatalf("BuildCredentialsRefreshAckPayloadFrame mismatch")
	}
}

type recordingDispatch struct {
	DispatchBase
	wormholesPayloads [][]byte
}

func (dispatch *recordingDispatch) WormholesRefresh(_ *NeuronHub, payload []byte) {
	dispatch.wormholesPayloads = append(dispatch.wormholesPayloads, append([]byte(nil), payload...))
}

func TestFrameDecoderAndHandleFrame(t *testing.T) {
	params, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}

	hub, err := NewBorrowedNeuronHubFromParameters(DispatchBase{}, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}

	ping := BuildMessageFrame(ContainerTopicPing, nil)
	var decoder FrameDecoder
	frames, err := decoder.Feed(ping[:5])
	if err != nil {
		t.Fatalf("Feed(partial): %v", err)
	}
	if len(frames) != 0 {
		t.Fatalf("partial feed yielded %d frames, want 0", len(frames))
	}

	frames, err = decoder.Feed(ping[5:])
	if err != nil {
		t.Fatalf("Feed(final): %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("final feed yielded %d frames, want 1", len(frames))
	}

	outbound, err := hub.HandleFrame(frames[0])
	if err != nil {
		t.Fatalf("HandleFrame: %v", err)
	}
	if len(outbound) != 1 || outbound[0].Topic != ContainerTopicPing || len(outbound[0].Payload) != 0 {
		t.Fatalf("unexpected outbound frames: %#v", outbound)
	}

	dispatch := &recordingDispatch{}
	hub, err = NewBorrowedNeuronHubFromParameters(dispatch, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters(recording): %v", err)
	}
	outbound, err = hub.HandleFrame(MessageFrame{Topic: ContainerTopicRuntimeReady})
	if err != nil {
		t.Fatalf("HandleFrame(runtimeReady): %v", err)
	}
	if len(outbound) != 0 {
		t.Fatalf("runtime ready yielded outbound frames: %#v", outbound)
	}
	outbound, err = hub.HandleFrame(MessageFrame{Topic: ContainerTopicWormholesRefresh, Payload: []byte("worm")})
	if err != nil {
		t.Fatalf("HandleFrame(wormholes): %v", err)
	}
	if len(outbound) != 0 || len(dispatch.wormholesPayloads) != 1 || string(dispatch.wormholesPayloads[0]) != "worm" {
		t.Fatalf("unexpected wormholes dispatch: outbound=%#v payloads=%#v", outbound, dispatch.wormholesPayloads)
	}
}

func TestPairingAddressHelpers(t *testing.T) {
	address := U128{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

	target, err := (SubscriptionPairing{
		Address: address,
		Port:    17011,
	}).Target()
	if err != nil {
		t.Fatalf("SubscriptionPairing.Target: %v", err)
	}
	if target != netip.MustParseAddrPort("[2001:db8::1]:17011") {
		t.Fatalf("target = %v", target)
	}

	peer, err := (AdvertisementPairing{Address: address}).PeerAddr()
	if err != nil {
		t.Fatalf("AdvertisementPairing.PeerAddr: %v", err)
	}
	if peer != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("peer = %v", peer)
	}
}

type retirementDispatch struct {
	DispatchBase
	acknowledge bool
	applied     []StatefulMemberRetirement
}

func (dispatch *retirementDispatch) StatefulMemberRetired(_ *NeuronHub, retirement StatefulMemberRetirement) bool {
	dispatch.applied = append(dispatch.applied, retirement)
	return dispatch.acknowledge
}

func u128LE(high uint64, low uint64) U128 {
	var value U128
	binary.LittleEndian.PutUint64(value[0:8], low)
	binary.LittleEndian.PutUint64(value[8:16], high)
	return value
}

func TestStatefulMemberRetired(t *testing.T) {
	payload := fixtureBytes(t, "payload.stateful_member_retired.notice.bin")
	noticeFrame := fixtureBytes(t, "frame.stateful_member_retired.notice.bin")
	ackPayload := fixtureBytes(t, "payload.stateful_member_retired_ack.notice.bin")
	ackFrame := fixtureBytes(t, "frame.stateful_member_retired_ack.notice.bin")

	retirement, err := DecodeStatefulMemberRetirementPayload(payload)
	if err != nil {
		t.Fatalf("DecodeStatefulMemberRetirementPayload: %v", err)
	}
	want := StatefulMemberRetirement{
		Sequence:                 7,
		ApplicationID:            0x1234,
		DeploymentID:             0x1234000000000009,
		ContainerUUID:            u128LE(0xAA, 0x11),
		Address:                  u128LE(0xFD00000000000000, 0x22),
		ShardGroup:               3,
		ReplacementContainerUUID: u128LE(0xBB, 0x33),
		ReplacementAddress:       u128LE(0xFD00000000000000, 0x44),
	}
	if retirement != want {
		t.Fatalf("retirement = %#v, want %#v", retirement, want)
	}
	if got, err := BuildStatefulMemberRetiredAckPayload(retirement); err != nil || !bytes.Equal(got, ackPayload) {
		t.Fatalf("BuildStatefulMemberRetiredAckPayload = %x, %v", got, err)
	}
	if got, err := BuildStatefulMemberRetiredAckFrame(retirement); err != nil || !bytes.Equal(got, ackFrame) {
		t.Fatalf("BuildStatefulMemberRetiredAckFrame = %x, %v", got, err)
	}

	notice, err := ParseMessageFrame(noticeFrame)
	if err != nil {
		t.Fatalf("ParseMessageFrame(notice): %v", err)
	}
	if notice.Topic != ContainerTopicStatefulMemberRetired || ContainerTopicStatefulMemberRetired != 37 || !bytes.Equal(notice.Payload, payload) {
		t.Fatalf("unexpected notice frame: %#v", notice)
	}

	mutated := func(offset int, value []byte) []byte {
		out := append([]byte(nil), payload...)
		copy(out[offset:], value)
		return out
	}
	wrongVersion := mutated(0, []byte{2})
	rejects := map[string][]byte{
		"short":                       payload[:len(payload)-1],
		"long":                        append(append([]byte(nil), payload...), 0),
		"version":                     wrongVersion,
		"deployment application":      mutated(17, []byte{0x35, 0x12}),
		"zero sequence":               mutated(1, make([]byte, 8)),
		"max sequence":                mutated(1, bytes.Repeat([]byte{0xff}, 8)),
		"zero container":              mutated(19, make([]byte, 16)),
		"replacement equals retired":  mutated(55, payload[19:35]),
		"address without replacement": mutated(55, make([]byte, 16)),
	}
	for label, bad := range rejects {
		if _, err := DecodeStatefulMemberRetirementPayload(bad); err == nil {
			t.Fatalf("%s: decode accepted invalid notice", label)
		}
	}
	noReplacement, err := DecodeStatefulMemberRetirementPayload(mutated(55, make([]byte, 32)))
	if err != nil || noReplacement.ReplacementContainerUUID != (U128{}) {
		t.Fatalf("retirement without replacement: %#v, %v", noReplacement, err)
	}
	invalid := retirement
	invalid.Sequence = 0
	if _, err := BuildStatefulMemberRetiredAckPayload(invalid); err == nil {
		t.Fatalf("ack build accepted zero sequence")
	}
	invalid = retirement
	invalid.ContainerUUID = U128{}
	if _, err := BuildStatefulMemberRetiredAckPayload(invalid); err == nil {
		t.Fatalf("ack build accepted zero container")
	}

	params, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}

	// Returning true auto-emits the acknowledgement.
	auto := &retirementDispatch{acknowledge: true}
	hub, err := NewBorrowedNeuronHubFromParameters(auto, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	outbound, err := hub.HandleFrame(notice)
	if err != nil {
		t.Fatalf("HandleFrame(notice): %v", err)
	}
	if len(outbound) != 1 || !bytes.Equal(BuildMessageFrame(outbound[0].Topic, outbound[0].Payload), ackFrame) {
		t.Fatalf("auto ack outbound = %#v", outbound)
	}
	if len(auto.applied) != 1 || auto.applied[0] != retirement {
		t.Fatalf("auto applied = %#v", auto.applied)
	}
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicStatefulMemberRetired, Payload: wrongVersion}); err == nil {
		t.Fatalf("HandleFrame accepted wrong version notice")
	}
	if len(auto.applied) != 1 {
		t.Fatalf("malformed notice reached dispatch")
	}

	// Topic 30 is Prodigy-internal and stays rejected; 37 is handled above.
	topic30 := BuildMessageFrame(ContainerTopicPing, nil)
	binary.LittleEndian.PutUint16(topic30[4:6], 30)
	frame30, err := ParseMessageFrame(topic30)
	if err != nil {
		t.Fatalf("ParseMessageFrame(topic30): %v", err)
	}
	if _, err := hub.HandleFrame(frame30); err == nil {
		t.Fatalf("HandleFrame accepted topic 30")
	}

	// Returning false emits nothing; the explicit acknowledgement sends the ack frame.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]
	defer syscall.Close(peer)
	params.NeuronFD = int32(fds[0])
	manual := &retirementDispatch{acknowledge: false}
	hub, err = NewNeuronHubFromParameters(manual, params)
	if err != nil {
		t.Fatalf("NewNeuronHubFromParameters: %v", err)
	}
	defer hub.Close()
	outbound, err = hub.HandleFrame(notice)
	if err != nil || len(outbound) != 0 {
		t.Fatalf("manual HandleFrame = %#v, %v", outbound, err)
	}
	if len(manual.applied) != 1 || manual.applied[0] != retirement {
		t.Fatalf("manual applied = %#v", manual.applied)
	}
	if (DispatchBase{}).StatefulMemberRetired(hub, retirement) {
		t.Fatalf("DispatchBase acknowledged a retirement")
	}
	if err := hub.AcknowledgeStatefulMemberRetired(manual.applied[0]); err != nil {
		t.Fatalf("AcknowledgeStatefulMemberRetired: %v", err)
	}
	received := make([]byte, len(ackFrame)+16)
	n, err := syscall.Read(peer, received)
	if err != nil || !bytes.Equal(received[:n], ackFrame) {
		t.Fatalf("explicit ack = %x, %v", received[:max(n, 0)], err)
	}
}
