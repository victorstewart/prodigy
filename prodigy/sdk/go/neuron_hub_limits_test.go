// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

package neuronhub

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

type limitCollection struct {
	name     string
	minBytes int
}

// Every decoded collection with its minimum encoded element size. A minimal
// element of every collection is that many zero bytes.
var limitParamsCollections = []limitCollection{
	{"advertises", 10},
	{"subscriptionPairings", 42},
	{"advertisementPairings", 40},
	{"flags", 8},
	{"tlsIdentities", 52},
	{"dnsSANs", 4},
	{"ipSANs", 17},
	{"tags", 4},
	{"apiCredentials", 48},
	{"metadata", 8},
	{"tlsResumptionSnapshots", 16},
	{"keyRing", 73},
}

var limitDeltaCollections = []limitCollection{
	{"updatedTLS", 52},
	{"removedTLSNames", 4},
	{"updatedAPI", 48},
	{"removedAPINames", 4},
	{"updatedResumptionSnapshots", 16},
	{"removedResumptionWormholeNames", 4},
}

type limitEncoder struct {
	out      bytes.Buffer
	minimum  map[string]int
	target   string
	count    uint32
	elements bool
}

func newLimitEncoder(collections []limitCollection, target string, count uint32, elements bool) *limitEncoder {
	encoder := &limitEncoder{minimum: map[string]int{}, target: target, count: count, elements: elements}
	for _, collection := range collections {
		encoder.minimum[collection.name] = collection.minBytes
	}
	return encoder
}

func (encoder *limitEncoder) u32(value uint32) {
	_ = binary.Write(&encoder.out, binary.LittleEndian, value)
}

func (encoder *limitEncoder) zeros(count int) {
	encoder.out.Write(make([]byte, count))
}

func (encoder *limitEncoder) collection(name string) {
	if name != encoder.target {
		encoder.u32(0)
		return
	}
	encoder.u32(encoder.count)
	if encoder.elements {
		encoder.zeros(int(encoder.count) * encoder.minimum[name])
	}
}

func encodeLimitContainerParameters(target string, count uint32, elements bool) []byte {
	encoder := newLimitEncoder(limitParamsCollections, target, count, elements)
	encoder.out.WriteString("PRDPAR01")
	encoder.zeros(16)
	encoder.u32(1)
	encoder.u32(1)
	_ = binary.Write(&encoder.out, binary.LittleEndian, uint16(1))
	encoder.u32(3)
	encoder.zeros(8)
	encoder.collection("advertises")
	encoder.collection("subscriptionPairings")
	encoder.collection("advertisementPairings")
	encoder.zeros(18 + 2) // private6 prefix, justCrashed, datacenter tag
	encoder.collection("flags")
	encoder.out.WriteByte(1) // credential bundle present
	if target == "tlsIdentities" {
		encoder.collection("tlsIdentities")
	} else {
		encoder.u32(1)
		encoder.zeros(4 + 8 + 8 + 8 + 12)
		encoder.collection("dnsSANs")
		encoder.collection("ipSANs")
		encoder.collection("tags")
	}
	if target == "apiCredentials" {
		encoder.collection("apiCredentials")
	} else {
		encoder.u32(1)
		encoder.zeros(4 + 4 + 8 + 24 + 4)
		encoder.collection("metadata")
	}
	encoder.zeros(8) // bundle generation
	if target == "tlsResumptionSnapshots" {
		encoder.collection("tlsResumptionSnapshots")
	} else {
		encoder.u32(1)
		encoder.zeros(8 + 4)
		encoder.collection("keyRing")
	}
	return encoder.out.Bytes()
}

func encodeLimitCredentialDelta(target string, count uint32, elements bool) []byte {
	encoder := newLimitEncoder(limitDeltaCollections, target, count, elements)
	encoder.out.WriteString("PRDDEL01")
	encoder.zeros(8)
	encoder.collection("updatedTLS")
	encoder.collection("removedTLSNames")
	encoder.collection("updatedAPI")
	encoder.collection("removedAPINames")
	encoder.zeros(4) // reason
	encoder.collection("updatedResumptionSnapshots")
	encoder.collection("removedResumptionWormholeNames")
	return encoder.out.Bytes()
}

func TestCollectionCountLimits(t *testing.T) {
	if MaxWireCollectionElements != 16*1024 {
		t.Fatalf("MaxWireCollectionElements = %d", MaxWireCollectionElements)
	}
	type limitCase struct {
		name   string
		encode func(string, uint32, bool) []byte
		decode func([]byte) error
	}
	decodeParams := func(data []byte) error { _, err := DecodeContainerParameters(data); return err }
	decodeDelta := func(data []byte) error { _, err := DecodeCredentialDelta(data); return err }
	var cases []limitCase
	for _, collection := range limitParamsCollections {
		cases = append(cases, limitCase{collection.name, encodeLimitContainerParameters, decodeParams})
	}
	for _, collection := range limitDeltaCollections {
		cases = append(cases, limitCase{collection.name, encodeLimitCredentialDelta, decodeDelta})
	}

	const limit = uint32(MaxWireCollectionElements)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Exactly at the limit with every element present still decodes.
			if err := tc.decode(tc.encode(tc.name, limit, true)); err != nil {
				t.Fatalf("count at limit rejected: %v", err)
			}
			// One past the limit is rejected even though every element is present.
			if err := tc.decode(tc.encode(tc.name, limit+1, true)); err == nil {
				t.Fatal("count over limit accepted")
			}
			// Counts the remaining bytes cannot encode are rejected before allocating.
			if err := tc.decode(tc.encode(tc.name, limit, false)); err == nil {
				t.Fatal("count past remaining bytes accepted")
			}
			if err := tc.decode(tc.encode(tc.name, 0xffffffff, false)); err == nil {
				t.Fatal("u32 max count accepted")
			}
		})
	}

	params, err := DecodeContainerParameters(encodeLimitContainerParameters("flags", limit, true))
	if err != nil || len(params.Flags) != int(limit) {
		t.Fatalf("flags at limit: len=%d err=%v", len(params.Flags), err)
	}
	if params.CredentialBundle == nil || len(params.CredentialBundle.TLSResumptionSnapshots[0].KeyRing) != 0 {
		t.Fatalf("unexpected credential bundle %#v", params.CredentialBundle)
	}
}

func oversizedFrameHeader() []byte {
	header := make([]byte, frameHeaderSize)
	binary.LittleEndian.PutUint32(header[0:4], MaxMessageFrameBytes+16)
	binary.LittleEndian.PutUint16(header[4:6], uint16(ContainerTopicMessage))
	header[7] = frameHeaderSize
	return header
}

func TestFrameSizeLimit(t *testing.T) {
	if MaxMessageFrameBytes != 256*1024*1024 {
		t.Fatalf("MaxMessageFrameBytes = %d", MaxMessageFrameBytes)
	}
	header := oversizedFrameHeader()

	// The streaming decoder rejects the header instead of waiting to buffer 256 MiB.
	if _, err := new(FrameDecoder).Feed(header); err == nil {
		t.Fatal("decoder accepted oversized frame header")
	}
	split := new(FrameDecoder)
	if frames, err := split.Feed(header[:5]); err != nil || len(frames) != 0 {
		t.Fatalf("partial header: frames=%d err=%v", len(frames), err)
	}
	if _, err := split.Feed(header[5:]); err == nil {
		t.Fatal("decoder accepted split oversized frame header")
	}

	// Blocking reads reject the header before allocating the body: the reader
	// holds only the header, so a reader that tried to read the body would
	// report io.ErrUnexpectedEOF instead of a size error.
	if _, err := ReadMessageFrame(bytes.NewReader(header)); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("ReadMessageFrame oversized error = %v", err)
	}

	// Valid frames, including back-to-back frames in one chunk, still decode.
	message := BuildMessageFrame(ContainerTopicMessage, []byte("hello"))
	stream := append(append(append([]byte{}, message...), fixtureBytes(t, "frame.ping.empty.bin")...), message...)
	frames, err := new(FrameDecoder).Feed(stream)
	if err != nil || len(frames) != 3 {
		t.Fatalf("valid stream: frames=%d err=%v", len(frames), err)
	}
	if frames[0].Topic != ContainerTopicMessage || string(frames[0].Payload) != "hello" || frames[1].Topic != ContainerTopicPing {
		t.Fatalf("unexpected frames %#v", frames)
	}
	read, err := ReadMessageFrame(bytes.NewReader(message))
	if err != nil || read.Topic != ContainerTopicMessage || string(read.Payload) != "hello" {
		t.Fatalf("ReadMessageFrame valid frame: %#v err=%v", read, err)
	}
}
