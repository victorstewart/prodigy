// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

import * as assert from "node:assert/strict"
import { spawn, type ChildProcess } from "node:child_process"
import { once } from "node:events"
import * as fs from "node:fs"
import * as net from "node:net"
import * as os from "node:os"
import * as path from "node:path"
import { mock } from "node:test"
import { fileURLToPath } from "node:url"

import { Event, MeshPingPong, PairingDispatch, servePingPong } from "../examples/mesh_pingpong.ts"
import * as sdk from "../neuron_hub.ts"

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url))

function fixtureBytes(name: string): Buffer
{
   return fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "fixtures", name))
}

function encodeCurrentDemoContainerParameters(): Buffer
{
   const parts: Buffer[] = []
   const pushU8 = (value: number): void => parts.push(Buffer.from([value]))
   const pushBool = (value: boolean): void => pushU8(value ? 1 : 0)
   const pushU16 = (value: number): void => {
      const bytes = Buffer.allocUnsafe(2)
      bytes.writeUInt16LE(value, 0)
      parts.push(bytes)
   }
   const pushU32 = (value: number): void => {
      const bytes = Buffer.allocUnsafe(4)
      bytes.writeUInt32LE(value, 0)
      parts.push(bytes)
   }
   const pushI32 = (value: number): void => {
      const bytes = Buffer.allocUnsafe(4)
      bytes.writeInt32LE(value, 0)
      parts.push(bytes)
   }
   const pushU64 = (value: bigint): void => {
      const bytes = Buffer.allocUnsafe(8)
      bytes.writeBigUInt64LE(value, 0)
      parts.push(bytes)
   }

   // A stateless member with no isolated cgroups, services or pairings.
   parts.push(Buffer.from("PRDPAR04", "ascii"))
   parts.push(Buffer.from(Array.from({ length: 16 }, (_value, index) => index)))
   pushU32(1024)
   pushU32(2048)
   pushU16(3)
   pushU8(0)
   pushI32(-1)
   pushI32(9)
   pushI32(1)
   pushI32(3)
   pushU8(7)
   parts.push(Buffer.from("Gateway", "ascii"))
   pushU8(0)
   pushU32(sdk.NO_SHARD_GROUP)
   pushU32(0)
   pushU32(0)
   pushU32(0)
   pushU32(0)
   parts.push(Buffer.concat([Buffer.from([0xfd]), Buffer.alloc(15)]))
   pushBool(true)
   pushU8(64)
   pushBool(false)
   pushU8(17)
   pushU32(2)
   pushU64(44n)
   pushU64(55n)
   pushBool(false)
   pushU64(0x0007000000000001n)
   pushU32(2)
   return Buffer.concat(parts)
}

function demoSubscriptionPairing(): sdk.SubscriptionPairing
{
   return {
      activate: true,
      role: sdk.ServiceRole.Clients,
      serviceShardGroup: sdk.NO_SHARD_GROUP,
      peerShardGroup: sdk.NO_SHARD_GROUP,
      port: 3210,
      secret: new sdk.U128(Uint8Array.from([
         0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
         0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
      ])),
      address: new sdk.U128(Uint8Array.from([
         0xfd, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
      ])),
      peerApplicationName: "Inventory",
   }
}

// Each decoded collection with its minimum encoded element size. A minimal
// element of every collection is that many zero bytes, except where
// minimalElements gives a valid one (a role of 1-5 and a one-byte name).
const limitParamsCollections: Array<[string, number]> = [
   ["ownServices", 7],
   ["subscriptionPairings", 46],
   ["advertisementPairings", 46],
   ["flags", 8],
   ["tlsIdentities", 52],
   ["dnsSANs", 4],
   ["ipSANs", 17],
   ["tags", 4],
   ["apiCredentials", 48],
   ["metadata", 8],
   ["tlsResumptionSnapshots", 16],
   ["keyRing", 73],
]
const limitDeltaCollections: Array<[string, number]> = [
   ["updatedTLS", 52],
   ["removedTLSNames", 4],
   ["updatedAPI", 48],
   ["removedAPINames", 4],
   ["updatedResumptionSnapshots", 16],
   ["removedResumptionWormholeNames", 4],
]

function u32Bytes(value: number): Buffer
{
   const bytes = Buffer.alloc(4)
   bytes.writeUInt32LE(value, 0)
   return bytes
}

function minimalPairingTail(): Buffer
{
   const tail = Buffer.alloc(46)
   tail[0] = sdk.ServiceRole.Clients
   tail[44] = 1
   tail[45] = 0x41
   return tail
}

const minimalElements = new Map<string, Buffer>([
   ["ownServices", Buffer.from([sdk.ServiceRole.Clients, 0, 0, 0, 0, 0, 0])],
   ["subscriptionPairings", minimalPairingTail()],
   ["advertisementPairings", minimalPairingTail()],
])

function limitCollection(parts: Buffer[], name: string, minBytes: number, target: string, count: number, elements: boolean): void
{
   if (name !== target)
   {
      parts.push(u32Bytes(0))
      return
   }
   parts.push(u32Bytes(count))
   if (elements)
   {
      const element = minimalElements.get(name)
      parts.push(element === undefined ? Buffer.alloc(count * minBytes) : Buffer.concat(Array(count).fill(element)))
   }
}

function encodeLimitContainerParameters(target: string, count: number, elements = true): Buffer
{
   const minimum = new Map(limitParamsCollections)
   const collection = (name: string): void => limitCollection(parts, name, minimum.get(name)!, target, count, elements)
   const parts: Buffer[] = [Buffer.from("PRDPAR04", "ascii"), Buffer.alloc(16)]
   const scalars = Buffer.alloc(27)
   scalars.writeUInt32LE(1, 0)
   scalars.writeUInt32LE(1, 4)
   scalars.writeUInt16LE(1, 8)
   scalars.writeInt32LE(-1, 11) // no background child, after a zero isolated cgroup count
   scalars.writeInt32LE(3, 15)
   parts.push(scalars)
   parts.push(Buffer.from([1, 0x41, 0])) // application name "A", own roles 0
   parts.push(u32Bytes(sdk.NO_SHARD_GROUP), u32Bytes(0))
   collection("ownServices")
   collection("subscriptionPairings")
   collection("advertisementPairings")
   parts.push(Buffer.alloc(18 + 2)) // private6 prefix, justCrashed, datacenter tag
   collection("flags")
   parts.push(Buffer.from([1])) // credential bundle present
   if (target === "tlsIdentities")
   {
      collection("tlsIdentities")
   }
   else
   {
      parts.push(u32Bytes(1), Buffer.alloc(4 + 8 + 8 + 8 + 12))
      collection("dnsSANs")
      collection("ipSANs")
      collection("tags")
   }
   if (target === "apiCredentials")
   {
      collection("apiCredentials")
   }
   else
   {
      parts.push(u32Bytes(1), Buffer.alloc(4 + 4 + 8 + 24 + 4))
      collection("metadata")
   }
   parts.push(Buffer.alloc(8)) // bundle generation
   if (target === "tlsResumptionSnapshots")
   {
      collection("tlsResumptionSnapshots")
   }
   else
   {
      parts.push(u32Bytes(1), Buffer.alloc(8 + 4))
      collection("keyRing")
   }
   parts.push(Buffer.alloc(8 + 4)) // deployment ID, task attempt number
   return Buffer.concat(parts)
}

function encodeLimitCredentialDelta(target: string, count: number, elements = true): Buffer
{
   const minimum = new Map(limitDeltaCollections)
   const parts: Buffer[] = [Buffer.from("PRDDEL01", "ascii"), Buffer.alloc(8)]
   const collection = (name: string): void => limitCollection(parts, name, minimum.get(name)!, target, count, elements)
   collection("updatedTLS")
   collection("removedTLSNames")
   collection("updatedAPI")
   collection("removedAPINames")
   parts.push(Buffer.alloc(4)) // reason
   collection("updatedResumptionSnapshots")
   collection("removedResumptionWormholeNames")
   return Buffer.concat(parts)
}

function testCollectionLimits(): void
{
   const limit = sdk.MAX_WIRE_COLLECTION_ELEMENTS
   assert.equal(limit, 16 * 1024)
   const cases: Array<[string, (target: string, count: number, elements?: boolean) => Buffer, (data: Uint8Array) => unknown]> = [
      ...limitParamsCollections.map(([name]): [string, typeof encodeLimitContainerParameters, typeof sdk.decodeContainerParameters] =>
         [name, encodeLimitContainerParameters, sdk.decodeContainerParameters]),
      ...limitDeltaCollections.map(([name]): [string, typeof encodeLimitCredentialDelta, typeof sdk.decodeCredentialDelta] =>
         [name, encodeLimitCredentialDelta, sdk.decodeCredentialDelta]),
   ]
   for (const [name, encode, decode] of cases)
   {
      // Exactly at the limit with every element present still decodes.
      decode(encode(name, limit))
      // One past the limit is rejected even though every element is present.
      assert.throws(() => decode(encode(name, limit + 1)), sdk.ProtocolError, `${name} over limit`)
      // Counts the remaining bytes cannot encode are rejected up front.
      assert.throws(() => decode(encode(name, limit, false)), sdk.ProtocolError, `${name} past remaining bytes`)
      assert.throws(() => decode(encode(name, 0xffffffff, false)), sdk.ProtocolError, `${name} u32 max count`)
   }

   const flags = sdk.decodeContainerParameters(encodeLimitContainerParameters("flags", limit))
   assert.equal(flags.flags.length, limit)
   assert.equal(flags.credentialBundle?.tlsResumptionSnapshots[0]?.keyRing.length, 0)
}

function oversizedFrameHeader(): Buffer
{
   const header = Buffer.alloc(8)
   header.writeUInt32LE(sdk.MAX_MESSAGE_FRAME_BYTES + 16, 0)
   header.writeUInt16LE(sdk.ContainerTopic.Message, 4)
   header[7] = 8
   return header
}

function testFrameSizeLimit(parameters: sdk.ContainerParameters): void
{
   assert.equal(sdk.MAX_MESSAGE_FRAME_BYTES, 256 * 1024 * 1024)
   const header = oversizedFrameHeader()

   // The streaming decoder rejects the header instead of waiting to buffer 256 MiB.
   assert.throws(() => new sdk.FrameDecoder().feed(header), sdk.ProtocolError)
   const split = new sdk.FrameDecoder()
   assert.deepEqual(split.feed(header.subarray(0, 5)), [])
   assert.throws(() => split.feed(header.subarray(5)), sdk.ProtocolError)

   // Blocking reads reject the header before allocating the body.
   const directory = fs.mkdtempSync(path.join(os.tmpdir(), "prodigy-sdk-frame-"))
   try
   {
      const headerPath = path.join(directory, "oversized")
      fs.writeFileSync(headerPath, header)
      const fd = fs.openSync(headerPath, "r")
      try
      {
         const hub = sdk.NeuronHub.borrowedTransport(new sdk.NeuronHubDispatch(), parameters, fd)
         assert.throws(() => hub.runOnce(), /invalid frame size/)
      }
      finally
      {
         fs.closeSync(fd)
      }
   }
   finally
   {
      fs.rmSync(directory, { recursive: true, force: true })
   }

   // Valid frames, including back-to-back frames in one chunk, still decode.
   const message = sdk.buildMessageFrame(sdk.ContainerTopic.Message, Buffer.from("hello", "ascii"))
   const frames = new sdk.FrameDecoder().feed(Buffer.concat([message, fixtureBytes("frame.ping.empty.bin"), message]))
   assert.deepEqual(frames.map((frame) => frame.topic), [sdk.ContainerTopic.Message, sdk.ContainerTopic.Ping, sdk.ContainerTopic.Message])
   assert.deepEqual(frames[0]?.payload, Buffer.from("hello", "ascii"))
}

function byteRange(first: number): Buffer
{
   return Buffer.from(Array.from({ length: 16 }, (_value, index) => first + index))
}

function assertCanonicalPairing(
   pairing: sdk.Pairing,
   peerShardGroup: number,
   peerApplicationName: string): void
{
   assert.equal(pairing.activate, true)
   assert.equal(pairing.role, sdk.ServiceRole.Clients)
   assert.equal(pairing.serviceShardGroup, 2)
   assert.equal(pairing.peerShardGroup, peerShardGroup)
   assert.equal(pairing.port, 3210)
   assert.deepEqual(Buffer.from(pairing.secret.bytes), byteRange(0x00))
   assert.deepEqual(Buffer.from(pairing.address.bytes), byteRange(0x20))
   assert.equal(pairing.peerApplicationName, peerApplicationName)
}

function testPairings(parameters: sdk.ContainerParameters): void
{
   assert.deepEqual(sdk.ServiceRole, { Clients: 1, Siblings: 2, Cousins: 3, Seeding: 4, Sharding: 5 })
   assert.equal(sdk.NO_SHARD_GROUP, 0xffffffff)

   const subscriptionPayload = fixtureBytes("payload.subscription_pairing.activate.bin")
   const advertisementPayload = fixtureBytes("payload.advertisement_pairing.activate.bin")
   assert.equal(subscriptionPayload[0], 2)
   assert.equal(subscriptionPayload.length, 56)
   assert.equal(advertisementPayload.length, 54)
   const subscription = sdk.decodePairingPayload(subscriptionPayload)
   const advertisement = sdk.decodePairingPayload(advertisementPayload)
   assertCanonicalPairing(subscription, 2, "Inventory")
   assertCanonicalPairing(advertisement, sdk.NO_SHARD_GROUP, "Gateway")
   assert.equal(sdk.AegisSession.fromSubscription(subscription).pairingHash(),
      sdk.AegisSession.fromAdvertisement(advertisement).pairingHash())
   assert.deepEqual(sdk.encodePairingPayload(subscription), subscriptionPayload)
   assert.deepEqual(sdk.encodePairingPayload(advertisement), advertisementPayload)
   assert.deepEqual(sdk.parseMessageFrame(fixtureBytes("frame.subscription_pairing.activate.bin")),
      { topic: sdk.ContainerTopic.SubscriptionPairing, payload: subscriptionPayload })
   assert.deepEqual(sdk.parseMessageFrame(fixtureBytes("frame.advertisement_pairing.activate.bin")),
      { topic: sdk.ContainerTopic.AdvertisementPairing, payload: advertisementPayload })

   // A revoke decodes with activate false.
   const revoke = Buffer.from(subscriptionPayload)
   revoke[1] = 0
   assert.equal(sdk.decodePairingPayload(revoke).activate, false)

   // Name bytes from the whole alphabet, at the 96-byte limit, are accepted.
   const longName = "Az09_.-".repeat(14).slice(0, 96)
   assert.equal(sdk.decodePairingPayload(sdk.encodePairingPayload({ ...subscription, peerApplicationName: longName })).peerApplicationName, longName)

   const mutated = (mutate: (bytes: Buffer) => Buffer): Buffer => mutate(Buffer.from(subscriptionPayload))
   const withName = (name: Buffer): Buffer => Buffer.concat([subscriptionPayload.subarray(0, 46), Buffer.from([name.length]), name])
   const rejects: Array<[string, Buffer]> = [
      ["truncated", subscriptionPayload.subarray(0, subscriptionPayload.length - 1)],
      ["fixed part only", subscriptionPayload.subarray(0, 46)],
      ["trailing byte", Buffer.concat([subscriptionPayload, Buffer.from([0])])],
      ["version 0", mutated((bytes) => { bytes[0] = 0; return bytes })],
      ["version 1", mutated((bytes) => { bytes[0] = 1; return bytes })],
      ["retired layout", Buffer.concat([Buffer.from([1]), subscriptionPayload.subarray(1, 46),
         Buffer.alloc(8), subscriptionPayload.subarray(46)])],
      ["activate 2", mutated((bytes) => { bytes[1] = 2; return bytes })],
      ["role 0", mutated((bytes) => { bytes[2] = 0; return bytes })],
      ["role 6", mutated((bytes) => { bytes[2] = 6; return bytes })],
      ["reserved", mutated((bytes) => { bytes[3] = 1; return bytes })],
      ["empty name", withName(Buffer.alloc(0))],
      ["97-byte name", withName(Buffer.alloc(97, 0x41))],
      ["space in name", withName(Buffer.from("In ventory", "ascii"))],
      ["slash in name", withName(Buffer.from("In/ventory", "ascii"))],
      ["non-ASCII name", withName(Buffer.from([0x49, 0xc3, 0xa9]))],
   ]
   for (const [label, bad] of rejects)
   {
      assert.throws(() => sdk.decodePairingPayload(bad), sdk.ProtocolError, label)
   }
   assert.throws(() => sdk.encodePairingPayload({ ...subscription, peerApplicationName: "" }), RangeError)
   assert.throws(() => sdk.encodePairingPayload({ ...subscription, role: 6 as sdk.ServiceRole }), RangeError)

   class Dispatch extends sdk.NeuronHubDispatch
   {
      advertisements: sdk.AdvertisementPairing[] = []
      subscriptions: sdk.SubscriptionPairing[] = []

      override advertisementPairing(_hub: sdk.NeuronHub, pairing: sdk.AdvertisementPairing): void
      {
         this.advertisements.push(pairing)
      }

      override subscriptionPairing(_hub: sdk.NeuronHub, pairing: sdk.SubscriptionPairing): void
      {
         this.subscriptions.push(pairing)
      }
   }

   const dispatch = new Dispatch()
   const fd = fs.openSync("/dev/null", "r")
   try
   {
      const hub = sdk.NeuronHub.borrowedTransport(dispatch, parameters, fd)
      assert.deepEqual(hub.handleFrame(sdk.parseMessageFrame(fixtureBytes("frame.subscription_pairing.activate.bin"))), [])
      assert.deepEqual(hub.handleFrame(sdk.parseMessageFrame(fixtureBytes("frame.advertisement_pairing.activate.bin"))), [])
      assert.deepEqual(dispatch.subscriptions, [subscription])
      assert.deepEqual(dispatch.advertisements, [advertisement])
      for (const [label, bad] of rejects)
      {
         assert.throws(() => hub.handleFrame({ topic: sdk.ContainerTopic.SubscriptionPairing, payload: bad }), sdk.ProtocolError, label)
         assert.throws(() => hub.handleFrame({ topic: sdk.ContainerTopic.AdvertisementPairing, payload: bad }), sdk.ProtocolError, label)
      }
      assert.equal(dispatch.subscriptions.length, 1)
      assert.equal(dispatch.advertisements.length, 1)
   }
   finally
   {
      fs.closeSync(fd)
   }
}

// A credential failure is sent once per connection, only after the Neuron's
// pong named the capability; a redelivered credential can be reported again.
function testCredentialFailing(parameters: sdk.ContainerParameters): void
{
   const api = sdk.CredentialKind.Api
   const frame = fixtureBytes("frame.credential_failing.api.bin")
   assert.deepEqual(sdk.buildCredentialFailingPayload(api, "telnyx_bearer", 7n, "HTTP 401"), fixtureBytes("payload.credential_failing.api.bin"))
   assert.deepEqual(sdk.buildCredentialFailingFrame(api, "telnyx_bearer", 7n, "HTTP 401"), frame)
   assert.equal(sdk.buildCredentialFailingPayload(api, "a", 1n, "r".repeat(200)).length, 15 + 128)
   assert.throws(() => sdk.buildCredentialFailingPayload(api, "", 1n), RangeError)
   assert.throws(() => sdk.buildCredentialFailingPayload(api, "a", 0n), RangeError)
   assert.throws(() => sdk.buildCredentialFailingPayload(api, "a".repeat(257), 1n), RangeError)

   const sent: Buffer[] = []
   const hub = new sdk.NeuronHub(new sdk.DefaultDispatch(), parameters, 0, false, { listenerFD: null, write: (bytes) => { sent.push(bytes) } })
   const ping = sdk.buildMessageFrame(sdk.ContainerTopic.Ping)
   const capable = sdk.parseMessageFrame(fixtureBytes("frame.pong.capabilities.bin"))
   const failing = sdk.parseMessageFrame(frame)
   hub.reportCredentialFailing(api, "telnyx_bearer", 7n, "HTTP 401")
   hub.reportCredentialFailing(api, "telnyx_bearer", 7n, "again")
   assert.deepEqual(sent, [ping])
   assert.deepEqual(hub.handleFrame({ topic: sdk.ContainerTopic.Pong, payload: Buffer.alloc(0) }), [])
   assert.deepEqual(hub.handleFrame({ topic: sdk.ContainerTopic.Pong, payload: Buffer.from([2, 0, 0, 0, 0, 0, 0, 0]) }), [])
   assert.deepEqual(hub.handleFrame(capable), [failing])
   assert.deepEqual(hub.handleFrame(capable), [])
   hub.reportCredentialFailing(api, "telnyx_bearer", 7n, "HTTP 401")
   assert.equal(sent.length, 1)

   // A new Neuron is asked again, then hears the report again.
   assert.deepEqual(hub.reattachFrames().map((value) => value.topic), [sdk.ContainerTopic.Ping])
   hub.reportCredentialFailing(api, "other", 1n)
   assert.equal(sent.length, 1)
   assert.deepEqual(hub.handleFrame(capable).map((value) => value.topic), [sdk.ContainerTopic.CredentialFailing, sdk.ContainerTopic.CredentialFailing])

   const refresh = sdk.parseMessageFrame(fixtureBytes("frame.credentials_refresh.full.bin"))
   const delivered = sdk.decodeCredentialDelta(refresh.payload).updatedAPI[0]!
   hub.reportCredentialFailing(api, delivered.name, delivered.generation)
   assert.equal(sent.length, 2)
   hub.handleFrame(refresh)
   hub.reportCredentialFailing(api, delivered.name, delivered.generation)
   assert.equal(sent.length, 3)

   // No credential's report makes room for another's.
   for (let index = 0; index < 20; index += 1)
   {
      hub.reportCredentialFailing(api, "bounded", BigInt(100 + index))
      hub.reportCredentialFailing(api, `credential-${index}`, 1n)
   }
   const count = sent.length
   hub.reportCredentialFailing(api, delivered.name, delivered.generation)
   hub.reportCredentialFailing(api, "bounded", 116n)
   assert.equal(sent.length, count)
   assert.throws(() =>
   {
      for (let index = 0; index < sdk.CREDENTIAL_FAILURE_MAX_REPORTS; index += 1)
      {
         hub.reportCredentialFailing(api, `full-${index}`, 1n)
      }
   }, RangeError)
}

// The declaration goes out once per connection and only after the pong named
// the capability; a confirmation only on a connection that declared.
function testPairingHandover(parameters: sdk.ContainerParameters): void
{
   const retiring = new sdk.U128(byteRange(0x01))
   const replacement = new sdk.U128(byteRange(0x11))
   const declare = sdk.parseMessageFrame(fixtureBytes("frame.pairing_handover.declare.bin"))
   const notice = sdk.parseMessageFrame(fixtureBytes("frame.pairing_handover.notice.bin"))
   const confirm = fixtureBytes("frame.pairing_handover.confirm.bin")
   assert.equal(notice.topic, 45)
   assert.deepEqual(notice.payload, fixtureBytes("payload.pairing_handover.notice.bin"))
   assert.deepEqual(sdk.decodePairingHandoverNotice(notice.payload), { retiring, replacement, deadlineMs: 30000 })
   assert.deepEqual(sdk.buildPairingHandoverConfirmPayload(retiring), fixtureBytes("payload.pairing_handover.confirm.bin"))
   assert.deepEqual(sdk.buildPairingHandoverConfirmFrame(retiring), confirm)

   class Dispatch extends sdk.NeuronHubDispatch
   {
      events: sdk.PairingHandover[] = []

      override pairingHandover(_hub: sdk.NeuronHub, retiring: sdk.U128, replacement: sdk.U128, deadlineMs: number): void
      {
         this.events.push({ retiring, replacement, deadlineMs })
      }
   }

   const sent: Buffer[] = []
   const dispatch = new Dispatch()
   const hub = new sdk.NeuronHub(dispatch, parameters, 0, false, { listenerFD: null, write: (bytes) => { sent.push(bytes) } })
   const ping = sdk.buildMessageFrame(sdk.ContainerTopic.Ping)
   const capable = sdk.parseMessageFrame(fixtureBytes("frame.pong.capabilities_handover.bin"))
   const incapable = sdk.parseMessageFrame(fixtureBytes("frame.pong.capabilities.bin"))
   assert.deepEqual(hub.handleFrame(capable), [])
   assert.deepEqual(hub.reattachFrames(), [])
   hub.declarePairingHandover()
   hub.declarePairingHandover()
   assert.deepEqual(sent, [ping])
   assert.deepEqual(hub.handleFrame({ topic: sdk.ContainerTopic.Pong, payload: Buffer.alloc(0) }), [])
   assert.deepEqual(hub.handleFrame(incapable), [])
   hub.confirmPairingHandover(retiring)
   assert.equal(sent.length, 1)
   assert.deepEqual(hub.handleFrame(capable), [declare])
   assert.deepEqual(hub.handleFrame(capable), [])
   hub.declarePairingHandover()
   assert.equal(sent.length, 1)

   assert.deepEqual(hub.handleFrame(notice), [])
   assert.deepEqual(dispatch.events, [{ retiring, replacement, deadlineMs: 30000 }])
   hub.confirmPairingHandover(retiring)
   assert.deepEqual(sent.slice(1), [confirm])
   assert.throws(() => hub.confirmPairingHandover(new sdk.U128(Buffer.alloc(16))), RangeError)
   assert.throws(() => hub.handleFrame({ topic: sdk.ContainerTopic.PairingHandover, payload: notice.payload.subarray(0, 35) }), sdk.ProtocolError)
   assert.equal(dispatch.events.length, 1)

   // A new Neuron is asked once for both, and hears no confirmation before
   // the declaration.
   hub.reportCredentialFailing(sdk.CredentialKind.Api, "telnyx_bearer", 7n, "HTTP 401")
   assert.deepEqual(hub.reattachFrames().map((value) => value.topic), [sdk.ContainerTopic.Ping])
   const count = sent.length
   hub.confirmPairingHandover(retiring)
   assert.equal(sent.length, count)
   assert.deepEqual(hub.handleFrame(capable).map((value) => value.topic), [sdk.ContainerTopic.CredentialFailing, sdk.ContainerTopic.PairingHandover])
}

const COUSIN_PROGRESS: sdk.CousinProgress = {
   fromTag: 23,
   toTag: 7,
   state: sdk.CousinStreamState.Streaming,
   bytesBehind: 0x1112131415161718n,
   oldestWaitingMs: 1500n
}

// The hub keeps the latest notice across connections, but reports progress only
// on one that carried a notice.
function testFleetClusters(parameters: sdk.ContainerParameters): void
{
   const { Joining, Serving, Draining } = sdk.FleetClusterState
   const retiredTags = (notice: sdk.FleetClusters): number[] =>
      Array.from({ length: 258 }, (_, index) => index - 1).filter((tag) => sdk.fleetTagRetired(notice, tag))
   const three = sdk.decodeFleetClustersNotice(fixtureBytes("payload.fleet_clusters.three.bin"))
   assert.deepEqual([three.localTag, three.historyPercent, three.rosterGeneration], [23, 40, 0x0102030405060708n])
   assert.deepEqual(retiredTags(three), [1, 130, 255])
   assert.deepEqual(three.clusters, [
      { tag: 7, state: Draining, reachable: false, replicates: true },
      { tag: 23, state: Serving, reachable: true, replicates: false },
      { tag: 200, state: Joining, reachable: true, replicates: true }
   ])
   const removed = sdk.decodeFleetClustersNotice(fixtureBytes("payload.fleet_clusters.removed.bin"))
   assert.deepEqual(retiredTags(removed), [1, 23, 130, 255])
   assert.deepEqual(removed.clusters, [{ tag: 7, state: Serving, reachable: true, replicates: false }])
   const report = fixtureBytes("frame.cousin_progress.sending.bin")
   assert.deepEqual(sdk.buildCousinProgressPayload(COUSIN_PROGRESS), fixtureBytes("payload.cousin_progress.sending.bin"))
   assert.deepEqual(sdk.buildCousinProgressFrame(COUSIN_PROGRESS), report)

   class Dispatch extends sdk.NeuronHubDispatch
   {
      notices: sdk.FleetClusters[] = []

      override fleetClusters(hub: sdk.NeuronHub, notice: sdk.FleetClusters): void
      {
         assert.equal(hub.fleetClusters(), notice)
         this.notices.push(notice)
      }
   }

   const sent: Buffer[] = []
   const dispatch = new Dispatch()
   const hub = new sdk.NeuronHub(dispatch, parameters, 0, false, { listenerFD: null, write: (bytes) => { sent.push(bytes) } })
   const threeFrame = sdk.parseMessageFrame(fixtureBytes("frame.fleet_clusters.three.bin"))
   assert.equal(threeFrame.topic, 46)
   assert.equal(hub.fleetClusters(), null)
   hub.reportCousinProgress(COUSIN_PROGRESS)
   assert.deepEqual(sent, [])
   assert.deepEqual(hub.handleFrame(threeFrame), [])
   hub.reportCousinProgress(COUSIN_PROGRESS)
   assert.deepEqual(sent, [report])
   for (const defect of [{ fromTag: 0 }, { toTag: 0 }, { fromTag: 256 }, { fromTag: 1.5 }, { toTag: 23 }, { state: 0 }, { state: 5 }, { bytesBehind: -1n }, { oldestWaitingMs: 1n << 64n }])
   {
      assert.throws(() => hub.reportCousinProgress({ ...COUSIN_PROGRESS, ...defect } as sdk.CousinProgress), RangeError)
   }
   for (const payload of [Buffer.alloc(0), fixtureBytes("malformed/fleet_clusters.removed_listed.bin")])
   {
      assert.throws(() => hub.handleFrame({ topic: sdk.ContainerTopic.FleetClusters, payload }), sdk.ProtocolError)
   }
   assert.deepEqual(dispatch.notices, [three])
   assert.deepEqual(hub.fleetClusters(), three)

   assert.deepEqual(hub.reattachFrames(), [])
   hub.reportCousinProgress(COUSIN_PROGRESS)
   assert.equal(sent.length, 1)
   assert.deepEqual(hub.fleetClusters(), three)
   hub.handleFrame(sdk.parseMessageFrame(fixtureBytes("frame.fleet_clusters.removed.bin")))
   assert.deepEqual(hub.fleetClusters(), removed)
   assert.deepEqual(dispatch.notices, [three, removed])
   hub.reportCousinProgress(COUSIN_PROGRESS)
   assert.deepEqual(sent, [report, report])
   assert.throws(() => hub.handleFrame(sdk.parseMessageFrame(report)), sdk.ProtocolError)
   assert.deepEqual(new sdk.NeuronHub(new sdk.DefaultDispatch(), parameters, 0, false, { listenerFD: null }).handleFrame(threeFrame), [])
}

function testStatefulMemberRetired(parameters: sdk.ContainerParameters): void
{
   const payload = fixtureBytes("payload.stateful_member_retired.notice.bin")
   const noticeFrame = fixtureBytes("frame.stateful_member_retired.notice.bin")
   const ackPayload = fixtureBytes("payload.stateful_member_retired_ack.notice.bin")
   const ackFrame = fixtureBytes("frame.stateful_member_retired_ack.notice.bin")

   const retirement = sdk.decodeStatefulMemberRetirementPayload(payload)
   assert.equal(payload.length, 77)
   assert.equal(ackPayload.length, 25)
   assert.equal(retirement.sequence, 9n)
   assert.deepEqual(Buffer.from(retirement.containerUuid.bytes), byteRange(0x40))
   assert.deepEqual(Buffer.from(retirement.address.bytes), byteRange(0x50))
   assert.equal(retirement.shardGroup, 2)
   assert.deepEqual(Buffer.from(retirement.replacementContainerUuid.bytes), byteRange(0x60))
   assert.deepEqual(Buffer.from(retirement.replacementAddress.bytes), byteRange(0x70))
   assert.deepEqual(sdk.buildStatefulMemberRetiredAckPayload(retirement), ackPayload)
   assert.deepEqual(sdk.buildStatefulMemberRetiredAckFrame(retirement), ackFrame)

   const parsedNotice = sdk.parseMessageFrame(noticeFrame)
   assert.equal(parsedNotice.topic, sdk.ContainerTopic.StatefulMemberRetired)
   assert.equal(sdk.ContainerTopic.StatefulMemberRetired, 37)
   assert.deepEqual(parsedNotice.payload, payload)

   // Topic 30 is Prodigy-internal and stays rejected; 37 parses.
   const topic30 = Buffer.from(sdk.buildMessageFrame(sdk.ContainerTopic.Ping))
   topic30.writeUInt16LE(30, 4)
   assert.throws(() => sdk.parseMessageFrame(topic30), sdk.ProtocolError)
   assert.throws(() => new sdk.FrameDecoder().feed(topic30), sdk.ProtocolError)

   // Rejections: wrong length, version 1 (and any other version), zero or
   // maximal sequence, zero container, replacement equal to retired, and a
   // replacement address without a replacement container.
   const mutated = (mutate: (bytes: Buffer) => void): Buffer => {
      const bytes = Buffer.from(payload)
      mutate(bytes)
      return bytes
   }
   const rejects: Buffer[] = [
      payload.subarray(0, payload.length - 1),
      Buffer.concat([payload, Buffer.from([0])]),
      mutated((bytes) => { bytes[0] = 1 }),
      mutated((bytes) => { bytes[0] = 3 }),
      mutated((bytes) => { bytes.writeBigUInt64LE(0n, 1) }),
      mutated((bytes) => { bytes.writeBigUInt64LE(0xffffffffffffffffn, 1) }),
      mutated((bytes) => { bytes.fill(0, 9, 25) }),
      mutated((bytes) => { bytes.copy(bytes, 45, 9, 25) }),
      mutated((bytes) => { bytes.fill(0, 45, 61) }),
   ]
   for (const bad of rejects)
   {
      assert.throws(() => sdk.decodeStatefulMemberRetirementPayload(bad), sdk.ProtocolError)
   }
   // A retirement without a replacement is valid.
   const noReplacement = sdk.decodeStatefulMemberRetirementPayload(mutated((bytes) => { bytes.fill(0, 45, 77) }))
   assert.equal(noReplacement.replacementContainerUuid.bytes.every((byte) => byte === 0), true)
   assert.throws(() => sdk.buildStatefulMemberRetiredAckPayload({ ...retirement, sequence: 0n }), RangeError)
   assert.throws(() => sdk.buildStatefulMemberRetiredAckPayload({ ...retirement, containerUuid: new sdk.U128(new Uint8Array(16)) }), RangeError)

   class RetirementDispatch extends sdk.NeuronHubDispatch
   {
      applied: sdk.StatefulMemberRetirement[] = []
      private readonly acknowledge: boolean

      constructor(acknowledge: boolean)
      {
         super()
         this.acknowledge = acknowledge
      }

      override statefulMemberRetired(_hub: sdk.NeuronHub, value: sdk.StatefulMemberRetirement): boolean
      {
         this.applied.push(value)
         return this.acknowledge
      }
   }

   const directory = fs.mkdtempSync(path.join(os.tmpdir(), "prodigy-sdk-retirement-"))
   try
   {
      const nullFD = fs.openSync("/dev/null", "r")
      try
      {
         // Returning true auto-emits the acknowledgement.
         const autoDispatch = new RetirementDispatch(true)
         const autoHub = sdk.NeuronHub.borrowedTransport(autoDispatch, parameters, nullFD)
         const autoOutbound = autoHub.handleFrame(parsedNotice)
         assert.equal(autoOutbound.length, 1)
         assert.deepEqual(sdk.buildMessageFrame(autoOutbound[0]!.topic, autoOutbound[0]!.payload), ackFrame)
         assert.deepEqual(autoDispatch.applied, [retirement])

         // Malformed notices are protocol errors before dispatch.
         assert.throws(() => autoHub.handleFrame({ topic: sdk.ContainerTopic.StatefulMemberRetired, payload: rejects[2]! }), sdk.ProtocolError)
         assert.equal(autoDispatch.applied.length, 1)
      }
      finally
      {
         fs.closeSync(nullFD)
      }

      // Returning false emits nothing; the explicit acknowledgement writes the ack frame.
      const ackPath = path.join(directory, "ack")
      const ackFD = fs.openSync(ackPath, "w")
      try
      {
         const manualDispatch = new RetirementDispatch(false)
         const manualHub = sdk.NeuronHub.borrowedTransport(manualDispatch, parameters, ackFD)
         assert.deepEqual(manualHub.handleFrame(parsedNotice), [])
         assert.deepEqual(manualDispatch.applied, [retirement])
         assert.deepEqual(new sdk.DefaultDispatch().statefulMemberRetired(manualHub, retirement), false)
         manualHub.acknowledgeStatefulMemberRetired(manualDispatch.applied[0]!)
      }
      finally
      {
         fs.closeSync(ackFD)
      }
      assert.deepEqual(fs.readFileSync(ackPath), ackFrame)
   }
   finally
   {
      fs.rmSync(directory, { recursive: true, force: true })
   }
}

function testSingleHolder(parameters: sdk.ContainerParameters): void
{
   const payload = fixtureBytes("payload.single_holder.holder.bin")
   const frameBytes = fixtureBytes("frame.single_holder.holder.bin")
   const holder = { role: sdk.ServiceRole.Clients, shardGroup: 2, generation: 7n, isHolder: true }
   assert.equal(payload.length, sdk.SINGLE_HOLDER_NOTICE_BYTES)
   assert.equal(payload.length, 16)
   assert.deepEqual(sdk.decodeSingleHolderNotice(payload), holder)
   assert.deepEqual(sdk.encodeSingleHolderNotice(holder), payload)
   assert.deepEqual(sdk.buildMessageFrame(sdk.ContainerTopic.SingleHolder, payload), frameBytes)
   const frame = sdk.parseMessageFrame(frameBytes)
   assert.equal(frame.topic, sdk.ContainerTopic.SingleHolder)
   assert.equal(frame.topic, 38)
   assert.deepEqual(frame.payload, payload)

   class Dispatch extends sdk.NeuronHubDispatch
   {
      events: Array<{ role: sdk.ServiceRole, shardGroup: number, generation: bigint, isHolder: boolean }> = []

      override singleHolder(_hub: sdk.NeuronHub, role: sdk.ServiceRole, shardGroup: number, generation: bigint, isHolder: boolean): void
      {
         this.events.push({ role, shardGroup, generation, isHolder })
      }
   }

   const dispatch = new Dispatch()
   const fd = fs.openSync("/dev/null", "r")
   const hub = sdk.NeuronHub.borrowedTransport(dispatch, parameters, fd)
   assert.deepEqual(hub.singleHolderState(sdk.ServiceRole.Clients, 2), { known: false, generation: 0n, isHolder: false })

   assert.deepEqual(hub.handleFrame(frame), [])
   assert.deepEqual(dispatch.events, [holder])
   assert.deepEqual(hub.singleHolderState(sdk.ServiceRole.Clients, 2), { known: true, generation: 7n, isHolder: true })
   assert.deepEqual(hub.singleHolderState(sdk.ServiceRole.Siblings, 2), { known: false, generation: 0n, isHolder: false })
   assert.deepEqual(hub.singleHolderState(sdk.ServiceRole.Clients, 3), { known: false, generation: 0n, isHolder: false })

   const malformed = (mutate: (bytes: Buffer) => Buffer): Buffer => mutate(Buffer.from(payload))
   const rejected = [
      malformed((bytes) => bytes.subarray(0, 15)),
      malformed((bytes) => Buffer.concat([bytes, Buffer.from([0])])),
      malformed((bytes) => { bytes[0] = 1; return bytes }),
      malformed((bytes) => { bytes[0] = 3; return bytes }),
      malformed((bytes) => { bytes[1] = 0; return bytes }),
      malformed((bytes) => { bytes[1] = 6; return bytes }),
      malformed((bytes) => { bytes[2] = 2; return bytes }),
      malformed((bytes) => { bytes[3] = 1; return bytes }),
      malformed((bytes) => { bytes.fill(0, 8, 16); return bytes }),
   ]
   for (const bad of rejected)
   {
      assert.throws(() => sdk.decodeSingleHolderNotice(bad), sdk.ProtocolError)
      assert.throws(() => hub.handleFrame({ topic: sdk.ContainerTopic.SingleHolder, payload: bad }), sdk.ProtocolError)
   }
   assert.equal(dispatch.events.length, 1)
   assert.deepEqual(hub.singleHolderState(sdk.ServiceRole.Clients, 2), { known: true, generation: 7n, isHolder: true })

   // Latest wins: the ex-holder learns it lost the role.
   const lost = Buffer.from(payload)
   lost.writeBigUInt64LE(8n, 8)
   lost[2] = 0
   hub.handleFrame({ topic: sdk.ContainerTopic.SingleHolder, payload: lost })
   assert.deepEqual(hub.singleHolderState(sdk.ServiceRole.Clients, 2), { known: true, generation: 8n, isHolder: false })

   // A (role, group) missing from ownServices still delivers.
   const unknown = Buffer.from(payload)
   unknown.writeUInt32LE(sdk.NO_SHARD_GROUP, 4)
   hub.handleFrame({ topic: sdk.ContainerTopic.SingleHolder, payload: unknown })
   assert.deepEqual(dispatch.events[2], { ...holder, shardGroup: sdk.NO_SHARD_GROUP })
   assert.deepEqual(hub.singleHolderState(sdk.ServiceRole.Clients, 2), { known: true, generation: 8n, isHolder: false })
   fs.closeSync(fd)
}

// Every frame the hub wrote to its transport (a temporary file).
function writtenFrames(path: string): sdk.MessageFrame[]
{
   const frames = new sdk.FrameDecoder().feed(fs.readFileSync(path))
   fs.truncateSync(path, 0)
   return frames
}

function resourceDeltaFrame(name: string): sdk.MessageFrame
{
   return { topic: sdk.ContainerTopic.ResourceDelta, payload: fixtureBytes(`payload.resource_delta.${name}.bin`) }
}

// Every resize and ready fixture, by file name.
const RESIZE_FIXTURES = [
   "payload.resource_delta.request_dedicated.bin",
   "payload.resource_delta.request_shared.bin",
   "payload.resource_delta.adopted.bin",
   "payload.resource_delta.rejected_unspecified.bin",
   "payload.resource_delta.rejected_relaunch_required.bin",
   "payload.resource_delta.rejected_below_allocated.bin",
   "payload.resource_delta.deferred.bin",
   "frame.resource_delta.request_dedicated.bin",
   "frame.resource_delta.adopted.bin",
   "frame.resource_delta.rejected_below_allocated.bin",
   "frame.resource_delta.deferred.bin",
   "payload.healthy.declared.bin",
   "payload.healthy.undeclared.bin",
   "frame.healthy.declared.bin",
   "frame.healthy.undeclared.bin"
]

function testResourceDelta(startup: sdk.ContainerParameters): void
{
   assert.equal(sdk.ContainerTopic.ResourceDelta, 8)
   assert.equal(sdk.ContainerTopic.Healthy, 6)
   // Topic 11 carried the retired resource delta ack and stays rejected.
   const topic11 = Buffer.from(sdk.buildMessageFrame(sdk.ContainerTopic.Ping))
   topic11.writeUInt16LE(11, 4)
   assert.throws(() => sdk.parseMessageFrame(topic11), sdk.ProtocolError)

   const request = sdk.decodeResourceDeltaPayload(fixtureBytes("payload.resource_delta.request_dedicated.bin"))
   assert.deepEqual(request, {
      phase: sdk.ResourceDeltaPhase.Request, deltaId: 41n, cpuMode: sdk.ResourceDeltaCPUMode.Dedicated,
      logicalCores: 6, cpuMillis: 6000, memoryMB: 2048, storageMB: 8192, lowCPU: 2, highCPU: 7,
      isDownscale: false, graceSeconds: 45, reasonCode: sdk.ResourceDeltaReasonCode.Unspecified, reason: ""
   })
   assert.equal(fixtureBytes("payload.resource_delta.request_dedicated.bin").length, 37)
   const shared = sdk.decodeResourceDeltaPayload(fixtureBytes("payload.resource_delta.request_shared.bin"))
   assert.deepEqual([shared.deltaId, shared.cpuMode, shared.logicalCores, shared.cpuMillis, shared.memoryMB, shared.storageMB, shared.lowCPU, shared.highCPU, shared.isDownscale, shared.graceSeconds],
      [42n, sdk.ResourceDeltaCPUMode.Shared, 2, 1500, 1024, 4096, 0, 0, true, 30])
   for (const name of ["request_dedicated", "request_shared", "adopted", "rejected_unspecified", "rejected_relaunch_required", "rejected_below_allocated", "deferred"])
   {
      const bytes = fixtureBytes(`payload.resource_delta.${name}.bin`)
      assert.deepEqual(sdk.encodeResourceDeltaPayload(sdk.decodeResourceDeltaPayload(bytes)), bytes, name)
   }
   for (const name of RESIZE_FIXTURES)
   {
      const bytes = fixtureBytes(name)
      if (name.startsWith("frame."))
      {
         const frame = sdk.parseMessageFrame(bytes)
         const payload = name.includes(".healthy.")
            ? sdk.encodeResizeAdoptionDeclaration(sdk.decodeResizeAdoptionDeclaration(frame.payload))
            : sdk.encodeResourceDeltaPayload(sdk.decodeResourceDeltaPayload(frame.payload))
         assert.deepEqual(sdk.buildMessageFrame(frame.topic, payload), bytes, name)
      }
   }
   assert.deepEqual(sdk.decodeResizeAdoptionDeclaration(fixtureBytes("payload.healthy.declared.bin")), { acknowledgesResize: true, adoptionTimeoutSeconds: 45 })
   assert.deepEqual(sdk.decodeResizeAdoptionDeclaration(fixtureBytes("payload.healthy.undeclared.bin")), { acknowledgesResize: false, adoptionTimeoutSeconds: 30 })

   // Malformed requests: old version, zero deltaId, a reason on a request, a
   // shared CPU range, an inverted dedicated range, trailing bytes.
   const requestBytes = fixtureBytes("payload.resource_delta.request_dedicated.bin")
   const mutated = (mutate: (bytes: Buffer) => void): Buffer => {
      const bytes = Buffer.from(requestBytes)
      mutate(bytes)
      return bytes
   }
   for (const bytes of [
      mutated((bytes) => { bytes[0] = 1 }),
      mutated((bytes) => { bytes.writeBigUInt64LE(0n, 2) }),
      mutated((bytes) => { bytes[34] = 1 }),
      mutated((bytes) => { bytes[10] = 1 }),
      mutated((bytes) => { bytes.writeUInt16LE(9, 25) }),
      Buffer.concat([requestBytes, Buffer.from([0])]),
      requestBytes.subarray(0, 36)
   ])
   {
      assert.throws(() => sdk.decodeResourceDeltaPayload(bytes), sdk.ProtocolError)
   }
   assert.throws(() => sdk.encodeResourceDeltaPayload({ ...request, reason: "x".repeat(257), phase: sdk.ResourceDeltaPhase.Rejected }), RangeError)

   class Dispatch extends sdk.NeuronHubDispatch
   {
      requests: sdk.ResourceDelta[] = []

      override resourceDelta(_hub: sdk.NeuronHub, delta: sdk.ResourceDelta): void
      {
         this.requests.push(delta)
      }
   }

   const transportPath = path.join(os.tmpdir(), `prodigy-sdk-resize-${process.pid}.bin`)
   const transport = fs.openSync(transportPath, "a+")
   try
   {
      // Declared: the handler answers; each answer goes out once and comes
      // back after every ready frame and on a repeated request.
      const dispatch = new Dispatch()
      const parameters = { ...startup }
      const hub = sdk.NeuronHub.borrowedTransport(dispatch, parameters, transport)
      assert.throws(() => hub.declareResizeAdoption(0), RangeError)
      assert.throws(() => hub.declareResizeAdoption(601), RangeError)
      hub.declareResizeAdoption(45)
      hub.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [{ topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.declared.bin") }])
      assert.throws(() => hub.adoptResourceDelta(41n, 6, 6000, 2048, 8192), RangeError)

      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("request_dedicated")), [])
      assert.deepEqual(dispatch.requests, [request])
      assert.equal(parameters.memoryMB, startup.memoryMB)
      assert.throws(() => hub.adoptResourceDelta(40n, 6, 6000, 2048, 8192), RangeError)
      const answers: Array<[string, () => void]> = [
         ["rejected_unspecified", () => hub.rejectResourceDelta(41n, "not now")],
         ["rejected_relaunch_required", () => hub.rejectResourceDelta(41n, "caches sized at start", sdk.ResourceDeltaReasonCode.RelaunchRequired)],
         ["rejected_below_allocated", () => hub.rejectResourceDelta(41n, "storage below allocated", sdk.ResourceDeltaReasonCode.BelowAllocated)],
         ["deferred", () => hub.deferResourceDelta(41n, "workers quiescing")],
         ["adopted", () => hub.adoptResourceDelta(41n, 5, 5000, 2048, 8192)]
      ]
      for (const [name, answer] of answers)
      {
         answer()
         assert.deepEqual(writtenFrames(transportPath), [resourceDeltaFrame(name)], name)
      }
      assert.deepEqual([parameters.logicalCores, parameters.memoryMB, parameters.storageMB, parameters.lowCPU, parameters.highCPU], [5, 2048, 8192, 2, 7])

      // A new connection: the ready frame, then the latest answer.
      hub.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [
         { topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.declared.bin") },
         resourceDeltaFrame("adopted")
      ])
      // The Neuron re-sends the pending request: same deltaId, same resize.
      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("request_dedicated")), [resourceDeltaFrame("adopted")])
      assert.equal(dispatch.requests.length, 1)
      // A reply-phase frame from the Neuron is ignored.
      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("deferred")), [])

      // A new deltaId replaces the pending one and clears the old answer.
      assert.deepEqual(hub.handleFrame(resourceDeltaFrame("request_shared")), [])
      assert.equal(dispatch.requests.length, 2)
      assert.throws(() => hub.adoptResourceDelta(41n, 5, 5000, 2048, 8192), RangeError)
      hub.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [{ topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.declared.bin") }])
      hub.adoptResourceDelta(42n, 2, 1500, 1024, 4096)
      const sharedAnswer = sdk.decodeResourceDeltaPayload(writtenFrames(transportPath)[0]!.payload)
      assert.deepEqual(sharedAnswer, { ...shared, phase: sdk.ResourceDeltaPhase.Adopted })
      assert.deepEqual([parameters.logicalCores, parameters.lowCPU, parameters.highCPU], [2, 2, 7])

      // Undeclared: the ready frame says so, the Neuron's step completes the
      // resize and the parameters follow the request.
      const undeclaredDispatch = new Dispatch()
      const undeclaredParameters = { ...startup }
      const undeclared = sdk.NeuronHub.borrowedTransport(undeclaredDispatch, undeclaredParameters, transport)
      undeclared.signalReady()
      assert.deepEqual(writtenFrames(transportPath), [{ topic: sdk.ContainerTopic.Healthy, payload: fixtureBytes("payload.healthy.undeclared.bin") }])
      assert.deepEqual(undeclared.handleFrame(resourceDeltaFrame("request_dedicated")), [])
      assert.equal(undeclaredDispatch.requests.length, 1)
      assert.deepEqual([undeclaredParameters.logicalCores, undeclaredParameters.memoryMB, undeclaredParameters.storageMB, undeclaredParameters.lowCPU, undeclaredParameters.highCPU], [6, 2048, 8192, 2, 7])
   }
   finally
   {
      fs.closeSync(transport)
      fs.rmSync(transportPath, { force: true })
   }
}

function testContainerParametersRejections(): void
{
   const startup = fixtureBytes("startup.container_parameters.full.bin")
   assert.equal(sdk.SDK_VERSION, "2.0.0")
   assert.equal(sdk.WIRE_SERIES, "WIRE_V3")
   assert.equal(sdk.WIRE_PROTOCOL_VERSION, 9)
   for (const magic of ["PRDPAR01", "PRDPAR02", "PRDPAR03", "PRDPBF03"])
   {
      const unsupported = Buffer.from(startup)
      unsupported.write(magic, 0, "ascii")
      assert.throws(() => sdk.decodeContainerParameters(unsupported), sdk.ProtocolError, magic)
   }
   assert.throws(() => sdk.decodeContainerParameters(startup.subarray(0, startup.length - 4)), sdk.ProtocolError, "missing task attempt")
   assert.throws(() => sdk.decodeContainerParameters(Buffer.concat([startup, Buffer.from([0])])), sdk.ProtocolError, "trailing byte")

   // Offsets in the canonical fixture: cgroup count at 34, its fd at 35, the
   // background child cgroup at 39, the name length at 55, own roles at 65,
   // the first own service role at 78.
   const mutated = (offset: number, value: number): Buffer => {
      const bytes = Buffer.from(startup)
      bytes[offset] = value
      return bytes
   }
   assert.equal(startup[34], 1)
   assert.equal(startup.readInt32LE(35), 7)
   assert.equal(startup.readInt32LE(39), 8)
   assert.equal(startup[55], 9)
   assert.equal(startup[65], 0x16)
   assert.equal(startup[78], sdk.ServiceRole.Clients)
   assert.throws(() => sdk.decodeContainerParameters(mutated(34, 65)), sdk.ProtocolError, "65 cgroups")
   assert.throws(() => sdk.decodeContainerParameters(mutated(35, 2)), sdk.ProtocolError, "cgroup fd 2")
   assert.throws(() => sdk.decodeContainerParameters(mutated(39, 2)), sdk.ProtocolError, "background fd 2")
   assert.throws(() => sdk.decodeContainerParameters(mutated(55, 0)), sdk.ProtocolError, "empty name")
   assert.throws(() => sdk.decodeContainerParameters(mutated(56, 0x20)), sdk.ProtocolError, "name byte")
   assert.throws(() => sdk.decodeContainerParameters(mutated(65, 0x17)), sdk.ProtocolError, "own roles bit 0")
   assert.throws(() => sdk.decodeContainerParameters(mutated(65, 0x56)), sdk.ProtocolError, "own roles bit 6")
   assert.throws(() => sdk.decodeContainerParameters(mutated(78, 0)), sdk.ProtocolError, "own service role 0")
   assert.throws(() => sdk.decodeContainerParameters(mutated(78, 6)), sdk.ProtocolError, "own service role 6")
}

// Every shared malformed fixture must be rejected by the decoder it targets.
function testMalformedFixtures(): void
{
   const manifest = JSON.parse(fixtureBytes("manifest.json").toString("utf8")) as {
      manifestVersion: number
      fixtureCorpusVersion: number
      wireSeries: string
      wireProtocolVersion: number
      malformed: Array<{ decoder: string, file: string, name: string, size: number }>
   }
   const decoders: Record<string, (bytes: Buffer) => unknown> = {
      pairingPayload: sdk.decodePairingPayload,
      containerParameters: sdk.decodeContainerParameters,
      singleHolderNotice: sdk.decodeSingleHolderNotice,
      statefulMemberRetiredNotice: sdk.decodeStatefulMemberRetirementPayload,
      pairingHandoverNotice: sdk.decodePairingHandoverNotice,
      fleetClustersNotice: sdk.decodeFleetClustersNotice,
   }
   assert.equal(manifest.manifestVersion, 2)
   assert.equal(manifest.fixtureCorpusVersion, 12)
   assert.equal(manifest.wireSeries, sdk.WIRE_SERIES)
   assert.equal(manifest.wireProtocolVersion, sdk.WIRE_PROTOCOL_VERSION)
   assert.ok(manifest.malformed.length > 0)
   for (const entry of manifest.malformed)
   {
      const decode = decoders[entry.decoder]
      assert.ok(decode, `unknown malformed decoder ${entry.decoder}`)
      const bytes = fixtureBytes(entry.file)
      assert.equal(bytes.length, entry.size, entry.name)
      assert.throws(() => decode(bytes), sdk.ProtocolError, entry.name)
   }
}

// The raw descriptor behind a Node socket or server, to hand to a child.
function handleFD(value: net.Socket | net.Server): number
{
   const fd = (value as unknown as { _handle?: { fd?: number } })._handle?.fd
   assert.ok(typeof fd === "number" && fd >= 0)
   return fd
}

class ChildLines
{
   private readonly lines: unknown[] = []
   private readonly waiters: ((value: unknown) => void)[] = []
   private partial = ""

   constructor(child: ChildProcess)
   {
      child.stdout!.setEncoding("utf8")
      child.stdout!.on("data", (chunk: string) => {
         this.partial += chunk
         let newline = this.partial.indexOf("\n")
         while (newline >= 0)
         {
            const value = JSON.parse(this.partial.slice(0, newline)) as unknown
            this.partial = this.partial.slice(newline + 1)
            const waiter = this.waiters.shift()
            if (waiter === undefined) this.lines.push(value)
            else waiter(value)
            newline = this.partial.indexOf("\n")
         }
      })
      // A child that dies early ends its output; report that instead of hanging.
      child.stdout!.on("end", () => {
         const waiter = this.waiters.shift()
         if (waiter === undefined) this.lines.push({ stdoutEnded: true })
         else waiter({ stdoutEnded: true })
      })
   }

   next(): Promise<unknown>
   {
      if (this.lines.length > 0) return Promise.resolve(this.lines.shift())
      return new Promise((resolve) => { this.waiters.push(resolve) })
   }
}

// Reads whole control frames from the Neuron end of a container stream.
class NeuronEnd
{
   readonly socket: net.Socket
   private readonly decoder = new sdk.FrameDecoder()
   private readonly frames: sdk.MessageFrame[] = []
   private waiter: (() => void) | null = null
   ended = false

   constructor(socket: net.Socket)
   {
      this.socket = socket
      socket.on("data", (chunk: Buffer) => {
         this.frames.push(...this.decoder.feed(chunk))
         this.wake()
      })
      socket.on("end", () => { this.ended = true; this.wake() })
      socket.on("error", () => { this.ended = true; this.wake() })
   }

   private wake(): void
   {
      const waiter = this.waiter
      this.waiter = null
      waiter?.()
   }

   async next(): Promise<sdk.MessageFrame>
   {
      for (;;)
      {
         const frame = this.frames.shift()
         if (frame !== undefined) return frame
         assert.ok(!this.ended, "neuron stream ended before the expected frame")
         await new Promise<void>((resolve) => { this.waiter = resolve })
      }
   }

   send(topic: sdk.ContainerTopic, payload: Uint8Array = Buffer.alloc(0)): void
   {
      this.socket.write(sdk.buildMessageFrame(topic, payload))
   }
}

async function listenUnix(socketPath: string, pauseOnConnect = false): Promise<net.Server>
{
   const server = net.createServer({ pauseOnConnect })
   await new Promise<void>((resolve, reject) => {
      server.once("error", reject)
      server.listen(socketPath, () => resolve())
   })
   return server
}

async function connectUnix(socketPath: string): Promise<net.Socket>
{
   return await new Promise((resolve, reject) => {
      const socket = net.createConnection(socketPath)
      socket.once("error", reject)
      socket.once("connect", () => resolve(socket))
   })
}

interface ContainerChild
{
   child: ChildProcess
   lines: ChildLines
   neuron: NeuronEnd
   // The Neuron end of a second container stream (fd 5), when asked for.
   second: NeuronEnd | null
   exit: Promise<number | null>
}

// Starts tests/async_neuron_child.ts with one connected Neuron stream as fd 4
// and, when given, a listening socket as fd 3 named by PRODIGY_NEURON_LISTENER_FD.
async function startContainerChild(
   dir: string,
   mode: string,
   listener: net.Server | net.Socket | null = null,
   extraArgs: string[] = [],
   secondStream = false): Promise<ContainerChild>
{
   const [neuronSocket, containerSocket] = await streamPair(dir, `${mode}.pair.sock`)
   const second = secondStream ? await streamPair(dir, `${mode}.second.sock`) : null
   const env = { ...process.env }
   delete env.PRODIGY_NEURON_LISTENER_FD
   if (listener !== null) env.PRODIGY_NEURON_LISTENER_FD = "3"
   const stdio: ("ignore" | "pipe" | "inherit" | number)[] =
      ["ignore", "pipe", "inherit", listener === null ? "ignore" : handleFD(listener), handleFD(containerSocket)]
   if (second !== null) stdio.push(handleFD(second[1]))
   const child = spawn(process.execPath, ["--experimental-strip-types", path.join(TEST_DIR, "async_neuron_child.ts"), mode, ...extraArgs], {
      env,
      stdio,
   })
   containerSocket.destroy()
   second?.[1].destroy()
   const exit = new Promise<number | null>((resolve) => { child.once("exit", (code) => resolve(code)) })
   return {
      child,
      lines: new ChildLines(child),
      neuron: new NeuronEnd(neuronSocket),
      second: second === null ? null : new NeuronEnd(second[0]),
      exit,
   }
}

// A connected unix stream: [the Neuron's end, the container's end].
async function streamPair(dir: string, name: string): Promise<[net.Socket, net.Socket]>
{
   const pairPath = path.join(dir, name)
   const pairServer = await listenUnix(pairPath, true)
   const accepted = new Promise<net.Socket>((resolve) => { pairServer.once("connection", resolve) })
   const neuronSocket = await connectUnix(pairPath)
   const containerSocket = await accepted
   pairServer.close()
   return [neuronSocket, containerSocket]
}

async function testAsyncNeuronBackpressure(dir: string): Promise<void>
{
   const run = await startContainerChild(dir, "backpressure")
   // Do not drain until the container has queued 2 MiB, far past the socket buffer.
   run.neuron.socket.pause()
   assert.deepEqual(await run.lines.next(), { queued: 128 })
   run.neuron.socket.resume()
   for (let frame = 0; frame < 128; frame += 1)
   {
      const received = await run.neuron.next()
      assert.equal(received.topic, sdk.ContainerTopic.Statistics)
      const metrics = sdk.decodeMetricPairs(received.payload)
      assert.equal(metrics.length, 1024)
      assert.deepEqual(metrics[1023], { key: 1023n, value: 3069n })
   }
   run.neuron.socket.end()
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Closed })
   assert.equal(await run.exit, 0)
}

async function testAsyncNeuronShutdownReset(dir: string): Promise<void>
{
   const run = await startContainerChild(dir, "shutdown-reset")
   run.neuron.socket.pause()
   run.neuron.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   assert.deepEqual(await run.lines.next(), { sent: true })
   await new Promise((resolve) => setTimeout(resolve, 50))
   // Unread container bytes make the close a reset on the container side.
   run.neuron.socket.destroy()
   assert.deepEqual(await run.lines.next(), { alive: true })
   assert.equal(await run.exit, 0)
}

// The Neuron ends the stream only after the container has exited, so the
// container must exit by itself, and not before its last frames are sent.
async function testAsyncNeuronShutdownExit(dir: string): Promise<void>
{
   const run = await startContainerChild(dir, "shutdown-exit")
   run.neuron.socket.pause()
   run.neuron.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   assert.deepEqual(await run.lines.next(), { queued: 128 })
   await new Promise((resolve) => setTimeout(resolve, 200))
   assert.equal(run.child.exitCode, null)
   run.neuron.socket.resume()
   for (let frame = 0; frame < 128; frame += 1)
   {
      const received = await run.neuron.next()
      assert.equal(received.topic, sdk.ContainerTopic.Statistics)
      assert.deepEqual(sdk.decodeMetricPairs(received.payload)[1023], { key: 1023n, value: 3069n })
   }
   const timer = setTimeout(() => { run.child.kill("SIGKILL") }, 10_000)
   assert.equal(await run.exit, 0)
   clearTimeout(timer)
}

async function testAsyncNeuronClosedWrite(dir: string): Promise<void>
{
   const run = await startContainerChild(dir, "closed-write", null, [dir])
   run.neuron.socket.end()
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Closed })
   assert.deepEqual(await run.lines.next(), { threw: "ProtocolError", fileBytes: 0 })
   assert.equal(await run.exit, 0)
}

async function testAsyncNeuronCredentialsAckOrder(dir: string): Promise<void>
{
   const run = await startContainerChild(dir, "credentials")
   assert.deepEqual(await run.lines.next(), { attached: true })
   const refresh = fixtureBytes("payload.credentials_refresh.full.bin")
   run.neuron.send(sdk.ContainerTopic.CredentialsRefresh, refresh)
   const applied = await run.neuron.next()
   assert.equal(applied.topic, sdk.ContainerTopic.Statistics)
   assert.deepEqual(sdk.decodeMetricPairs(applied.payload), [{ key: 77n, value: 1n }])
   assert.deepEqual(await run.neuron.next(), { topic: sdk.ContainerTopic.CredentialsRefresh, payload: Buffer.alloc(0) })
   run.neuron.send(sdk.ContainerTopic.CredentialsRefresh, refresh)
   assert.deepEqual(await run.lines.next(), { error: "apply failed" })
   assert.equal(await run.exit, 0)
   // The stream ends with no ack for the refresh the application failed to apply.
   await assert.rejects(run.neuron.next())
}

async function testAsyncNeuronRuntimeReady(dir: string): Promise<void>
{
   const run = await startContainerChild(dir, "runtime-ready")
   assert.deepEqual(await run.lines.next(), { signalled: true })
   assert.deepEqual(await run.neuron.next(), { topic: sdk.ContainerTopic.RuntimeReady, payload: Buffer.alloc(0) })
   assert.equal((await run.neuron.next()).topic, sdk.ContainerTopic.Healthy)
   run.neuron.socket.end()
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Closed })
   assert.equal(await run.exit, 0)
   await assert.rejects(run.neuron.next())
}

async function testAsyncNeuronReattach(dir: string): Promise<void>
{
   const listenerPath = path.join(dir, "neuron.listener.sock")
   const listener = await listenUnix(listenerPath)
   const run = await startContainerChild(dir, "reattach", listener)
   // Closing a Node unix server unlinks the path it bound: move the bound
   // socket aside first, so the child's inherited listener stays reachable.
   const reachablePath = `${listenerPath}.reachable`
   fs.renameSync(listenerPath, reachablePath)
   listener.close()

   assert.deepEqual(await run.lines.next(), { signalled: true })
   const declared = fixtureBytes("payload.healthy.declared.bin")
   assert.deepEqual(await run.neuron.next(), { topic: sdk.ContainerTopic.Healthy, payload: declared })
   assert.deepEqual(await run.neuron.next(), { topic: sdk.ContainerTopic.RuntimeReady, payload: Buffer.alloc(0) })

   // The old Neuron dies mid-frame: half a ping, then the end of its stream.
   const ping = sdk.buildMessageFrame(sdk.ContainerTopic.Ping)
   run.neuron.socket.end(ping.subarray(0, 5))
   await new Promise((resolve) => setTimeout(resolve, 100))

   const restarted = new NeuronEnd(await connectUnix(reachablePath))
   assert.deepEqual(await restarted.next(), { topic: sdk.ContainerTopic.Healthy, payload: declared })
   assert.deepEqual(await restarted.next(), { topic: sdk.ContainerTopic.RuntimeReady, payload: Buffer.alloc(0) })
   restarted.send(sdk.ContainerTopic.Ping)
   assert.deepEqual(await restarted.next(), { topic: sdk.ContainerTopic.Ping, payload: Buffer.alloc(0) })

   // After stop, the end of the stream ends the container: no re-attach.
   restarted.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   assert.deepEqual(await run.lines.next(), { listenerOpen: true })
   restarted.socket.end()
   assert.equal(await run.exit, 0)
   await assert.rejects(connectUnix(reachablePath))
}

async function testAsyncNeuronReattachQueued(dir: string): Promise<void>
{
   const listenerPath = path.join(dir, "queued.listener.sock")
   const listener = await listenUnix(listenerPath)
   const run = await startContainerChild(dir, "reattach-queued", listener, [dir])
   const reachablePath = `${listenerPath}.reachable`
   fs.renameSync(listenerPath, reachablePath)
   listener.close()

   assert.deepEqual(await run.lines.next(), { signalled: true })
   const declared = fixtureBytes("payload.healthy.declared.bin")
   assert.deepEqual(await run.neuron.next(), { topic: sdk.ContainerTopic.Healthy, payload: declared })
   assert.deepEqual(await run.neuron.next(), { topic: sdk.ContainerTopic.RuntimeReady, payload: Buffer.alloc(0) })

   // The Neuron goes away; the container writes while no stream is open.
   run.neuron.socket.end()
   await new Promise((resolve) => setTimeout(resolve, 100))
   fs.writeFileSync(path.join(dir, "stream-lost"), "")
   assert.deepEqual(await run.lines.next(), { queued: true })

   // The replay comes first, then what was written meanwhile, once.
   const restarted = new NeuronEnd(await connectUnix(reachablePath))
   assert.deepEqual(await restarted.next(), { topic: sdk.ContainerTopic.Healthy, payload: declared })
   assert.deepEqual(await restarted.next(), { topic: sdk.ContainerTopic.RuntimeReady, payload: Buffer.alloc(0) })
   const statistics = await restarted.next()
   assert.equal(statistics.topic, sdk.ContainerTopic.Statistics)
   assert.deepEqual(sdk.decodeMetricPairs(statistics.payload), [{ key: 9n, value: 10n }])
   restarted.send(sdk.ContainerTopic.Ping)
   assert.deepEqual(await restarted.next(), { topic: sdk.ContainerTopic.Ping, payload: Buffer.alloc(0) })

   restarted.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   restarted.socket.end()
   assert.equal(await run.exit, 0)
}

// The next Neuron is asked and hears the declaration again, but not a
// confirmation made while no Neuron stream was open.
async function testAsyncNeuronPairingHandover(dir: string): Promise<void>
{
   const listenerPath = path.join(dir, "handover.sock")
   const listener = await listenUnix(listenerPath)
   const run = await startContainerChild(dir, "pairing-handover", listener, [dir])
   const reachablePath = `${listenerPath}.reachable`
   fs.renameSync(listenerPath, reachablePath)
   listener.close()

   const ping = { topic: sdk.ContainerTopic.Ping, payload: Buffer.alloc(0) }
   const capabilities = Buffer.from([7, 0, 0, 0, 0, 0, 0, 0])
   const declare = { topic: sdk.ContainerTopic.PairingHandover, payload: Buffer.alloc(0) }
   const notice = fixtureBytes("payload.pairing_handover.notice.bin")
   const noticed = { retiring: "0102030405060708090a0b0c0d0e0f10", replacement: "1112131415161718191a1b1c1d1e1f20", deadlineMs: 30000 }
   assert.deepEqual(await run.neuron.next(), ping)
   run.neuron.send(sdk.ContainerTopic.Pong, capabilities)
   assert.deepEqual(await run.neuron.next(), declare)
   run.neuron.send(sdk.ContainerTopic.PairingHandover, notice)
   assert.deepEqual(await run.lines.next(), noticed)

   run.neuron.socket.end()
   await new Promise((resolve) => setTimeout(resolve, 100))
   fs.writeFileSync(path.join(dir, "handover-stream-lost"), "")
   assert.deepEqual(await run.lines.next(), { queued: true })

   const restarted = new NeuronEnd(await connectUnix(reachablePath))
   assert.deepEqual(await restarted.next(), ping)
   assert.equal((await restarted.next()).topic, sdk.ContainerTopic.Statistics)
   restarted.send(sdk.ContainerTopic.Pong, capabilities)
   assert.deepEqual(await restarted.next(), declare)
   restarted.send(sdk.ContainerTopic.PairingHandover, notice)
   assert.deepEqual(await run.lines.next(), noticed)
   assert.deepEqual(await restarted.next(), sdk.parseMessageFrame(fixtureBytes("frame.pairing_handover.confirm.bin")))

   restarted.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   restarted.socket.end()
   assert.equal(await run.exit, 0)
}

// The next Neuron hears no progress report made while no Neuron stream was
// open, and none before its own fleet notice.
async function testAsyncNeuronFleetClusters(dir: string): Promise<void>
{
   const listenerPath = path.join(dir, "fleet.sock")
   const listener = await listenUnix(listenerPath)
   const run = await startContainerChild(dir, "fleet-clusters", listener, [dir])
   const reachablePath = `${listenerPath}.reachable`
   fs.renameSync(listenerPath, reachablePath)
   listener.close()

   const notice = fixtureBytes("payload.fleet_clusters.three.bin")
   const report = sdk.parseMessageFrame(fixtureBytes("frame.cousin_progress.sending.bin"))
   const noticed = { localTag: 23, latest: true, tags: [7, 23, 200] }
   run.neuron.send(sdk.ContainerTopic.FleetClusters, notice)
   assert.deepEqual(await run.lines.next(), noticed)
   assert.deepEqual(await run.neuron.next(), report)

   run.neuron.socket.end()
   await new Promise((resolve) => setTimeout(resolve, 100))
   fs.writeFileSync(path.join(dir, "fleet-stream-lost"), "")
   assert.deepEqual(await run.lines.next(), { queued: true })

   const restarted = new NeuronEnd(await connectUnix(reachablePath))
   assert.equal((await restarted.next()).topic, sdk.ContainerTopic.Statistics)
   restarted.send(sdk.ContainerTopic.FleetClusters, notice)
   assert.deepEqual(await run.lines.next(), noticed)
   assert.deepEqual(await restarted.next(), report)

   restarted.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   restarted.socket.end()
   assert.equal(await run.exit, 0)
}

// AsyncNeuron construction listens on PRODIGY_NEURON_LISTENER_FD and fails
// for a socket that is not listening or not AF_UNIX (Node cannot getsockopt).
async function testAsyncNeuronListenerValidation(dir: string): Promise<void>
{
   const unixListener = await listenUnix(path.join(dir, "validation.sock"))
   const valid = await startContainerChild(dir, "construct", unixListener)
   assert.deepEqual(await valid.lines.next(), { constructed: true })
   assert.equal(await valid.exit, 0)

   // A connected AF_UNIX stream socket, not a listener.
   const accepted = new Promise<net.Socket>((resolve) => { unixListener.once("connection", resolve) })
   const connected = await connectUnix(path.join(dir, "validation.sock"))
   const notListening = await startContainerChild(dir, "construct", connected)
   const notListeningLine = await notListening.lines.next() as { error?: string }
   assert.match(notListeningLine.error ?? "", /^ProtocolError: .*PRODIGY_NEURON_LISTENER_FD/)
   assert.equal(await notListening.exit, 1)
   connected.destroy()
   ;(await accepted).destroy()
   unixListener.close()

   // A listening TCP socket, not AF_UNIX.
   const tcpListener = net.createServer()
   await new Promise<void>((resolve) => { tcpListener.listen(0, "127.0.0.1", () => resolve()) })
   const tcp = await startContainerChild(dir, "construct", tcpListener)
   const tcpLine = await tcp.lines.next() as { error?: string }
   assert.match(tcpLine.error ?? "", /^ProtocolError: .*PRODIGY_NEURON_LISTENER_FD/)
   assert.equal(await tcp.exit, 1)
   tcpListener.close()
}

// Frames held while no Neuron stream is open are bounded: once
// MAX_HELD_FRAME_BYTES of them are held, a write throws and holds nothing.
async function testAsyncNeuronHeldFrameBound(dir: string): Promise<void>
{
   const heldBound = 16 * 1024 * 1024
   const listenerPath = path.join(dir, "bound.listener.sock")
   const listener = await listenUnix(listenerPath)
   const boundDir = fs.mkdtempSync(path.join(dir, "bound-"))
   const run = await startContainerChild(dir, "held-bound", listener, [boundDir])
   const reachablePath = `${listenerPath}.reachable`
   fs.renameSync(listenerPath, reachablePath)
   listener.close()

   assert.deepEqual(await run.lines.next(), { attached: true })
   run.neuron.socket.end()
   await new Promise((resolve) => setTimeout(resolve, 100))
   fs.writeFileSync(path.join(boundDir, "stream-lost"), "")
   const frameBytes = sdk.buildMessageFrame(sdk.ContainerTopic.Statistics, Buffer.alloc(16 * 1024)).length
   const expected = Math.floor(heldBound / frameBytes)
   assert.deepEqual(await run.lines.next(), { accepted: expected, threw: "ProtocolError" })
   assert.equal(sdk.MAX_HELD_FRAME_BYTES, heldBound)

   // The next Neuron receives exactly the frames that were held.
   const restarted = new NeuronEnd(await connectUnix(reachablePath))
   for (let frame = 0; frame < expected; frame += 1)
   {
      assert.equal((await restarted.next()).topic, sdk.ContainerTopic.Statistics)
   }
   restarted.send(sdk.ContainerTopic.Ping)
   assert.deepEqual(await restarted.next(), { topic: sdk.ContainerTopic.Ping, payload: Buffer.alloc(0) })
   restarted.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   restarted.socket.end()
   assert.equal(await run.exit, 0)
}

// Two AsyncNeurons in turn on one listener: after the first finishes, a
// restarted Neuron's connection reaches the second, never the first.
async function testAsyncNeuronSequentialListener(dir: string): Promise<void>
{
   const listenerPath = path.join(dir, "sequential.listener.sock")
   const listener = await listenUnix(listenerPath)
   const run = await startContainerChild(dir, "sequential", listener, [], true)
   const reachablePath = `${listenerPath}.reachable`
   fs.renameSync(listenerPath, reachablePath)
   listener.close()

   assert.deepEqual(await run.lines.next(), { attached: true })
   run.neuron.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { first: sdk.NeuronEvent.Shutdown })
   run.neuron.socket.end()
   assert.deepEqual(await run.lines.next(), { second: true })
   assert.equal((await run.second!.next()).topic, sdk.ContainerTopic.Healthy)
   run.second!.socket.end()
   await new Promise((resolve) => setTimeout(resolve, 100))

   const restarted = new NeuronEnd(await connectUnix(reachablePath))
   const replay = await restarted.next().catch(() => null)
   assert.ok(replay !== null, "the restarted Neuron's connection did not reach the live AsyncNeuron")
   assert.equal(replay.topic, sdk.ContainerTopic.Healthy)
   restarted.send(sdk.ContainerTopic.Stop)
   assert.deepEqual(await run.lines.next(), { event: sdk.NeuronEvent.Shutdown })
   restarted.socket.end()
   assert.equal(await run.exit, 0)
}

// The listener is claimed by the AsyncNeuron that attaches: a construction
// that throws after the listener was validated, or an AsyncNeuron that is
// built and never attached, leaves it free for the next one.
async function testAsyncNeuronUnclaimedListener(dir: string): Promise<void>
{
   const unixListener = await listenUnix(path.join(dir, "unclaimed.sock"))
   const run = await startContainerChild(dir, "unclaimed", unixListener, [], true)
   const lines: unknown[] = []
   for (let index = 0; index < 3; index += 1)
   {
      const line = await run.lines.next()
      lines.push(line)
      if (typeof line === "object" && line !== null && ("error" in line || "stdoutEnded" in line)) break
   }
   assert.deepEqual(lines, [{ fileStream: "TypeError" }, { abandoned: true }, { attached: true }])
   assert.equal(await run.exit, 0)
   run.second!.socket.destroy()
   run.neuron.socket.destroy()
   unixListener.close()
}

// Inside a node:cluster worker a valid listener is accepted: the listen on
// the inherited descriptor is local and synchronous, not routed to the primary.
async function testAsyncNeuronClusterWorker(dir: string): Promise<void>
{
   const unixListener = await listenUnix(path.join(dir, "cluster.sock"))
   const run = await startContainerChild(dir, "cluster", unixListener)
   assert.deepEqual(await run.lines.next(), { constructed: true })
   assert.equal(await run.exit, 0)
   unixListener.close()
}

function testNeuronListenerDiscovery(dir: string, parameters: sdk.ContainerParameters): Promise<void>
{
   assert.equal(sdk.neuronListenerFDFromEnvironment({}), null)
   assert.equal(sdk.neuronListenerFDFromEnvironment({ PRODIGY_NEURON_LISTENER_FD: "" }), null)
   for (const text of ["abc", "-1", "3x", "99999999999"])
   {
      assert.throws(() => sdk.neuronListenerFDFromEnvironment({ PRODIGY_NEURON_LISTENER_FD: text }), sdk.ProtocolError, text)
   }
   const file = fs.openSync(path.join(dir, "not-a-socket"), "w")
   assert.throws(() => sdk.neuronListenerFDFromEnvironment({ PRODIGY_NEURON_LISTENER_FD: String(file) }), sdk.ProtocolError)
   fs.closeSync(file)
   assert.throws(() => sdk.neuronListenerFDFromEnvironment({ PRODIGY_NEURON_LISTENER_FD: String(file) }), sdk.ProtocolError)

   return listenUnix(path.join(dir, "discovery.sock")).then((server) => {
      const fd = handleFD(server)
      assert.equal(sdk.neuronListenerFDFromEnvironment({ PRODIGY_NEURON_LISTENER_FD: String(fd) }), fd)
      server.close()

      // A blocking hub latches ready and runtimeReady and replays both, in
      // order, on the stream it adopts after the old one ended.
      const first = path.join(dir, "first-stream")
      const second = path.join(dir, "second-stream")
      const hub = new sdk.NeuronHub(new sdk.DefaultDispatch(), parameters, fs.openSync(first, "w"), true, { listenerFD: null })
      assert.equal(hub.listenerFD, null)
      assert.deepEqual(hub.reattachFrames(), [])
      hub.signalRuntimeReady()
      hub.signalReady()
      hub.adoptNeuronFD(fs.openSync(second, "w"))
      assert.deepEqual(writtenFrames(second).map((frame) => frame.topic), [sdk.ContainerTopic.Healthy, sdk.ContainerTopic.RuntimeReady])
      assert.equal(hub.stopReceived, false)
      hub.handleFrame({ topic: sdk.ContainerTopic.Stop, payload: Buffer.alloc(0) })
      assert.equal(hub.stopReceived, true)
      hub.close()

      // runForever returns at stop, leaving the frames after it unread.
      const stopThenPing = path.join(dir, "stop-then-ping")
      const ping = sdk.buildMessageFrame(sdk.ContainerTopic.Ping)
      fs.writeFileSync(stopThenPing, Buffer.concat([sdk.buildMessageFrame(sdk.ContainerTopic.Stop), ping]))
      const stopFD = fs.openSync(stopThenPing, "r")
      const stopping = new sdk.NeuronHub(new sdk.DefaultDispatch(), parameters, stopFD, false, { listenerFD: null })
      const returned: void = stopping.runForever()
      assert.equal(returned, undefined)
      assert.equal(stopping.stopReceived, true)
      const rest = Buffer.alloc(ping.length + 1)
      assert.equal(fs.readSync(stopFD, rest), ping.length)
      assert.deepEqual(rest.subarray(0, ping.length), ping)
      fs.closeSync(stopFD)
   })
}

// A Neuron sends a ping and stop and closes the stream. The answer to the ping
// cannot be written, but stop is still there to read.
async function testFramesBeforeAClosedStream(dir: string): Promise<void>
{
   const socketPath = path.join(dir, "closed-stream.sock")
   const server = await listenUnix(socketPath, true)
   const connected = new Promise<net.Socket>((resolve) => { server.once("connection", resolve) })
   const neuron = await connectUnix(socketPath)
   const container = await connected
   neuron.write(Buffer.concat([
      sdk.buildMessageFrame(sdk.ContainerTopic.Ping),
      sdk.buildMessageFrame(sdk.ContainerTopic.Stop)
   ]))
   await new Promise<void>((resolve) => {
      neuron.once("close", () => { resolve() })
      neuron.destroySoon()
   })
   const parameters = sdk.decodeContainerParameters(fixtureBytes("startup.container_parameters.full.bin"))
   const hub = new sdk.NeuronHub(new sdk.DefaultDispatch(), parameters, handleFD(container), false, { listenerFD: null })
   hub.runForever()
   assert.equal(hub.stopReceived, true)
   container.destroy()
   server.close()
}

// A subscriber that gives up ends its process, so that its container starts
// again. The Neuron keeps the stream and the listener open all the time.
async function testMeshProcessEndsAtItsDeadline(dir: string): Promise<void>
{
   const [neuronSocket, containerSocket] = await streamPair(dir, "mesh.pair.sock")
   const listener = await listenUnix(path.join(dir, "mesh.listener.sock"))
   const parametersPath = path.join(dir, "mesh.parameters")
   fs.writeFileSync(parametersPath, encodeCurrentDemoContainerParameters())
   const parameters = fs.openSync(parametersPath, "r")
   // The child's timers run a hundred times faster, so its 45 s take 0.45 s.
   const fastTimers = "const wait = globalThis.setTimeout; globalThis.setTimeout = (run, ms, ...args) => wait(run, ms / 100, ...args)"
   const env = { ...process.env, PRODIGY_NEURON_LISTENER_FD: "3", PRODIGY_PARAMS_FD: "4" }
   const child = spawn(process.execPath, ["--experimental-strip-types", "--import", `data:text/javascript,${encodeURIComponent(fastTimers)}`,
      path.join(TEST_DIR, "..", "examples", "mesh_pingpong.ts")], {
      env,
      // The demo parameters name fd 9 as the Neuron stream.
      stdio: ["ignore", "inherit", "pipe", handleFD(listener), parameters, "ignore", "ignore", "ignore", "ignore", handleFD(containerSocket)],
   })
   containerSocket.destroy()
   fs.closeSync(parameters)
   let errors = ""
   child.stderr!.on("data", (chunk: Buffer) => { errors += chunk.toString("utf8") })
   const neuron = new NeuronEnd(neuronSocket)
   neuron.send(sdk.ContainerTopic.SubscriptionPairing, sdk.encodePairingPayload(
      { ...demoSubscriptionPairing(), peerApplicationName: "TypeScriptMeshPingPongAdvertiser" }))
   const timer = setTimeout(() => { child.kill("SIGKILL") }, 10_000)
   const [code] = await once(child, "close")
   clearTimeout(timer)
   assert.match(errors, /mesh subscriber timed out/)
   assert.equal(code, 1)
   neuronSocket.destroy()
   listener.close()
}

async function testAsyncNeuron(): Promise<void>
{
   const dir = fs.mkdtempSync(path.join(os.tmpdir(), "prodigy-sdk-async-"))
   try
   {
      await testAsyncNeuronBackpressure(dir)
      await testAsyncNeuronShutdownReset(dir)
      await testAsyncNeuronShutdownExit(dir)
      await testAsyncNeuronClosedWrite(dir)
      await testAsyncNeuronCredentialsAckOrder(dir)
      await testAsyncNeuronRuntimeReady(dir)
      await testNeuronListenerDiscovery(dir, sdk.decodeContainerParameters(fixtureBytes("startup.container_parameters.full.bin")))
      await testFramesBeforeAClosedStream(dir)
      await testAsyncNeuronReattach(dir)
      await testAsyncNeuronReattachQueued(dir)
      await testAsyncNeuronPairingHandover(dir)
      await testAsyncNeuronFleetClusters(dir)
      await testAsyncNeuronListenerValidation(dir)
      await testAsyncNeuronClusterWorker(dir)
      await testAsyncNeuronSequentialListener(dir)
      await testAsyncNeuronUnclaimedListener(dir)
      await testAsyncNeuronHeldFrameBound(dir)
      await testMeshProcessEndsAtItsDeadline(dir)
   }
   finally
   {
      fs.rmSync(dir, { recursive: true, force: true })
   }
}

async function testMeshDeadlineSurvivesWithdrawal(): Promise<void>
{
   const parameters = sdk.decodeContainerParameters(encodeCurrentDemoContainerParameters())
   const reactor = new sdk.Reactor<Event>()
   const sink = reactor.sink()
   const dispatch = new PairingDispatch(() => {})
   const hub = new sdk.NeuronHub(dispatch, parameters, 0, false, { listenerFD: null, write: () => {} })
   const subscriber = new MeshPingPong(parameters, dispatch, sink, "::1")
   const pairing = { ...demoSubscriptionPairing(), peerApplicationName: "TypeScriptMeshPingPongAdvertiser" }
   mock.timers.enable({ apis: ["setTimeout"] })
   try
   {
      await subscriber.start()
      dispatch.subscriptionPairing(hub, pairing)
      dispatch.subscriptionPairing(hub, { ...pairing, activate: false })
      subscriber.refresh()
      mock.timers.tick(45_001)
      sink.app(Event.PairingsChanged) // Bound the check if the timer never fired.
      await assert.rejects(reactor.next(), /mesh subscriber timed out/)
   }
   finally
   {
      await subscriber.close()
      mock.timers.reset()
   }
}

async function testMeshSubscriber(withdraw: boolean): Promise<void>
{
   const parameters = sdk.decodeContainerParameters(encodeCurrentDemoContainerParameters())
   const reactor = new sdk.Reactor<Event>()
   const sink = reactor.sink()
   const dispatch = new PairingDispatch(() => sink.app(Event.PairingsChanged))
   const hub = new sdk.NeuronHub(dispatch, parameters, 0, false, { listenerFD: null, write: () => {} })
   const subscriber = new MeshPingPong(parameters, dispatch, sink, "::1")
   const first = {
      ...demoSubscriptionPairing(),
      peerApplicationName: "TypeScriptMeshPingPongAdvertiser",
      address: new sdk.U128(Buffer.from("00000000000000000000000000000001", "hex")),
   }
   const second = { ...first, secret: withdraw ? first.secret : new sdk.U128(Buffer.alloc(16, 2)) }
   let attempts = 0
   const stalled = net.createServer((socket) => {
      attempts += 1
      socket.resume()
      if (withdraw)
      {
         dispatch.subscriptionPairing(hub, { ...first, activate: false })
      }
      dispatch.subscriptionPairing(hub, second)
   })
   const advertiser = net.createServer((socket) => {
      void servePingPong(socket, sdk.AegisSession.fromAdvertisement(second))
         .catch((error) => sink.error(error)).finally(() => socket.destroy())
   })

   const timer = setTimeout(() => sink.error(new Error("subscriber stalled")), withdraw ? 1000 : 4000)
   try
   {
      stalled.listen(0, "::1")
      advertiser.listen(0, "::1")
      await Promise.all([once(stalled, "listening"), once(advertiser, "listening")])
      first.port = (stalled.address() as net.AddressInfo).port
      second.port = (advertiser.address() as net.AddressInfo).port
      await subscriber.start()
      dispatch.subscriptionPairing(hub, first)
      while ((await reactor.next()).app !== Event.MeshReady)
      {
         subscriber.refresh()
      }
      assert.equal(attempts, 1)
   }
   finally
   {
      clearTimeout(timer)
      await subscriber.close()
      stalled.close()
      advertiser.close()
   }
}

async function main(): Promise<void>
{
   const bundle = sdk.decodeCredentialBundle(fixtureBytes("startup.credential_bundle.full.bin"))
   assert.equal(bundle.bundleGeneration, 101n)
   assert.equal(bundle.tlsIdentities[0]?.name, "demo-cert")
   assert.equal(bundle.apiCredentials[0]?.metadata.get("scope"), "demo")
   assert.equal(bundle.tlsResumptionSnapshots.length, 1)
   assert.equal(bundle.tlsResumptionSnapshots[0]?.generation, 103n)
   assert.equal(bundle.tlsResumptionSnapshots[0]?.wormholeName, "public-api-quic")
   assert.equal(bundle.tlsResumptionSnapshots[0]?.keyRing.length, 1)

   const delta = sdk.decodeCredentialDelta(fixtureBytes("startup.credential_delta.full.bin"))
   assert.equal(delta.bundleGeneration, 102n)
   assert.deepEqual(delta.removedTLSNames, ["legacy-cert"])
   assert.deepEqual(delta.removedAPINames, ["legacy-token"])
   assert.equal(delta.reason, "fixture-rotation")
   assert.equal(delta.updatedResumptionSnapshots.length, 1)
   assert.equal(delta.updatedResumptionSnapshots[0]?.generation, 104n)
   assert.deepEqual(delta.removedResumptionWormholeNames, ["legacy-public-api-quic"])

   const parameters = sdk.decodeContainerParameters(fixtureBytes("startup.container_parameters.full.bin"))
   assert.deepEqual(Buffer.from(parameters.uuid.bytes), byteRange(0x80))
   assert.equal(parameters.memoryMB, 512)
   assert.equal(parameters.storageMB, 1024)
   assert.equal(parameters.logicalCores, 2)
   assert.deepEqual(parameters.isolatedChildCgroups, [7])
   assert.equal(parameters.backgroundChildCgroup, 8)
   assert.equal(parameters.neuronFD, 3)
   assert.equal(parameters.lowCPU, 4)
   assert.equal(parameters.highCPU, 5)
   assert.equal(parameters.applicationName, "Inventory")
   assert.equal(parameters.ownRoles, 0x16)
   assert.equal(parameters.shardGroup, 2)
   assert.equal(parameters.shardGroups, 4)
   assert.deepEqual(parameters.ownServices, [
      { role: sdk.ServiceRole.Clients, shardGroup: 2, port: 3210 },
      { role: sdk.ServiceRole.Siblings, shardGroup: 2, port: 3211 },
   ])
   assert.equal(parameters.subscriptionPairings.length, 1)
   assert.equal(parameters.advertisementPairings.length, 1)
   assertCanonicalPairing(parameters.subscriptionPairings[0]!, 2, "Inventory")
   assertCanonicalPairing(parameters.advertisementPairings[0]!, sdk.NO_SHARD_GROUP, "Gateway")
   assert.equal(parameters.justCrashed, false)
   assert.deepEqual(parameters.flags, [44n, 55n, 66n])
   assert.equal(parameters.taskAttemptNumber, 1)
   assert.equal(parameters.datacenterUniqueTag, 23)
   assert.equal(parameters.credentialBundle?.bundleGeneration, 101n)
   assert.equal(parameters.credentialBundle?.tlsResumptionSnapshots.length, 1)

   const currentParameters = sdk.decodeContainerParameters(encodeCurrentDemoContainerParameters())
   assert.equal(currentParameters.memoryMB, 1024)
   assert.equal(currentParameters.applicationName, "Gateway")
   assert.equal(currentParameters.shardGroup, sdk.NO_SHARD_GROUP)
   assert.deepEqual(currentParameters.ownServices, [])
   assert.equal(currentParameters.justCrashed, false)
   assert.equal(currentParameters.taskAttemptNumber, 2)
   testContainerParametersRejections()
   testMalformedFixtures()

   const frame = fixtureBytes("frame.resource_delta.request_dedicated.bin")
   assert.equal(frame.readUInt32LE(0), frame.length)
   assert.equal(frame.readUInt16LE(4), sdk.ContainerTopic.ResourceDelta)
   assert.equal(frame[7], 8)
   assert.equal(frame[6], frame.length - 8 - 37)

   const parsed = sdk.parseMessageFrame(frame)
   assert.equal(parsed.topic, sdk.ContainerTopic.ResourceDelta)
   assert.deepEqual(parsed.payload, fixtureBytes("payload.resource_delta.request_dedicated.bin"))

   assert.deepEqual(sdk.decodeMetricPairs(fixtureBytes("payload.statistics.demo.bin")), [
      { key: 1n, value: 2n },
      { key: 3n, value: 4n },
   ])
   assert.deepEqual(sdk.buildReadyFrame(), fixtureBytes("frame.healthy.undeclared.bin"))
   assert.deepEqual(sdk.buildReadyFrame({ acknowledgesResize: true, adoptionTimeoutSeconds: 45 }), fixtureBytes("frame.healthy.declared.bin"))
   const runtimeReady = sdk.parseMessageFrame(sdk.buildRuntimeReadyFrame())
   assert.equal(runtimeReady.topic, sdk.ContainerTopic.RuntimeReady)
   assert.equal(runtimeReady.payload.length, 0)
   assert.deepEqual(sdk.buildStatisticsFrame([{ key: 1n, value: 2n }, { key: 3n, value: 4n }]), fixtureBytes("frame.statistics.demo.bin"))
   assert.deepEqual(sdk.buildCredentialsRefreshAckFrame(), fixtureBytes("frame.credentials_refresh_ack.empty.bin"))

   // The Neuron closes the stream on a frame of more than 1024 pairs.
   const published: Buffer[] = []
   const publisher = new sdk.NeuronHub(new sdk.DefaultDispatch(), sdk.decodeContainerParameters(fixtureBytes("startup.container_parameters.full.bin")), 0, false, {
      listenerFD: null,
      write: (bytes) => { published.push(bytes) },
   })
   const metrics = Array.from({ length: 2 * 1024 + 1 }, (_, index) => ({ key: BigInt(index), value: BigInt(index) * 3n }))
   publisher.publishStatistics(metrics)
   publisher.publishStatistics([])
   assert.deepEqual(Buffer.concat(published), Buffer.concat(
      [metrics.slice(0, 1024), metrics.slice(1024, 2048), metrics.slice(2048), []].map(sdk.buildStatisticsFrame)))
   const credentialAck = sdk.parseMessageFrame(sdk.buildCredentialsRefreshAckFrame(Buffer.from("PRDCAC01payload")))
   assert.equal(credentialAck.topic, sdk.ContainerTopic.CredentialsRefresh)
   assert.deepEqual(credentialAck.payload, Buffer.from("PRDCAC01payload"))

   const decoder = new sdk.FrameDecoder()
   const ping = sdk.buildMessageFrame(sdk.ContainerTopic.Ping)
   assert.deepEqual(decoder.feed(ping.subarray(0, 5)), [])
   const decoded = decoder.feed(ping.subarray(5))
   assert.equal(decoded.length, 1)
   testCollectionLimits()
   testFrameSizeLimit(parameters)
   testPairings(parameters)
   testStatefulMemberRetired(parameters)
   testCredentialFailing(parameters)
   testPairingHandover(parameters)
   testFleetClusters(parameters)
   testSingleHolder(parameters)
   testResourceDelta(parameters)
   class Dispatch extends sdk.NeuronHubDispatch
   {
      wormholesPayloads: Buffer[] = []

      override wormholesRefresh(_hub: sdk.NeuronHub, payload: Buffer): void
      {
         this.wormholesPayloads.push(Buffer.from(payload))
      }
   }

   const dispatch = new Dispatch()
   const borrowedFD = fs.openSync("/dev/null", "r")
   const hub = sdk.NeuronHub.borrowedTransport(dispatch, parameters, borrowedFD)
   hub.close()
   fs.fstatSync(borrowedFD)
   assert.deepEqual(hub.handleFrame(decoded[0]!), [{
      topic: sdk.ContainerTopic.Ping,
      payload: Buffer.alloc(0),
   }])
   assert.deepEqual(hub.handleFrame(runtimeReady), [])
   assert.deepEqual(hub.handleFrame({
      topic: sdk.ContainerTopic.WormholesRefresh,
      payload: Buffer.from("worm", "ascii"),
   }), [])
   assert.deepEqual(dispatch.wormholesPayloads, [Buffer.from("worm", "ascii")])
   fs.closeSync(borrowedFD)

   const session = sdk.AegisSession.fromSubscription(demoSubscriptionPairing())
   assert.equal(session.pairingHash(), fixtureBytes("aegis.hash.demo.bin").readBigUInt64LE(0))
   assert.deepEqual(session.buildTFOData(Buffer.from("mesh-aegis", "ascii")), fixtureBytes("aegis.tfo.demo.bin"))
   const deterministicFrame = session.encrypt(
      Buffer.from("frame-one", "ascii"),
      new sdk.U128(Uint8Array.from([
         0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
         0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
      ]))
   )
   assert.deepEqual(deterministicFrame, fixtureBytes("aegis.frame.demo.bin"))
   const decrypted = session.decrypt(deterministicFrame)
   assert.deepEqual(decrypted.plaintext, Buffer.from("frame-one", "ascii"))
   assert.equal(decrypted.header.encryptedDataSize, "frame-one".length + sdk.AEGIS_TAG_BYTES)

   const malformed = Buffer.from(deterministicFrame)
   malformed[0] = 0
   assert.throws(() => sdk.decodeAegisFrameHeader(malformed))

   const reactor = new sdk.Reactor<string>()
   reactor.once("probe-ready", Promise.resolve())
   assert.deepEqual(await reactor.next(), { app: "probe-ready" })

   reactor.sink().neuron(sdk.NeuronEvent.Shutdown)
   const iterator = reactor[Symbol.asyncIterator]()
   assert.deepEqual((await iterator.next()).value, { neuron: sdk.NeuronEvent.Shutdown })

   assert.ok(sdk.applicationNameValid("Inventory") && sdk.applicationNameValid("a9"))
   assert.ok(!sdk.applicationNameValid("9lives") && !sdk.applicationNameValid("12345"))

   await testMeshDeadlineSurvivesWithdrawal()
   await testMeshSubscriber(false)
   await testMeshSubscriber(true)
   await testAsyncNeuron()

   console.log("typescript prodigy-sdk tests passed")
}

await main()
