import * as assert from "node:assert/strict"
import { createHash } from "node:crypto"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

import {
   buildCousinProgressPayload,
   buildCredentialFailingPayload,
   buildMessageFrame,
   buildPairingHandoverConfirmPayload,
   buildStatefulMemberRetiredAckPayload,
   ContainerTopic,
   CousinStreamState,
   CredentialKind,
   decodeResizeAdoptionDeclaration,
   decodeResourceDeltaPayload,
   encodeResizeAdoptionDeclaration,
   encodeResourceDeltaPayload,
   ResourceDeltaCPUMode,
   ResourceDeltaPhase,
   ResourceDeltaReasonCode,
   type ResourceDelta,
   decodeContainerParameters,
   decodeCredentialBundle,
   decodeCredentialDelta,
   decodeFleetClustersNotice,
   decodeMetricPairs,
   decodePairingHandoverNotice,
   decodePairingPayload,
   decodeStatefulMemberRetirementPayload,
   decodeSingleHolderNotice,
   FleetClusterState,
   fleetTagRetired,
   NO_SHARD_GROUP,
   parseMessageFrame,
   ServiceRole,
   U128
} from "../typescript/neuron_hub.ts"

const FIXTURE_DIR = path.dirname(fileURLToPath(import.meta.url))
const VERSIONING_PATH = path.join(FIXTURE_DIR, "..", "versioning.json")

type FixtureKind = "startup" | "payload" | "frame" | "aegis"

interface VersioningPolicy
{
   wireSeries: string
   wireProtocolVersion: number
   fixtureManifestVersion: number
   fixtureCorpusVersion: number
   containerParametersMagic: string
   credentialBundleMagic: string
   credentialDeltaMagic: string
   policy: {
      breakingWireChangesRequireNewWireSeries: boolean
      nonBreakingWireByteChangesRequireWireProtocolVersionBump: boolean
      fixtureByteChangesRequireFixtureCorpusVersionBump: boolean
      manifestShapeChangesRequireFixtureManifestVersionBump: boolean
   }
}

interface TLSFixture
{
   name: string
   generation: bigint
   notBeforeMs: bigint
   notAfterMs: bigint
   certPEM: string
   keyPEM: string
   chainPEM: string
   dnsSANs: string[]
   ipSANs: Uint8Array[]
   tags: string[]
}

interface APIFixture
{
   name: string
   provider: string
   generation: bigint
   expiresAtMs: bigint
   activeFromMs: bigint
   sunsetAtMs: bigint
   material: string
   metadata: Array<[string, string]>
}

interface BundleFixture
{
   tlsIdentities: TLSFixture[]
   apiCredentials: APIFixture[]
   bundleGeneration: bigint
}

interface DeltaFixture
{
   bundleGeneration: bigint
   updatedTLS: TLSFixture[]
   removedTLSNames: string[]
   updatedAPI: APIFixture[]
   removedAPINames: string[]
   reason: string
}

interface FixtureEntry
{
   description: string
   file: string
   kind: FixtureKind
   name: string
   sha256: string
   size: number
   topic?: string
}

// The strict decoder each malformed fixture targets; every SDK maps these
// names onto its own decoder and must reject the bytes.
type MalformedDecoder = "pairingPayload" | "containerParameters" | "singleHolderNotice" | "statefulMemberRetiredNotice" | "pairingHandoverNotice" | "fleetClustersNotice"

interface MalformedEntry
{
   decoder: MalformedDecoder
   file: string
   name: string
   reason: string
   sha256: string
   size: number
}

interface FixtureManifest
{
   manifestVersion: number
   wireSeries: string
   wireProtocolVersion: number
   fixtureCorpusVersion: number
   containerParametersMagic: string
   credentialBundleMagic: string
   credentialDeltaMagic: string
   policy: VersioningPolicy["policy"]
   fixtures: FixtureEntry[]
   malformed: MalformedEntry[]
}

const VERSIONING = JSON.parse(fs.readFileSync(VERSIONING_PATH, "utf8")) as VersioningPolicy
const CONTAINER_PARAMETERS_MAGIC = Buffer.from(VERSIONING.containerParametersMagic, "ascii")
const CREDENTIAL_BUNDLE_MAGIC = Buffer.from(VERSIONING.credentialBundleMagic, "ascii")
const CREDENTIAL_DELTA_MAGIC = Buffer.from(VERSIONING.credentialDeltaMagic, "ascii")

class Writer
{
   private readonly parts: Buffer[] = []

   raw(bytes: Uint8Array): void
   {
      this.parts.push(Buffer.from(bytes))
   }

   u8(value: number): void
   {
      const buffer = Buffer.allocUnsafe(1)
      buffer[0] = value & 0xff
      this.parts.push(buffer)
   }

   boolean(value: boolean): void
   {
      this.u8(value ? 1 : 0)
   }

   u16(value: number): void
   {
      const buffer = Buffer.allocUnsafe(2)
      buffer.writeUInt16LE(value, 0)
      this.parts.push(buffer)
   }

   u32(value: number): void
   {
      const buffer = Buffer.allocUnsafe(4)
      buffer.writeUInt32LE(value, 0)
      this.parts.push(buffer)
   }

   i32(value: number): void
   {
      const buffer = Buffer.allocUnsafe(4)
      buffer.writeInt32LE(value, 0)
      this.parts.push(buffer)
   }

   u64(value: bigint): void
   {
      const buffer = Buffer.allocUnsafe(8)
      buffer.writeBigUInt64LE(value, 0)
      this.parts.push(buffer)
   }

   i64(value: bigint): void
   {
      const buffer = Buffer.allocUnsafe(8)
      buffer.writeBigInt64LE(value, 0)
      this.parts.push(buffer)
   }

   string(value: string): void
   {
      const encoded = Buffer.from(value, "utf8")
      this.u32(encoded.length)
      this.raw(encoded)
   }

   finish(): Buffer
   {
      return Buffer.concat(this.parts)
   }
}

function writeU128(writer: Writer, bytes: Uint8Array): void
{
   assert.equal(bytes.length, 16)
   writer.raw(bytes)
}

function writeIPAddress(writer: Writer, address: Uint8Array, isIPv6: boolean): void
{
   assert.equal(address.length, 16)
   writer.raw(address)
   writer.boolean(isIPv6)
}

function writeIPPrefix(writer: Writer, address: Uint8Array, cidr: number, isIPv6: boolean): void
{
   writeIPAddress(writer, address, isIPv6)
   writer.u8(cidr)
}

function writeStringArray(writer: Writer, values: string[]): void
{
   writer.u32(values.length)
   for (const value of values)
   {
      writer.string(value)
   }
}

function writeIPAddressArray(writer: Writer, values: Uint8Array[]): void
{
   writer.u32(values.length)
   for (const value of values)
   {
      writeIPAddress(writer, value, true)
   }
}

function writeTLSIdentity(writer: Writer, identity: TLSFixture): void
{
   writer.string(identity.name)
   writer.u64(identity.generation)
   writer.i64(identity.notBeforeMs)
   writer.i64(identity.notAfterMs)
   writer.string(identity.certPEM)
   writer.string(identity.keyPEM)
   writer.string(identity.chainPEM)
   writeStringArray(writer, identity.dnsSANs)
   writeIPAddressArray(writer, identity.ipSANs)
   writeStringArray(writer, identity.tags)
}

function writeAPICredential(writer: Writer, credential: APIFixture): void
{
   writer.string(credential.name)
   writer.string(credential.provider)
   writer.u64(credential.generation)
   writer.i64(credential.expiresAtMs)
   writer.i64(credential.activeFromMs)
   writer.i64(credential.sunsetAtMs)
   writer.string(credential.material)
   writer.u32(credential.metadata.length)
   for (const [key, value] of credential.metadata)
   {
      writer.string(key)
      writer.string(value)
   }
}

function writeFixtureResumptionSnapshot(writer: Writer, generation: bigint): void
{
   writer.u64(generation)
   writer.string("public-api-quic")
   writer.u32(1)
   writer.u64(generation)
   writer.u8(0)
   writer.raw(Uint8Array.from(Array.from({ length: 16 }, (_value, index) => 0x90 + index)))
   writer.raw(Uint8Array.from(Array.from({ length: 32 }, (_value, index) => 0xa0 + index)))
   writer.i64(1710003600000n)
   writer.i64(1710007200000n)
}

function encodeCredentialBundleFields(bundle: BundleFixture): Buffer
{
   const writer = new Writer()
   writer.u32(bundle.tlsIdentities.length)
   for (const identity of bundle.tlsIdentities)
   {
      writeTLSIdentity(writer, identity)
   }

   writer.u32(bundle.apiCredentials.length)
   for (const credential of bundle.apiCredentials)
   {
      writeAPICredential(writer, credential)
   }

   writer.u64(bundle.bundleGeneration)
   writer.u32(1)
   writeFixtureResumptionSnapshot(writer, 103n)
   return writer.finish()
}

function encodeCredentialBundle(bundle: BundleFixture): Buffer
{
   const writer = new Writer()
   writer.raw(CREDENTIAL_BUNDLE_MAGIC)
   writer.raw(encodeCredentialBundleFields(bundle))
   return writer.finish()
}

function encodeCredentialDelta(delta: DeltaFixture): Buffer
{
   const writer = new Writer()
   writer.raw(CREDENTIAL_DELTA_MAGIC)
   writer.u64(delta.bundleGeneration)
   writer.u32(delta.updatedTLS.length)
   for (const identity of delta.updatedTLS)
   {
      writeTLSIdentity(writer, identity)
   }

   writeStringArray(writer, delta.removedTLSNames)
   writer.u32(delta.updatedAPI.length)
   for (const credential of delta.updatedAPI)
   {
      writeAPICredential(writer, credential)
   }

   writeStringArray(writer, delta.removedAPINames)
   writer.string(delta.reason)
   writer.u32(1)
   writeFixtureResumptionSnapshot(writer, 104n)
   writeStringArray(writer, ["legacy-public-api-quic"])
   return writer.finish()
}

function byteRange(first: number): Uint8Array
{
   return Uint8Array.from(Array.from({ length: 16 }, (_value, index) => first + index))
}

// The canonical pairing every SDK asserts: secret 0x00..0x0f, address
// 0x20..0x2f, role clients, port 3210.
interface PairingFixture
{
   activate: boolean
   role: number
   serviceShardGroup: number
   peerShardGroup: number
   port: number
   peerApplicationName: string
}

const PAIRING_FIXTURE_SECRET = byteRange(0x00)
const PAIRING_FIXTURE_ADDRESS = byteRange(0x20)

// The subscriber is paired with an Inventory member in shard group 2.
const SUBSCRIPTION_PAIRING_FIXTURE: PairingFixture = {
   activate: true,
   role: ServiceRole.Clients,
   serviceShardGroup: 2,
   peerShardGroup: 2,
   port: 3210,
   peerApplicationName: "Inventory"
}

// The advertiser (shard group 2) is paired with a stateless Gateway subscriber.
const ADVERTISEMENT_PAIRING_FIXTURE: PairingFixture = {
   activate: true,
   role: ServiceRole.Clients,
   serviceShardGroup: 2,
   peerShardGroup: NO_SHARD_GROUP,
   port: 3210,
   peerApplicationName: "Gateway"
}

// The pairing body from `role` onward (the startup form, activate implied 1).
function encodePairingTail(pairing: PairingFixture): Buffer
{
   const name = Buffer.from(pairing.peerApplicationName, "ascii")
   const writer = new Writer()
   writer.u8(pairing.role)
   writer.u8(0)
   writer.u32(pairing.serviceShardGroup)
   writer.u32(pairing.peerShardGroup)
   writer.u16(pairing.port)
   writeU128(writer, PAIRING_FIXTURE_SECRET)
   writeU128(writer, PAIRING_FIXTURE_ADDRESS)
   writer.u8(name.length)
   writer.raw(name)
   return writer.finish()
}

// version u8 (2), activate u8, then the tail: 47 + n bytes.
function encodePairingPayload(pairing: PairingFixture): Buffer
{
   const writer = new Writer()
   writer.u8(2)
   writer.boolean(pairing.activate)
   writer.raw(encodePairingTail(pairing))
   return writer.finish()
}

function encodeContainerParameters(bundle: BundleFixture): Buffer
{
   const writer = new Writer()
   writer.raw(CONTAINER_PARAMETERS_MAGIC)
   writeU128(writer, byteRange(0x80))
   writer.u32(512)
   writer.u32(1024)
   writer.u16(2)

   // isolated_child_cgroups: u8 count, then i32 fds
   writer.u8(1)
   writer.i32(7)
   // background_child_cgroup: i32, -1 when absent
   writer.i32(8)
   writer.i32(3)
   writer.i32(4)
   writer.i32(5)

   const applicationName = Buffer.from("Inventory", "ascii")
   writer.u8(applicationName.length)
   writer.raw(applicationName)
   writer.u8(0x16)
   writer.u32(2)
   writer.u32(4)

   // own_services: { role u8, shard_group u32, port u16 }
   writer.u32(2)
   writer.u8(ServiceRole.Clients)
   writer.u32(2)
   writer.u16(3210)
   writer.u8(ServiceRole.Siblings)
   writer.u32(2)
   writer.u16(3211)

   writer.u32(1)
   writer.raw(encodePairingTail(SUBSCRIPTION_PAIRING_FIXTURE))
   writer.u32(1)
   writer.raw(encodePairingTail(ADVERTISEMENT_PAIRING_FIXTURE))

   writeIPPrefix(writer, Buffer.concat([Buffer.from([0xfd, 0x42]), Buffer.alloc(14)]), 64, true)
   writer.boolean(false)
   writer.u8(23)
   writer.u32(3)
   writer.u64(44n)
   writer.u64(55n)
   writer.u64(66n)
   writer.boolean(true)
   writer.raw(encodeCredentialBundleFields(bundle))
   writer.u64(0x0005000000000009n)
   writer.u32(1)
   return writer.finish()
}

// The resize fixtures every SDK test shares. Each reply answers the dedicated
// request (deltaId 41) and echoes its CPU mode, CPU range, isDownscale and
// graceSeconds; rejected and deferred carry the request's target values.
const RESOURCE_DELTA_REQUEST_DEDICATED: ResourceDelta = {
   phase: ResourceDeltaPhase.Request,
   deltaId: 41n,
   cpuMode: ResourceDeltaCPUMode.Dedicated,
   logicalCores: 6,
   cpuMillis: 6000,
   memoryMB: 2048,
   storageMB: 8192,
   lowCPU: 2,
   highCPU: 7,
   isDownscale: false,
   graceSeconds: 45,
   reasonCode: ResourceDeltaReasonCode.Unspecified,
   reason: ""
}

const RESOURCE_DELTA_REQUEST_SHARED: ResourceDelta = {
   phase: ResourceDeltaPhase.Request,
   deltaId: 42n,
   cpuMode: ResourceDeltaCPUMode.Shared,
   logicalCores: 2,
   cpuMillis: 1500,
   memoryMB: 1024,
   storageMB: 4096,
   lowCPU: 0,
   highCPU: 0,
   isDownscale: true,
   graceSeconds: 30,
   reasonCode: ResourceDeltaReasonCode.Unspecified,
   reason: ""
}

const RESOURCE_DELTA_ADOPTED: ResourceDelta = {
   ...RESOURCE_DELTA_REQUEST_DEDICATED,
   phase: ResourceDeltaPhase.Adopted,
   logicalCores: 5,
   cpuMillis: 5000
}

function resourceDeltaAnswer(phase: ResourceDeltaPhase, reasonCode: ResourceDeltaReasonCode, reason: string): ResourceDelta
{
   return { ...RESOURCE_DELTA_REQUEST_DEDICATED, phase, reasonCode, reason }
}

const RESOURCE_DELTA_REJECTED_UNSPECIFIED = resourceDeltaAnswer(ResourceDeltaPhase.Rejected, ResourceDeltaReasonCode.Unspecified, "not now")
const RESOURCE_DELTA_REJECTED_RELAUNCH_REQUIRED = resourceDeltaAnswer(ResourceDeltaPhase.Rejected, ResourceDeltaReasonCode.RelaunchRequired, "caches sized at start")
const RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED = resourceDeltaAnswer(ResourceDeltaPhase.Rejected, ResourceDeltaReasonCode.BelowAllocated, "storage below allocated")
const RESOURCE_DELTA_DEFERRED = resourceDeltaAnswer(ResourceDeltaPhase.Deferred, ResourceDeltaReasonCode.Unspecified, "workers quiescing")

// version u8 (2), sequence u64, container_uuid u128, address u128,
// shard_group u32, replacement_container_uuid u128, replacement_address u128.
function encodeStatefulMemberRetirementPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(2)
   writer.u64(9n)
   writeU128(writer, byteRange(0x40))
   writeU128(writer, byteRange(0x50))
   writer.u32(2)
   writeU128(writer, byteRange(0x60))
   writeU128(writer, byteRange(0x70))
   return writer.finish()
}

// version u8 (1), sequence u64, container_uuid u128: the notice's ack.
// version(1) kind(1) generation(8) nameLength(2) name reasonLength(2) reason
function encodeCredentialFailingPayload(): Buffer
{
   return Buffer.concat([
      Buffer.from([1, 1, 7, 0, 0, 0, 0, 0, 0, 0, 13, 0]),
      Buffer.from("telnyx_bearer", "utf8"),
      Buffer.from([8, 0]),
      Buffer.from("HTTP 401", "utf8"),
   ])
}

function encodeStatefulMemberRetiredAckPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(1)
   writer.u64(9n)
   writeU128(writer, byteRange(0x40))
   return writer.finish()
}

// The single-holder notice: version 2, role clients, holder, reserved 0,
// shard group 2, generation 7.
function encodeSingleHolderPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(2)
   writer.u8(ServiceRole.Clients)
   writer.boolean(true)
   writer.u8(0)
   writer.u32(2)
   writer.u64(7n)
   return writer.finish()
}

const PAIRING_HANDOVER_RETIRING = byteRange(0x01)
const PAIRING_HANDOVER_REPLACEMENT = byteRange(0x11)

// retiring u128, replacement u128, deadline_ms u32.
function encodePairingHandoverPayload(retiring: Uint8Array, replacement: Uint8Array, deadlineMs: number): Buffer
{
   const writer = new Writer()
   writeU128(writer, retiring)
   writeU128(writer, replacement)
   writer.u32(deadlineMs)
   return writer.finish()
}

interface FleetNoticeFixture
{
   version: number
   localTag: number
   historyPercent: number
   count: number
   rosterGeneration: bigint
   retiredTags: number[]
   // tag, state, reachable, replicates
   clusters: Array<[number, number, number, number]>
}

// The container's own cluster is 23, as in the startup fixture.
const FLEET_NOTICE_THREE: FleetNoticeFixture = {
   version: 1,
   localTag: 23,
   historyPercent: 40,
   count: 3,
   rosterGeneration: 0x0102030405060708n,
   retiredTags: [1, 130, 255],
   clusters: [
      [7, FleetClusterState.Draining, 0, 1],
      [23, FleetClusterState.Serving, 1, 0],
      [200, FleetClusterState.Joining, 1, 1]
   ]
}

// The last notice after the container's own cluster was removed.
const FLEET_NOTICE_REMOVED: FleetNoticeFixture = {
   ...FLEET_NOTICE_THREE,
   count: 1,
   rosterGeneration: 0x0102030405060709n,
   retiredTags: [1, 23, 130, 255],
   clusters: [[7, FleetClusterState.Serving, 1, 0]]
}

// version u8, local_tag u8, history_percent u8, count u8, roster_generation
// u64, retired_tags 32 bytes, then { tag, state, reachable, replicates } u8s.
function encodeFleetNotice(notice: FleetNoticeFixture): Buffer
{
   const retired = Buffer.alloc(32)
   for (const tag of notice.retiredTags) retired[tag >> 3]! |= 1 << (tag & 7)
   const writer = new Writer()
   writer.u8(notice.version)
   writer.u8(notice.localTag)
   writer.u8(notice.historyPercent)
   writer.u8(notice.count)
   writer.u64(notice.rosterGeneration)
   writer.raw(retired)
   for (const cluster of notice.clusters) writer.raw(Buffer.from(cluster))
   return writer.finish()
}

// version u8, from_tag u8, to_tag u8, state u8, bytes_behind u64,
// oldest_waiting_ms u64.
function encodeCousinProgressPayload(): Buffer
{
   const writer = new Writer()
   writer.u8(1)
   writer.u8(23)
   writer.u8(7)
   writer.u8(CousinStreamState.Streaming)
   writer.u64(0x1112131415161718n)
   writer.u64(1500n)
   return writer.finish()
}

function encodeStatisticsPayload(): Buffer
{
   const writer = new Writer()
   writer.u64(1n)
   writer.u64(2n)
   writer.u64(3n)
   writer.u64(4n)
   return writer.finish()
}

function fixtureTLSIdentity(): TLSFixture
{
   return {
      name: "demo-cert",
      generation: 11n,
      notBeforeMs: 1710000000000n,
      notAfterMs: 1810000000000n,
      certPEM: "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n",
      keyPEM: "-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n",
      chainPEM: "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n",
      dnsSANs: ["demo.internal", "demo.prodigy.invalid"],
      ipSANs: [Buffer.concat([Buffer.from([0x20, 0x01, 0x0d, 0xb8, 0, 1]), Buffer.alloc(10)])],
      tags: ["default", "fixture"]
   }
}

function fixtureAPICredential(): APIFixture
{
   return {
      name: "demo-token",
      provider: "fixture-provider",
      generation: 22n,
      expiresAtMs: 1910000000000n,
      activeFromMs: 1710000000000n,
      sunsetAtMs: 1920000000000n,
      material: "token-material-123",
      metadata: [
         ["scope", "demo"],
         ["region", "ord"]
      ]
   }
}

function buildBundleFixture(): BundleFixture
{
   return {
      tlsIdentities: [fixtureTLSIdentity()],
      apiCredentials: [fixtureAPICredential()],
      bundleGeneration: 101n
   }
}

function buildDeltaFixture(): DeltaFixture
{
   return {
      bundleGeneration: 102n,
      updatedTLS: [{
         ...fixtureTLSIdentity(),
         generation: 12n,
         tags: ["rotated", "fixture"]
      }],
      removedTLSNames: ["legacy-cert"],
      updatedAPI: [{
         ...fixtureAPICredential(),
         generation: 23n,
         material: "token-material-456"
      }],
      removedAPINames: ["legacy-token"],
      reason: "fixture-rotation"
   }
}

function sha256(bytes: Uint8Array): string
{
   return createHash("sha256").update(bytes).digest("hex")
}

function writeFixture(
   entries: FixtureEntry[],
   name: string,
   kind: FixtureKind,
   description: string,
   bytes: Buffer,
   topic?: string): void
{
   const file = `${name}.bin`
   fs.writeFileSync(path.join(FIXTURE_DIR, file), bytes)
   entries.push({
      description,
      file,
      kind,
      name,
      sha256: sha256(bytes),
      size: bytes.length,
      ...(topic ? { topic } : {})
   })
}

const MALFORMED_DIR = path.join(FIXTURE_DIR, "malformed")

function withByte(bytes: Buffer, offset: number, value: number): Buffer
{
   const copy = Buffer.from(bytes)
   assert.ok(offset < copy.length)
   copy[offset] = value
   return copy
}

// Each defect derives from one valid fixture and breaks exactly one rule of
// the strict decoders in WIRE.md, so every SDK must reject every file.
function writeMalformedFixtures(
   entries: MalformedEntry[],
   subscriptionPairingPayload: Buffer,
   containerParametersBytes: Buffer,
   singleHolderPayload: Buffer,
   statefulMemberRetirementPayload: Buffer,
   pairingHandoverPayload: Buffer): void
{
   const startupTailOffset = containerParametersBytes.indexOf(encodePairingTail(SUBSCRIPTION_PAIRING_FIXTURE))
   assert.ok(startupTailOffset > 0)
   // Keep the complete startup tail, so a count of 65 cannot fail on truncation.
   const countOffset = 8 + 16 + 4 + 4 + 2
   const withChildren = (isolated: number[], background = 8, neuronFD = 3): Buffer => {
      const writer = new Writer()
      writer.raw(containerParametersBytes.subarray(0, countOffset))
      writer.u8(isolated.length)
      for (const fd of isolated) writer.i32(fd)
      writer.i32(background)
      writer.i32(neuronFD)
      // Replace the original count, single isolated FD, background FD and neuron FD.
      writer.raw(containerParametersBytes.subarray(countOffset + 1 + 3 * 4))
      return writer.finish()
   }
   assert.deepEqual(withChildren([7]), containerParametersBytes)
   const atLimit = Array.from({ length: 64 }, (_, index) => index + 3)
   assert.deepEqual(decodeContainerParameters(withChildren(atLimit, 68, 69)).isolatedChildCgroups, atLimit)
   // A string inside the startup credential bundle, located by its unique text.
   const stringOffset = (text: string): number => {
      const offset = containerParametersBytes.indexOf(Buffer.from(text, "utf8"))
      assert.ok(offset >= 4 && containerParametersBytes.indexOf(Buffer.from(text, "utf8"), offset + 1) < 0)
      assert.equal(containerParametersBytes.readUInt32LE(offset - 4), Buffer.byteLength(text, "utf8"))
      return offset
   }
   // The second DNS SAN claims more bytes than remain: the array count has
   // been read and its first element decoded when the second one fails.
   const sanOverrun = Buffer.from(containerParametersBytes)
   sanOverrun.writeUInt32LE(0x7FFFFFF0, stringOffset("demo.prodigy.invalid") - 4)
   const keyPEMInvalid = withByte(containerParametersBytes, stringOffset(fixtureTLSIdentity().keyPEM) + 28, 0xFF)
   const materialInvalid = withByte(containerParametersBytes, stringOffset("token-material-123"), 0xC0)
   const renamed = (peerApplicationName: string): Buffer =>
      encodePairingPayload({ ...SUBSCRIPTION_PAIRING_FIXTURE, peerApplicationName })
   const fleet = (defect: Partial<FleetNoticeFixture>): Buffer => encodeFleetNotice({ ...FLEET_NOTICE_THREE, ...defect })
   const [first, own, last] = FLEET_NOTICE_THREE.clusters as [FleetNoticeFixture["clusters"][0], FleetNoticeFixture["clusters"][0], FleetNoticeFixture["clusters"][0]]
   const defects: Array<[string, MalformedDecoder, string, Buffer]> = [
      ["pairing.version_1", "pairingPayload", "retired version 1", withByte(subscriptionPairingPayload, 0, 1)],
      ["pairing.activate_2", "pairingPayload", "activate is 2, not 0 or 1", withByte(subscriptionPairingPayload, 1, 2)],
      ["pairing.role_0", "pairingPayload", "role is 0, below clients", withByte(subscriptionPairingPayload, 2, 0)],
      ["pairing.role_6", "pairingPayload", "role is 6, above sharding", withByte(subscriptionPairingPayload, 2, 6)],
      ["pairing.reserved_1", "pairingPayload", "reserved byte is 1, not 0", withByte(subscriptionPairingPayload, 3, 1)],
      ["pairing.name_length_0", "pairingPayload", "peer name is empty (47 bytes)", renamed("")],
      ["pairing.name_length_97", "pairingPayload", "peer name is 97 bytes, above 96", renamed("A".repeat(97))],
      ["pairing.name_byte_invalid", "pairingPayload", "peer name byte '@' is outside [A-Za-z0-9_.-]", renamed("Invent@ry")],
      ["pairing.name_digit_first", "pairingPayload", "peer name 9lives starts with a digit", renamed("9lives")],
      ["pairing.truncated", "pairingPayload", "one byte short of 47 + n", subscriptionPairingPayload.subarray(0, subscriptionPairingPayload.length - 1)],
      ["pairing.trailing_byte", "pairingPayload", "one byte follows the name", Buffer.concat([subscriptionPairingPayload, Buffer.from([0])])],
      ["startup.magic_prdpar01", "containerParameters", "retired PRDPAR01 magic", Buffer.concat([Buffer.from("PRDPAR01", "ascii"), containerParametersBytes.subarray(8)])],
      ["startup.magic_prdpar03", "containerParameters", "retired PRDPAR03 magic", Buffer.concat([Buffer.from("PRDPAR03", "ascii"), containerParametersBytes.subarray(8)])],
      ["startup.isolated_child_cgroups_65", "containerParameters", "65 complete isolated child descriptors exceed the limit of 64", withChildren([...atLimit, 67], 68, 69)],
      ["startup.isolated_child_cgroup_2", "containerParameters", "isolated child descriptor is below 3", withChildren([2])],
      ["startup.isolated_child_cgroup_minus_1", "containerParameters", "isolated child descriptor cannot use the background sentinel", withChildren([-1])],
      ["startup.background_child_cgroup_minus_2", "containerParameters", "background child descriptor is below -1", withChildren([7], -2)],
      ["startup.background_child_cgroup_2", "containerParameters", "background_child_cgroup is 2, neither -1 nor at least 3", withChildren([7], 2)],
      ["startup.pairing_role_6", "containerParameters", "subscription pairing tail role is 6", withByte(containerParametersBytes, startupTailOffset, 6)],
      ["startup.tls_dns_san_length_overrun", "containerParameters", "second TLS DNS SAN length exceeds the remaining bytes", sanOverrun],
      ["startup.tls_key_pem_invalid_utf8", "containerParameters", "TLS key_pem holds byte 0xFF, which is not UTF-8", keyPEMInvalid],
      ["startup.api_material_invalid_utf8", "containerParameters", "API credential material starts with byte 0xC0, which is not UTF-8", materialInvalid],
      ["startup.truncated", "containerParameters", "one byte short of task_attempt_number", containerParametersBytes.subarray(0, containerParametersBytes.length - 1)],
      ["startup.trailing_byte", "containerParameters", "one byte follows task_attempt_number", Buffer.concat([containerParametersBytes, Buffer.from([0])])],
      ["single_holder.version_1", "singleHolderNotice", "version is 1, not 2", withByte(singleHolderPayload, 0, 1)],
      ["single_holder.length_15", "singleHolderNotice", "15 bytes, not 16", singleHolderPayload.subarray(0, 15)],
      ["stateful_member_retired.length_76", "statefulMemberRetiredNotice", "76 bytes, not 77", statefulMemberRetirementPayload.subarray(0, 76)],
      ["pairing_handover.length_35", "pairingHandoverNotice", "35 bytes, not 36", pairingHandoverPayload.subarray(0, 35)],
      ["pairing_handover.length_37", "pairingHandoverNotice", "37 bytes, not 36", Buffer.concat([pairingHandoverPayload, Buffer.from([0])])],
      ["pairing_handover.retiring_zero", "pairingHandoverNotice", "the retiring secret is zero", encodePairingHandoverPayload(new Uint8Array(16), PAIRING_HANDOVER_REPLACEMENT, 30000)],
      ["pairing_handover.replacement_zero", "pairingHandoverNotice", "the replacement secret is zero", encodePairingHandoverPayload(PAIRING_HANDOVER_RETIRING, new Uint8Array(16), 30000)],
      ["pairing_handover.equal_secrets", "pairingHandoverNotice", "both secrets are the same", encodePairingHandoverPayload(PAIRING_HANDOVER_RETIRING, PAIRING_HANDOVER_RETIRING, 30000)],
      ["pairing_handover.deadline_0", "pairingHandoverNotice", "deadline_ms is 0", encodePairingHandoverPayload(PAIRING_HANDOVER_RETIRING, PAIRING_HANDOVER_REPLACEMENT, 0)],
      ["pairing_handover.deadline_600001", "pairingHandoverNotice", "deadline_ms is 600001, above 600000", encodePairingHandoverPayload(PAIRING_HANDOVER_RETIRING, PAIRING_HANDOVER_REPLACEMENT, 600001)],
      ["fleet_clusters.length_43", "fleetClustersNotice", "43 bytes, one short of the fixed part", fleet({ count: 0, clusters: [] }).subarray(0, 43)],
      ["fleet_clusters.truncated", "fleetClustersNotice", "one byte short of 44 + 4n", fleet({}).subarray(0, 55)],
      ["fleet_clusters.trailing_byte", "fleetClustersNotice", "one byte follows the last cluster", Buffer.concat([fleet({}), Buffer.from([0])])],
      ["fleet_clusters.count_2", "fleetClustersNotice", "count is 2, but 3 clusters follow", fleet({ count: 2 })],
      ["fleet_clusters.version_2", "fleetClustersNotice", "version is 2, not 1", fleet({ version: 2 })],
      ["fleet_clusters.local_tag_0", "fleetClustersNotice", "local_tag is 0", fleet({ localTag: 0 })],
      ["fleet_clusters.history_percent_0", "fleetClustersNotice", "history_percent is 0", fleet({ historyPercent: 0 })],
      ["fleet_clusters.history_percent_101", "fleetClustersNotice", "history_percent is 101, above 100", fleet({ historyPercent: 101 })],
      ["fleet_clusters.generation_0", "fleetClustersNotice", "roster_generation is 0", fleet({ rosterGeneration: 0n })],
      ["fleet_clusters.tag_0_retired", "fleetClustersNotice", "tag 0 is marked retired", fleet({ retiredTags: [0] })],
      ["fleet_clusters.local_missing", "fleetClustersNotice", "the own cluster is neither listed nor retired", fleet({ localTag: 24 })],
      ["fleet_clusters.no_clusters", "fleetClustersNotice", "no cluster is listed and the own one is not retired", fleet({ count: 0, clusters: [] })],
      ["fleet_clusters.cluster_tag_0", "fleetClustersNotice", "the first cluster's tag is 0", fleet({ clusters: [[0, 1, 1, 1], own, last] })],
      ["fleet_clusters.tags_equal", "fleetClustersNotice", "two clusters have the tag 23", fleet({ clusters: [first, own, own] })],
      ["fleet_clusters.tags_descending", "fleetClustersNotice", "tag 7 follows tag 200", fleet({ clusters: [own, last, first] })],
      ["fleet_clusters.cluster_retired", "fleetClustersNotice", "cluster 7 is listed and retired", fleet({ retiredTags: [7] })],
      ["fleet_clusters.state_0", "fleetClustersNotice", "a state is 0, below joining", fleet({ clusters: [first, own, [200, 0, 1, 1]] })],
      ["fleet_clusters.state_4", "fleetClustersNotice", "a state is 4, above draining", fleet({ clusters: [first, own, [200, 4, 1, 1]] })],
      ["fleet_clusters.reachable_2", "fleetClustersNotice", "reachable is 2, not 0 or 1", fleet({ clusters: [first, own, [200, 1, 2, 1]] })],
      ["fleet_clusters.replicates_2", "fleetClustersNotice", "replicates is 2, not 0 or 1", fleet({ clusters: [first, own, [200, 1, 1, 2]] })],
      ["fleet_clusters.local_replicates", "fleetClustersNotice", "the own cluster replicates with itself", fleet({ clusters: [first, [23, 2, 1, 1], last] })],
      ["fleet_clusters.removed_listed", "fleetClustersNotice", "the own cluster is retired but listed", encodeFleetNotice({ ...FLEET_NOTICE_REMOVED, count: 2, clusters: [...FLEET_NOTICE_REMOVED.clusters, own] })],
      ["fleet_clusters.removed_replicates", "fleetClustersNotice", "a cluster replicates although the own one is retired", encodeFleetNotice({ ...FLEET_NOTICE_REMOVED, clusters: [[7, 2, 1, 1]] })]
   ]

   fs.rmSync(MALFORMED_DIR, { recursive: true, force: true })
   fs.mkdirSync(MALFORMED_DIR)
   for (const [name, decoder, reason, bytes] of defects)
   {
      const file = `malformed/${name}.bin`
      fs.writeFileSync(path.join(FIXTURE_DIR, file), bytes)
      entries.push({ decoder, file, name, reason, sha256: sha256(bytes), size: bytes.length })
   }
}

function decodeMalformed(decoder: MalformedDecoder, bytes: Buffer): unknown
{
   switch (decoder)
   {
      case "pairingPayload": return decodePairingPayload(bytes)
      case "containerParameters": return decodeContainerParameters(bytes)
      case "singleHolderNotice": return decodeSingleHolderNotice(bytes)
      case "statefulMemberRetiredNotice": return decodeStatefulMemberRetirementPayload(bytes)
      case "pairingHandoverNotice": return decodePairingHandoverNotice(bytes)
      case "fleetClustersNotice": return decodeFleetClustersNotice(bytes)
   }
}

function main(): void
{
   const entries: FixtureEntry[] = []
   const bundle = buildBundleFixture()
   const delta = buildDeltaFixture()
   const credentialBundleBytes = encodeCredentialBundle(bundle)
   const credentialDeltaBytes = encodeCredentialDelta(delta)
   const containerParametersBytes = encodeContainerParameters(bundle)
   const resourceDeltaPayloads = [
      { name: "request_dedicated", delta: RESOURCE_DELTA_REQUEST_DEDICATED, description: "Dedicated-CPU resize request with its CPU range" },
      { name: "request_shared", delta: RESOURCE_DELTA_REQUEST_SHARED, description: "Shared-CPU downscale request" },
      { name: "adopted", delta: RESOURCE_DELTA_ADOPTED, description: "Partial adoption of the dedicated request" },
      { name: "rejected_unspecified", delta: RESOURCE_DELTA_REJECTED_UNSPECIFIED, description: "Rejection of the dedicated request without a reason code" },
      { name: "rejected_relaunch_required", delta: RESOURCE_DELTA_REJECTED_RELAUNCH_REQUIRED, description: "Rejection of the dedicated request: relaunch required" },
      { name: "rejected_below_allocated", delta: RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED, description: "Rejection of the dedicated request: below allocated" },
      { name: "deferred", delta: RESOURCE_DELTA_DEFERRED, description: "Deferral of the dedicated request" }
   ].map((entry) => ({ ...entry, bytes: encodeResourceDeltaPayload(entry.delta) }))
   const resourceDeltaPayload = (name: string): Buffer => resourceDeltaPayloads.find((entry) => entry.name === name)!.bytes
   const declaredPayload = encodeResizeAdoptionDeclaration({ acknowledgesResize: true, adoptionTimeoutSeconds: 45 })
   const undeclaredPayload = encodeResizeAdoptionDeclaration({ acknowledgesResize: false, adoptionTimeoutSeconds: 30 })
   const advertisementPairingPayload = encodePairingPayload(ADVERTISEMENT_PAIRING_FIXTURE)
   const subscriptionPairingPayload = encodePairingPayload(SUBSCRIPTION_PAIRING_FIXTURE)
   const datacenterUniqueTagPayload = Buffer.from([23])
   const statisticsPayload = encodeStatisticsPayload()
   const messagePayload = Buffer.from("hello-prodigy", "utf8")
   const statefulMemberRetirementPayload = encodeStatefulMemberRetirementPayload()
   const statefulMemberRetirement = decodeStatefulMemberRetirementPayload(statefulMemberRetirementPayload)
   const statefulMemberRetiredAckPayload = encodeStatefulMemberRetiredAckPayload()
   const credentialFailingPayload = encodeCredentialFailingPayload()
   const singleHolderPayload = encodeSingleHolderPayload()
   const pairingHandoverPayload = encodePairingHandoverPayload(PAIRING_HANDOVER_RETIRING, PAIRING_HANDOVER_REPLACEMENT, 30000)
   const pairingHandoverConfirmPayload = Buffer.from(PAIRING_HANDOVER_RETIRING)
   const fleetClustersPayload = encodeFleetNotice(FLEET_NOTICE_THREE)
   const fleetClustersRemovedPayload = encodeFleetNotice(FLEET_NOTICE_REMOVED)
   const cousinProgressPayload = encodeCousinProgressPayload()

   const frames = [
      {
         bytes: buildMessageFrame(ContainerTopic.Ping),
         description: "Empty ping frame",
         kind: "frame" as const,
         name: "frame.ping.empty",
         topic: "ping"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Stop),
         description: "Empty stop frame",
         kind: "frame" as const,
         name: "frame.stop.empty",
         topic: "stop"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Healthy, declaredPayload),
         description: "Ready frame declaring resize adoption with a 45 s timeout",
         kind: "frame" as const,
         name: "frame.healthy.declared",
         topic: "healthy"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Healthy, undeclaredPayload),
         description: "Ready frame declaring no resize adoption",
         kind: "frame" as const,
         name: "frame.healthy.undeclared",
         topic: "healthy"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Message, messagePayload),
         description: "Opaque message frame",
         kind: "frame" as const,
         name: "frame.message.demo",
         topic: "message"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("request_dedicated")),
         description: "Dedicated-CPU resize request frame",
         kind: "frame" as const,
         name: "frame.resource_delta.request_dedicated",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("adopted")),
         description: "Adopted resize answer frame",
         kind: "frame" as const,
         name: "frame.resource_delta.adopted",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("rejected_below_allocated")),
         description: "Rejected resize answer frame: below allocated",
         kind: "frame" as const,
         name: "frame.resource_delta.rejected_below_allocated",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.ResourceDelta, resourceDeltaPayload("deferred")),
         description: "Deferred resize answer frame",
         kind: "frame" as const,
         name: "frame.resource_delta.deferred",
         topic: "resourceDelta"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.AdvertisementPairing, advertisementPairingPayload),
         description: "Advertisement pairing frame",
         kind: "frame" as const,
         name: "frame.advertisement_pairing.activate",
         topic: "advertisementPairing"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.SubscriptionPairing, subscriptionPairingPayload),
         description: "Subscription pairing frame",
         kind: "frame" as const,
         name: "frame.subscription_pairing.activate",
         topic: "subscriptionPairing"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.DatacenterUniqueTag, datacenterUniqueTagPayload),
         description: "Datacenter unique tag frame",
         kind: "frame" as const,
         name: "frame.datacenter_unique_tag.23",
         topic: "datacenterUniqueTag"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Statistics, statisticsPayload),
         description: "Statistics frame",
         kind: "frame" as const,
         name: "frame.statistics.demo",
         topic: "statistics"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.CredentialsRefresh, credentialDeltaBytes),
         description: "Credential refresh frame with full delta payload",
         kind: "frame" as const,
         name: "frame.credentials_refresh.full",
         topic: "credentialsRefresh"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.CredentialsRefresh),
         description: "Empty credentials refresh ack frame",
         kind: "frame" as const,
         name: "frame.credentials_refresh_ack.empty",
         topic: "credentialsRefresh"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.StatefulMemberRetired, statefulMemberRetirementPayload),
         description: "Stateful member retirement notice frame with a replacement",
         kind: "frame" as const,
         name: "frame.stateful_member_retired.notice",
         topic: "statefulMemberRetired"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.StatefulMemberRetired, statefulMemberRetiredAckPayload),
         description: "Stateful member retirement ack frame for the notice fixture",
         kind: "frame" as const,
         name: "frame.stateful_member_retired_ack.notice",
         topic: "statefulMemberRetired"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.SingleHolder, singleHolderPayload),
         description: "Single-holder notice frame: this member holds the role",
         kind: "frame" as const,
         name: "frame.single_holder.holder",
         topic: "singleHolder"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.CredentialFailing, credentialFailingPayload),
         description: "Credential failure report frame: an API credential",
         kind: "frame" as const,
         name: "frame.credential_failing.api",
         topic: "credentialFailing"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Pong, Buffer.from([1, 0, 0, 0, 0, 0, 0, 0])),
         description: "Neuron pong naming the credential failure capability",
         kind: "frame" as const,
         name: "frame.pong.capabilities",
         topic: "pong"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.Pong, Buffer.from([7, 0, 0, 0, 0, 0, 0, 0])),
         description: "Neuron pong naming credential failures, application metrics and pairing handover",
         kind: "frame" as const,
         name: "frame.pong.capabilities_handover",
         topic: "pong"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.PairingHandover),
         description: "Empty pairing handover frame: this container handles the notice",
         kind: "frame" as const,
         name: "frame.pairing_handover.declare",
         topic: "pairingHandover"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.PairingHandover, pairingHandoverPayload),
         description: "Pairing handover notice frame with a 30 s deadline",
         kind: "frame" as const,
         name: "frame.pairing_handover.notice",
         topic: "pairingHandover"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.PairingHandover, pairingHandoverConfirmPayload),
         description: "Pairing handover confirmation frame for the notice fixture",
         kind: "frame" as const,
         name: "frame.pairing_handover.confirm",
         topic: "pairingHandover"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.FleetClusters, fleetClustersPayload),
         description: "Fleet notice frame with three clusters",
         kind: "frame" as const,
         name: "frame.fleet_clusters.three",
         topic: "fleetClusters"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.FleetClusters, fleetClustersRemovedPayload),
         description: "Last fleet notice frame of a container whose own cluster was removed",
         kind: "frame" as const,
         name: "frame.fleet_clusters.removed",
         topic: "fleetClusters"
      },
      {
         bytes: buildMessageFrame(ContainerTopic.CousinProgress, cousinProgressPayload),
         description: "Cousin progress frame from the sending side of a stream",
         kind: "frame" as const,
         name: "frame.cousin_progress.sending",
         topic: "cousinProgress"
      }
   ]

   writeFixture(entries, "startup.container_parameters.full", "startup", "ContainerParameters fixture with embedded credential bundle", containerParametersBytes)
   writeFixture(entries, "startup.credential_bundle.full", "startup", "Standalone CredentialBundle fixture", credentialBundleBytes)
   writeFixture(entries, "startup.credential_delta.full", "startup", "Standalone CredentialDelta fixture", credentialDeltaBytes)
   for (const entry of resourceDeltaPayloads)
   {
      writeFixture(entries, `payload.resource_delta.${entry.name}`, "payload", entry.description, entry.bytes, "resourceDelta")
   }
   writeFixture(entries, "payload.healthy.declared", "payload", "Resize adoption declaration: acknowledges, 45 s timeout", declaredPayload, "healthy")
   writeFixture(entries, "payload.healthy.undeclared", "payload", "Resize adoption declaration: does not acknowledge", undeclaredPayload, "healthy")
   writeFixture(entries, "payload.advertisement_pairing.activate", "payload", "Packed advertisement pairing payload", advertisementPairingPayload, "advertisementPairing")
   writeFixture(entries, "payload.subscription_pairing.activate", "payload", "Packed subscription pairing payload", subscriptionPairingPayload, "subscriptionPairing")
   writeFixture(entries, "payload.datacenter_unique_tag.23", "payload", "Single-byte datacenter tag payload", datacenterUniqueTagPayload, "datacenterUniqueTag")
   writeFixture(entries, "payload.statistics.demo", "payload", "Packed metric pairs payload", statisticsPayload, "statistics")
   writeFixture(entries, "payload.stateful_member_retired.notice", "payload", "Packed stateful member retirement notice payload", statefulMemberRetirementPayload, "statefulMemberRetired")
   writeFixture(entries, "payload.stateful_member_retired_ack.notice", "payload", "Packed stateful member retirement ack payload for the notice fixture", statefulMemberRetiredAckPayload, "statefulMemberRetired")
   writeFixture(entries, "payload.single_holder.holder", "payload", "Packed single-holder notice payload: this member holds the role", singleHolderPayload, "singleHolder")
   writeFixture(entries, "payload.credential_failing.api", "payload", "Packed credential failure report: an API credential", credentialFailingPayload, "credentialFailing")
   writeFixture(entries, "payload.pairing_handover.notice", "payload", "Packed pairing handover notice payload with a 30 s deadline", pairingHandoverPayload, "pairingHandover")
   writeFixture(entries, "payload.pairing_handover.confirm", "payload", "Packed pairing handover confirmation payload for the notice fixture", pairingHandoverConfirmPayload, "pairingHandover")
   writeFixture(entries, "payload.fleet_clusters.three", "payload", "Packed fleet notice payload with three clusters", fleetClustersPayload, "fleetClusters")
   writeFixture(entries, "payload.fleet_clusters.removed", "payload", "Packed last fleet notice payload after the own cluster was removed", fleetClustersRemovedPayload, "fleetClusters")
   writeFixture(entries, "payload.cousin_progress.sending", "payload", "Packed cousin progress payload from the sending side of a stream", cousinProgressPayload, "cousinProgress")
   writeFixture(entries, "payload.credentials_refresh.full", "payload", "Credential refresh payload using CredentialDelta bytes", credentialDeltaBytes, "credentialsRefresh")

   for (const frame of frames)
   {
      writeFixture(entries, frame.name, frame.kind, frame.description, frame.bytes, frame.topic)
   }

   const decodedBundle = decodeCredentialBundle(credentialBundleBytes)
   assert.equal(decodedBundle.tlsIdentities[0]?.name, "demo-cert")
   assert.equal(decodedBundle.apiCredentials[0]?.metadata.get("scope"), "demo")
   assert.equal(decodedBundle.tlsResumptionSnapshots[0]?.wormholeName, "public-api-quic")

   const decodedDelta = decodeCredentialDelta(credentialDeltaBytes)
   assert.equal(decodedDelta.reason, "fixture-rotation")
   assert.deepEqual(decodedDelta.removedTLSNames, ["legacy-cert"])
   assert.equal(decodedDelta.updatedResumptionSnapshots[0]?.generation, 104n)
   assert.deepEqual(decodedDelta.removedResumptionWormholeNames, ["legacy-public-api-quic"])

   const decodedParameters = decodeContainerParameters(containerParametersBytes)
   assert.deepEqual(decodedParameters.isolatedChildCgroups, [7])
   assert.equal(decodedParameters.backgroundChildCgroup, 8)
   assert.equal(decodedParameters.neuronFD, 3)
   assert.equal(decodedParameters.applicationName, "Inventory")
   assert.equal(decodedParameters.ownRoles, 0x16)
   assert.equal(decodedParameters.shardGroup, 2)
   assert.equal(decodedParameters.shardGroups, 4)
   assert.deepEqual(decodedParameters.ownServices, [
      { role: ServiceRole.Clients, shardGroup: 2, port: 3210 },
      { role: ServiceRole.Siblings, shardGroup: 2, port: 3211 }
   ])
   assert.equal(decodedParameters.subscriptionPairings[0]?.peerApplicationName, "Inventory")
   assert.equal(decodedParameters.advertisementPairings[0]?.peerShardGroup, NO_SHARD_GROUP)
   assert.equal(decodedParameters.taskAttemptNumber, 1)
   assert.equal(decodedParameters.datacenterUniqueTag, 23)
   assert.equal(decodedParameters.flags.length, 3)
   assert.equal(decodedParameters.credentialBundle?.bundleGeneration, 101n)
   assert.equal(decodedParameters.credentialBundle?.tlsResumptionSnapshots[0]?.keyRing.length, 1)

   const parsedStatistics = decodeMetricPairs(statisticsPayload)
   assert.deepEqual(parsedStatistics, [
      { key: 1n, value: 2n },
      { key: 3n, value: 4n }
   ])

   for (const entry of resourceDeltaPayloads)
   {
      const reasoned = entry.delta.phase === ResourceDeltaPhase.Rejected || entry.delta.phase === ResourceDeltaPhase.Deferred
      assert.equal(entry.bytes.length, 37 + (reasoned ? Buffer.byteLength(entry.delta.reason, "utf8") : 0))
      assert.deepEqual(decodeResourceDeltaPayload(entry.bytes), entry.delta)
   }
   assert.deepEqual(Array.from(declaredPayload), [1, 1, 45, 0])
   assert.deepEqual(Array.from(undeclaredPayload), [1, 0, 30, 0])
   assert.deepEqual(decodeResizeAdoptionDeclaration(declaredPayload), { acknowledgesResize: true, adoptionTimeoutSeconds: 45 })
   assert.deepEqual(decodeResizeAdoptionDeclaration(undeclaredPayload), { acknowledgesResize: false, adoptionTimeoutSeconds: 30 })

   assert.equal(subscriptionPairingPayload.length, 56)
   assert.equal(advertisementPairingPayload.length, 54)
   for (const [payload, fixture] of [
      [subscriptionPairingPayload, SUBSCRIPTION_PAIRING_FIXTURE],
      [advertisementPairingPayload, ADVERTISEMENT_PAIRING_FIXTURE]
   ] as const)
   {
      const pairing = decodePairingPayload(payload)
      assert.equal(pairing.activate, fixture.activate)
      assert.equal(pairing.role, fixture.role)
      assert.equal(pairing.serviceShardGroup, fixture.serviceShardGroup)
      assert.equal(pairing.peerShardGroup, fixture.peerShardGroup)
      assert.equal(pairing.port, fixture.port)
      assert.deepEqual(pairing.secret.bytes, PAIRING_FIXTURE_SECRET)
      assert.deepEqual(pairing.address.bytes, PAIRING_FIXTURE_ADDRESS)
      assert.equal(pairing.peerApplicationName, fixture.peerApplicationName)
   }
   assert.deepEqual(decodedParameters.subscriptionPairings[0], decodePairingPayload(subscriptionPairingPayload))
   assert.deepEqual(decodedParameters.advertisementPairings[0], decodePairingPayload(advertisementPairingPayload))

   assert.equal(statefulMemberRetirementPayload.length, 77)
   assert.equal(statefulMemberRetiredAckPayload.length, 25)
   assert.equal(statefulMemberRetirement.sequence, 9n)
   assert.equal(statefulMemberRetirement.shardGroup, 2)
   assert.deepEqual(buildStatefulMemberRetiredAckPayload(statefulMemberRetirement), statefulMemberRetiredAckPayload)
   assert.deepEqual(buildCredentialFailingPayload(CredentialKind.Api, "telnyx_bearer", 7n, "HTTP 401"), credentialFailingPayload)
   assert.equal(singleHolderPayload.length, 16)
   assert.deepEqual(decodeSingleHolderNotice(singleHolderPayload), {
      role: ServiceRole.Clients,
      shardGroup: 2,
      generation: 7n,
      isHolder: true
   })
   assert.equal(pairingHandoverPayload.length, 36)
   assert.deepEqual(decodePairingHandoverNotice(pairingHandoverPayload), {
      retiring: new U128(PAIRING_HANDOVER_RETIRING),
      replacement: new U128(PAIRING_HANDOVER_REPLACEMENT),
      deadlineMs: 30000
   })
   assert.deepEqual(buildPairingHandoverConfirmPayload(new U128(PAIRING_HANDOVER_RETIRING)), pairingHandoverConfirmPayload)
   for (const [payload, fixture] of [
      [fleetClustersPayload, FLEET_NOTICE_THREE],
      [fleetClustersRemovedPayload, FLEET_NOTICE_REMOVED]
   ] as const)
   {
      const notice = decodeFleetClustersNotice(payload)
      assert.equal(payload.length, 44 + 4 * fixture.count)
      assert.equal(notice.localTag, fixture.localTag)
      assert.equal(notice.historyPercent, fixture.historyPercent)
      assert.equal(notice.rosterGeneration, fixture.rosterGeneration)
      assert.deepEqual(Array.from({ length: 256 }, (_, tag) => tag).filter((tag) => fleetTagRetired(notice, tag)), fixture.retiredTags)
      assert.deepEqual(notice.clusters.map((it) => [it.tag, it.state, Number(it.reachable), Number(it.replicates)]), fixture.clusters)
   }
   assert.deepEqual(buildCousinProgressPayload({
      fromTag: 23,
      toTag: 7,
      state: CousinStreamState.Streaming,
      bytesBehind: 0x1112131415161718n,
      oldestWaitingMs: 1500n
   }), cousinProgressPayload)

   for (const frame of frames)
   {
      const parsed = parseMessageFrame(frame.bytes)
      assert.equal(parsed.topic, frame.bytes.readUInt16LE(4))
      if (frame.name === "frame.statistics.demo")
      {
         assert.deepEqual(decodeMetricPairs(parsed.payload), parsedStatistics)
      }
   }

   const malformed: MalformedEntry[] = []
   writeMalformedFixtures(malformed, subscriptionPairingPayload, containerParametersBytes, singleHolderPayload, statefulMemberRetirementPayload, pairingHandoverPayload)
   for (const entry of malformed)
   {
      const bytes = fs.readFileSync(path.join(FIXTURE_DIR, entry.file))
      assert.throws(() => decodeMalformed(entry.decoder, bytes), `${entry.name} must be rejected`)
   }

   entries.sort((left, right) => left.name.localeCompare(right.name))
   malformed.sort((left, right) => left.name.localeCompare(right.name))
   const manifest: FixtureManifest = {
      manifestVersion: VERSIONING.fixtureManifestVersion,
      wireSeries: VERSIONING.wireSeries,
      wireProtocolVersion: VERSIONING.wireProtocolVersion,
      fixtureCorpusVersion: VERSIONING.fixtureCorpusVersion,
      containerParametersMagic: VERSIONING.containerParametersMagic,
      credentialBundleMagic: VERSIONING.credentialBundleMagic,
      credentialDeltaMagic: VERSIONING.credentialDeltaMagic,
      policy: VERSIONING.policy,
      fixtures: entries,
      malformed
   }
   fs.writeFileSync(path.join(FIXTURE_DIR, "manifest.json"), `${JSON.stringify(manifest, null, 3)}\n`)
   console.log(`generated ${entries.length} fixtures and ${malformed.length} malformed fixtures in ${FIXTURE_DIR}`)
}

main()
