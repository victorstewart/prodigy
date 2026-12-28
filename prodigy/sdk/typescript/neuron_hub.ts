// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

import cluster from "node:cluster"
import * as fs from "node:fs"
import * as net from "node:net"
import { randomBytes } from "node:crypto"
import process from "node:process"
import { aegis128l } from "aegis-ts/aegis128l.js"

export const SDK_VERSION = "2.0.0"
export const WIRE_SERIES = "WIRE_V3"
export const WIRE_PROTOCOL_VERSION = 9
export const AEGIS_ALIGNMENT = 16
export const AEGIS_HEADER_BYTES = 24
export const AEGIS_MAX_FRAME_BYTES = 2 * 1024 * 1024
export const AEGIS_MIN_FRAME_BYTES = 48
export const AEGIS_NONCE_BYTES = 16
export const AEGIS_PAIRING_HASH_SEED = 0x4d595df4d0f33173n
export const AEGIS_TAG_BYTES = 16

const CONTAINER_PARAMETERS_MAGIC = Buffer.from("PRDPAR04", "ascii")
const CREDENTIAL_BUNDLE_MAGIC = Buffer.from("PRDBUN01", "ascii")
const CREDENTIAL_DELTA_MAGIC = Buffer.from("PRDDEL01", "ascii")
const FRAME_HEADER_SIZE = 8
const FRAME_ALIGNMENT = 16
const METRIC_PAIR_SIZE = 16
// The Neuron closes the stream on a statistics frame of more pairs.
export const MAX_METRIC_PAIRS_PER_FRAME = 1024

// Decoder limits shared by every Prodigy SDK. A frame larger than
// MAX_MESSAGE_FRAME_BYTES (the neuron's own control-frame ceiling) is rejected
// before its body is buffered, and a collection count is rejected before any
// allocation when it exceeds MAX_WIRE_COLLECTION_ELEMENTS or when the remaining
// payload is too short to encode that many elements.
export const MAX_MESSAGE_FRAME_BYTES = 256 * 1024 * 1024
export const MAX_WIRE_COLLECTION_ELEMENTS = 16 * 1024

// The encoded frames a reactor holds for the next Neuron while no stream is
// open, in bytes (the replay is not counted). A write that would hold more
// throws and holds nothing. Shared by every Prodigy SDK.
export const MAX_HELD_FRAME_BYTES = 16 * 1024 * 1024

// Smallest wire encoding of one element of each decoded collection.
const WIRE_STRING_MIN_BYTES = 4 // u32 length
const WIRE_STRING_PAIR_MIN_BYTES = 8 // two strings
const WIRE_IP_ADDRESS_MIN_BYTES = 17 // 16 bytes + bool
const WIRE_TLS_IDENTITY_MIN_BYTES = 52 // 4 strings, u64, 2 i64, 3 arrays
const WIRE_API_CREDENTIAL_MIN_BYTES = 48 // 3 strings, u64, 3 i64, map
const WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES = 73 // u64, u8, 16, 32, 2 i64
const WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES = 16 // u64, string, array
const WIRE_OWN_SERVICE_MIN_BYTES = 7 // u8, u32, u16
const WIRE_STARTUP_PAIRING_MIN_BYTES = 46 // pairing tail with a 1-byte name
const WIRE_FLAG_MIN_BYTES = 8 // u64

export class ProtocolError extends Error
{
   constructor(message: string)
   {
      super(message)
      this.name = "ProtocolError"
   }
}

// Wire strings are UTF-8. Invalid bytes are a malformed payload, rejected like
// any other defect, never replaced with U+FFFD: a silently altered key PEM or
// credential would reach the application as if it were genuine.
const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })

function decodeStrictUTF8(bytes: Uint8Array, what: string): string
{
   try
   {
      return STRICT_UTF8.decode(bytes)
   }
   catch
   {
      throw new ProtocolError(`${what} is not valid UTF-8`)
   }
}

export class U128
{
   readonly bytes: Uint8Array

   constructor(bytes: Uint8Array)
   {
      if (bytes.length !== 16)
      {
         throw new TypeError("u128 values must be 16 bytes")
      }

      this.bytes = Uint8Array.from(bytes)
   }
}

export class IPAddress
{
   readonly address: Uint8Array
   readonly isIPv6: boolean

   constructor(address: Uint8Array, isIPv6: boolean)
   {
      if (address.length !== 16)
      {
         throw new TypeError("IP addresses must be 16 bytes")
      }

      this.address = Uint8Array.from(address)
      this.isIPv6 = isIPv6
   }
}

export class IPPrefix
{
   readonly address: Uint8Array
   readonly cidr: number
   readonly isIPv6: boolean

   constructor(address: Uint8Array, cidr: number, isIPv6: boolean)
   {
      if (address.length !== 16)
      {
         throw new TypeError("IP prefixes must be 16 bytes")
      }

      this.address = Uint8Array.from(address)
      this.cidr = cidr
      this.isIPv6 = isIPv6
   }
}

// The role of a paired service. The values match Prodigy's
// prodigy/sdk/cpp/prodigy_service_role.h; 0 and 6-255 are invalid on the wire.
export const ServiceRole =
{
   Clients: 1,
   Siblings: 2,
   Cousins: 3,
   Seeding: 4,
   Sharding: 5
} as const

export type ServiceRole = (typeof ServiceRole)[keyof typeof ServiceRole]

// A stateless application's service, or a peer that has no shard group.
export const NO_SHARD_GROUP = 0xffffffff
export const MAX_APPLICATION_NAME_BYTES = 96

export function serviceRoleValid(role: number): role is ServiceRole
{
   return Number.isInteger(role) && role >= ServiceRole.Clients && role <= ServiceRole.Sharding
}

// Application names are 1-96 bytes of [A-Za-z0-9_.-] that do not start with a
// digit.
export function applicationNameValid(name: string | Uint8Array): boolean
{
   const bytes = typeof name === "string" ? Buffer.from(name, "latin1") : name
   if (typeof name === "string" && Buffer.byteLength(name, "utf8") !== bytes.length)
   {
      return false
   }
   if (bytes.length === 0 || bytes.length > MAX_APPLICATION_NAME_BYTES || (bytes[0] >= 0x30 && bytes[0] <= 0x39))
   {
      return false
   }

   for (const byte of bytes)
   {
      const valid = (byte >= 0x61 && byte <= 0x7a) || (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x30 && byte <= 0x39)
         || byte === 0x5f || byte === 0x2d || byte === 0x2e
      if (!valid)
      {
         return false
      }
   }

   return true
}

// One service this member advertises.
export interface OwnService
{
   role: ServiceRole
   shardGroup: number
   port: number
}

// A pairing as a container sees it: the peer application's name, the role of
// the paired service and its shard groups, then the address and the rest. The
// subscription (topic 5) and advertisement (topic 4) frames carry this one
// record; the direction supplies the meaning. In a subscriber's pairing the
// peer is the advertiser. In an advertiser's pairing the peer is the
// subscriber, and role/serviceShardGroup say which of this container's own
// services it is for.
export interface Pairing
{
   activate: boolean
   role: ServiceRole
   // The paired service's group, or NO_SHARD_GROUP for a stateless advertiser.
   serviceShardGroup: number
   // The peer member's own group, or NO_SHARD_GROUP if the peer is stateless.
   peerShardGroup: number
   // The advertiser's port.
   port: number
   secret: U128
   // The peer container's address.
   address: U128
   peerApplicationName: string
}

export type AdvertisementPairing = Pairing
export type SubscriptionPairing = Pairing

// One resize operation on ContainerTopic.ResourceDelta, both directions. The
// Neuron sends phase Request with the target; the container answers with the
// same deltaId and Adopted (what it now uses; it may answer more than once as
// adoption progresses), Rejected, or Deferred (grant fine, adoption pending).
export const ResourceDeltaPhase =
{
   Request: 0,
   Adopted: 1,
   Rejected: 2,
   Deferred: 3
} as const

export type ResourceDeltaPhase = (typeof ResourceDeltaPhase)[keyof typeof ResourceDeltaPhase]

export const ResourceDeltaCPUMode =
{
   Dedicated: 0,
   Shared: 1
} as const

export type ResourceDeltaCPUMode = (typeof ResourceDeltaCPUMode)[keyof typeof ResourceDeltaCPUMode]

// Why a store rejected or deferred: unspecified; RelaunchRequired (only a
// relaunch at the new size can do this); BelowAllocated (the target is below
// what the store has allocated).
export const ResourceDeltaReasonCode =
{
   Unspecified: 0,
   RelaunchRequired: 1,
   BelowAllocated: 2
} as const

export type ResourceDeltaReasonCode = (typeof ResourceDeltaReasonCode)[keyof typeof ResourceDeltaReasonCode]

export const RESOURCE_DELTA_VERSION = 2
export const RESOURCE_DELTA_MAX_REASON_BYTES = 256

export interface ResourceDelta
{
   phase: ResourceDeltaPhase
   deltaId: bigint
   cpuMode: ResourceDeltaCPUMode
   // Dedicated: whole cores. Shared: the core hint only; cpuMillis is the grant.
   logicalCores: number
   cpuMillis: number
   memoryMB: number
   storageMB: number
   // Dedicated: the inclusive CPU range of the grant. Shared: 0, 0.
   lowCPU: number
   highCPU: number
   isDownscale: boolean
   graceSeconds: number
   // Rejected and Deferred only; Unspecified otherwise.
   reasonCode: ResourceDeltaReasonCode
   reason: string
}

// Payload of every ready frame (ContainerTopic.Healthy): whether this
// container answers resizes and, when it does, how long the Neuron waits for
// an answer that is not Deferred.
export const RESIZE_ADOPTION_DECLARATION_VERSION = 1
export const RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS = 30
export const RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS = 600

export interface ResizeAdoptionDeclaration
{
   acknowledgesResize: boolean
   adoptionTimeoutSeconds: number
}

// Another member of this container's stateful application is permanently
// retired: its identity never returns. Restarts, in-place updates and transient
// disconnects never produce one. A non-zero replacement names the member that
// took its place; that member's pairings were delivered first.
export interface StatefulMemberRetirement
{
   sequence: bigint
   containerUuid: U128
   address: U128
   shardGroup: number
   replacementContainerUuid: U128
   replacementAddress: U128
}

export interface MetricPair
{
   key: bigint
   value: bigint
}

export interface TlsIdentity
{
   name: string
   generation: bigint
   notBeforeMs: bigint
   notAfterMs: bigint
   certPEM: string
   keyPEM: string
   chainPEM: string
   dnsSANs: string[]
   ipSANs: IPAddress[]
   tags: string[]
}

export interface ApiCredential
{
   name: string
   provider: string
   generation: bigint
   expiresAtMs: bigint
   activeFromMs: bigint
   sunsetAtMs: bigint
   material: string
   metadata: Map<string, string>
}

export interface TlsResumptionKeyEpoch
{
   generation: bigint
   role: number
   keyID: Buffer
   masterSecret: Buffer
   issueUntilMs: bigint
   acceptUntilMs: bigint
}

export interface TlsResumptionSnapshot
{
   generation: bigint
   wormholeName: string
   keyRing: TlsResumptionKeyEpoch[]
}

export interface CredentialBundle
{
   tlsIdentities: TlsIdentity[]
   apiCredentials: ApiCredential[]
   tlsResumptionSnapshots: TlsResumptionSnapshot[]
   bundleGeneration: bigint
}

export interface CredentialDelta
{
   bundleGeneration: bigint
   updatedTLS: TlsIdentity[]
   removedTLSNames: string[]
   updatedAPI: ApiCredential[]
   removedAPINames: string[]
   updatedResumptionSnapshots: TlsResumptionSnapshot[]
   removedResumptionWormholeNames: string[]
   reason: string
}

export interface ContainerParameters
{
   uuid: U128
   memoryMB: number
   storageMB: number
   logicalCores: number
   // Inherited cgroup FDs supplied by the runtime before the neuron FD.
   isolatedChildCgroups: number[]
   // The background child's inherited cgroup FD, or -1 when there is none.
   backgroundChildCgroup: number
   neuronFD: number
   lowCPU: number
   highCPU: number
   // This container's own application name.
   applicationName: string
   // Bit r is set when this member holds role r (siblings, cousins, seeding,
   // sharding). The sharding bit means the plan is sharded.
   ownRoles: number
   // This member's shard group, or NO_SHARD_GROUP when stateless.
   shardGroup: number
   // The plan's shard group count, or 0 when stateless.
   shardGroups: number
   ownServices: OwnService[]
   subscriptionPairings: SubscriptionPairing[]
   advertisementPairings: AdvertisementPairing[]
   private6: IPPrefix
   justCrashed: boolean
   datacenterUniqueTag: number
   flags: bigint[]
   credentialBundle: CredentialBundle | null
   taskAttemptNumber: number
}

// Which side of a pairing an Aegis session serves.
export const AegisRole =
{
   None: 0,
   Advertiser: 1,
   Subscriber: 2
} as const

export type AegisRole = (typeof AegisRole)[keyof typeof AegisRole]

export interface AegisFrameHeader
{
   size: number
   nonce: U128
   encryptedDataSize: number
}

export class AegisSession
{
   readonly secret: U128
   readonly role: AegisRole

   constructor(secret: U128, role: AegisRole = AegisRole.None)
   {
      this.secret = secret
      this.role = role
   }

   static fromAdvertisement(pairing: AdvertisementPairing): AegisSession
   {
      return new AegisSession(pairing.secret, AegisRole.Advertiser)
   }

   static fromSubscription(pairing: SubscriptionPairing): AegisSession
   {
      return new AegisSession(pairing.secret, AegisRole.Subscriber)
   }

   // gxhash64(secret[16], AEGIS_PAIRING_HASH_SEED)
   pairingHash(): bigint
   {
      return gxhash16(this.secret.bytes)
   }

   buildTFOData(aux: Uint8Array = Buffer.alloc(0)): Buffer
   {
      const out = Buffer.allocUnsafe(8 + aux.length)
      out.writeBigUInt64LE(this.pairingHash(), 0)
      out.set(aux, 8)
      return out
   }

   encrypt(plaintext: Uint8Array, nonce = new U128(randomBytes(AEGIS_NONCE_BYTES))): Buffer
   {
      const frame = Buffer.allocUnsafe(aegisFrameBytesForPlaintext(plaintext.length))
      return this.encryptInto(plaintext, frame, nonce)
   }

   encryptInto(plaintext: Uint8Array, out: Uint8Array, nonce = new U128(randomBytes(AEGIS_NONCE_BYTES))): Buffer
   {
      const frameBytes = aegisFrameBytesForPlaintext(plaintext.length)
      validateAegisFrameBytes(frameBytes)
      if (out.length < frameBytes)
      {
         throw new RangeError(`Aegis output buffer too small: have ${out.length}, need ${frameBytes}`)
      }

      const frame = Buffer.from(out.buffer, out.byteOffset, frameBytes)
      frame.writeUInt32LE(frameBytes, 0)
      frame.set(nonce.bytes, 4)
      frame.writeUInt32LE(plaintext.length + AEGIS_TAG_BYTES, 20)

      const ciphertext = Buffer.from(
         aegis128l(
            this.secret.bytes,
            nonce.bytes,
            frame.subarray(0, 4),
            { tagLength: AEGIS_TAG_BYTES }
         ).encrypt(plaintext)
      )
      ciphertext.copy(frame, AEGIS_HEADER_BYTES)
      frame.fill(0, AEGIS_HEADER_BYTES + ciphertext.length, frameBytes)
      return frame
   }

   decrypt(frameBytes: Uint8Array): { plaintext: Buffer, header: AegisFrameHeader }
   {
      const header = decodeAegisFrameHeader(frameBytes)
      const frame = Buffer.from(frameBytes)
      const plaintext = Buffer.from(
         aegis128l(
            this.secret.bytes,
            header.nonce.bytes,
            frame.subarray(0, 4),
            { tagLength: AEGIS_TAG_BYTES }
         ).decrypt(frame.subarray(AEGIS_HEADER_BYTES, AEGIS_HEADER_BYTES + header.encryptedDataSize))
      )
      return { plaintext, header }
   }
}

export const ContainerTopic =
{
   None: 0,
   Ping: 1,
   Pong: 2,
   Stop: 3,
   AdvertisementPairing: 4,
   SubscriptionPairing: 5,
   Healthy: 6,
   Message: 7,
   ResourceDelta: 8,
   DatacenterUniqueTag: 9,
   Statistics: 10,
   // 11 carried the retired resource delta ack; never reused.
   CredentialsRefresh: 12,
   WormholesRefresh: 13,
   RuntimeReady: 14,
   // 15-22, 24-26 and 29-36 are not SDK topics (30-36 are Prodigy-internal);
   // parsing rejects them.
   // Neuron -> container stateful-store authority, source cut and proof
   // recovery. The SDK accepts them and ignores the body.
   StatefulStoreSeedAuthority: 23,
   StatefulStoreSourceCut: 27,
   StatefulStoreProofRecovery: 28,
   StatefulMemberRetired: 37,
   // Neuron -> container only: this member's status for one of its
   // single-holder advertisements.
   SingleHolder: 38,
   // Neuron -> container only: the member's shard group and the deployment's
   // current shard-group count, sent when the count grows. No reply; the SDK
   // accepts it and ignores the body.
   StatefulShardGroups: 39,
   // 40 is container -> Neuron recovery progress, which no SDK sends yet.
   // 41 carried the retired conditional handoff; never reused.
   // Container -> Neuron only: a delivered credential does not work.
   CredentialFailing: 42,
   // An application's own metrics. This SDK does not offer them yet, so the
   // Neuron never asks; it accepts the topic and ignores the body.
   ApplicationMetrics: 43,
   // A read of a panel the deployment plan declares. This SDK does not answer
   // it yet; it accepts the topic and ignores the body.
   Panel: 44,
   // Move from one subscription pairing to another: the container declares that
   // it handles the notice, the Neuron sends it, the container confirms.
   PairingHandover: 45,
   // Neuron -> container only: the clusters of the fleet, whole each time.
   FleetClusters: 46,
   // Container -> Neuron only: how far one cousin stream has got.
   CousinProgress: 47,
   // Move the clients to other copies before the stop. This SDK does not take
   // part yet, so the Neuron never asks; it accepts the topic and ignores the
   // body.
   ClientHandover: 48
} as const

export type ContainerTopic = (typeof ContainerTopic)[keyof typeof ContainerTopic]

// The reported name is, in order: ApiCredential.name, TlsIdentity.name and
// TlsResumptionSnapshot.wormholeName.
export const CredentialKind =
{
   Api: 1,
   TlsIdentity: 2,
   TlsResumption: 3
} as const

export type CredentialKind = (typeof CredentialKind)[keyof typeof CredentialKind]

// The Neuron's pong names what it accepts in 8 little-endian bytes. An older
// Neuron's pong is empty.
export const NEURON_CAPABILITY_CREDENTIAL_FAILING = 1n << 0n
export const NEURON_CAPABILITY_PAIRING_HANDOVER = 1n << 2n
const CREDENTIAL_FAILURE_VERSION = 1
const CREDENTIAL_FAILURE_MAX_NAME_BYTES = 256
export const CREDENTIAL_FAILURE_MAX_REASON_BYTES = 128
// Reports a hub keeps of one credential, whose oldest makes room, and in all.
export const CREDENTIAL_FAILURE_MAX_PER_CREDENTIAL = 4
export const CREDENTIAL_FAILURE_MAX_REPORTS = 256

export interface MessageFrame
{
   topic: ContainerTopic
   payload: Buffer
}

function parseTopic(value: number): ContainerTopic
{
   switch (value)
   {
      case ContainerTopic.None:
      case ContainerTopic.Ping:
      case ContainerTopic.Pong:
      case ContainerTopic.Stop:
      case ContainerTopic.AdvertisementPairing:
      case ContainerTopic.SubscriptionPairing:
      case ContainerTopic.Healthy:
      case ContainerTopic.Message:
      case ContainerTopic.ResourceDelta:
      case ContainerTopic.DatacenterUniqueTag:
      case ContainerTopic.Statistics:
      case ContainerTopic.CredentialsRefresh:
      case ContainerTopic.WormholesRefresh:
      case ContainerTopic.RuntimeReady:
      case ContainerTopic.StatefulStoreSeedAuthority:
      case ContainerTopic.StatefulStoreSourceCut:
      case ContainerTopic.StatefulStoreProofRecovery:
      case ContainerTopic.StatefulMemberRetired:
      case ContainerTopic.SingleHolder:
      case ContainerTopic.StatefulShardGroups:
      case ContainerTopic.CredentialFailing:
      case ContainerTopic.ApplicationMetrics:
      case ContainerTopic.Panel:
      case ContainerTopic.PairingHandover:
      case ContainerTopic.FleetClusters:
      case ContainerTopic.CousinProgress:
      case ContainerTopic.ClientHandover:
      {
         return value
      }
      default:
      {
         throw new ProtocolError(`unknown topic ${value}`)
      }
   }
}

class Reader
{
   private readonly data: Buffer
   private offset = 0

   constructor(data: Uint8Array)
   {
      this.data = Buffer.from(data)
   }

   done(): boolean
   {
      return this.offset === this.data.length
   }

   raw(count: number): Buffer
   {
      if (count < 0 || this.offset + count > this.data.length)
      {
         throw new ProtocolError("truncated payload")
      }

      const start = this.offset
      this.offset += count
      return this.data.subarray(start, this.offset)
   }

   expect(marker: Uint8Array): void
   {
      if (!this.raw(marker.length).equals(Buffer.from(marker)))
      {
         throw new ProtocolError("unexpected magic")
      }
   }

   u8(): number
   {
      return this.raw(1)[0]
   }

   boolean(): boolean
   {
      const value = this.u8()
      if (value !== 0 && value !== 1)
      {
         throw new ProtocolError("invalid boolean")
      }

      return value === 1
   }

   u16(): number
   {
      return this.raw(2).readUInt16LE(0)
   }

   u32(): number
   {
      return this.raw(4).readUInt32LE(0)
   }

   collectionCount(minElementBytes: number): number
   {
      const count = this.u32()
      if (count > MAX_WIRE_COLLECTION_ELEMENTS)
      {
         throw new ProtocolError("wire collection exceeds limit")
      }
      if (count > Math.floor((this.data.length - this.offset) / minElementBytes))
      {
         throw new ProtocolError("wire collection exceeds remaining payload")
      }

      return count
   }

   i32(): number
   {
      return this.raw(4).readInt32LE(0)
   }

   u64(): bigint
   {
      return this.raw(8).readBigUInt64LE(0)
   }

   i64(): bigint
   {
      return this.raw(8).readBigInt64LE(0)
   }

   u128(): U128
   {
      return new U128(this.raw(16))
   }

   string(): string
   {
      return decodeStrictUTF8(this.raw(this.u32()), "wire string")
   }
}

class Writer
{
   private readonly parts: Buffer[] = []

   raw(value: Uint8Array): void
   {
      this.parts.push(Buffer.from(value))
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

function decodeIPAddress(reader: Reader): IPAddress
{
   return new IPAddress(reader.raw(16), reader.boolean())
}

function decodeIPPrefix(reader: Reader): IPPrefix
{
   const address = decodeIPAddress(reader)
   return new IPPrefix(address.address, reader.u8(), address.isIPv6)
}

function decodeStringArray(reader: Reader): string[]
{
   const values: string[] = []
   const count = reader.collectionCount(WIRE_STRING_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      values.push(reader.string())
   }

   return values
}

function skipStringArray(reader: Reader): void
{
   const count = reader.collectionCount(WIRE_STRING_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      reader.string()
   }
}

function decodeTlsResumptionKeyEpoch(reader: Reader): TlsResumptionKeyEpoch
{
   const generation = reader.u64()
   const role = reader.u8()
   if (role > 1)
   {
      throw new ProtocolError("invalid tls resumption key role")
   }
   return {
      generation,
      role,
      keyID: reader.raw(16),
      masterSecret: reader.raw(32),
      issueUntilMs: reader.i64(),
      acceptUntilMs: reader.i64()
   }
}

function decodeTlsResumptionSnapshots(reader: Reader): TlsResumptionSnapshot[]
{
   const snapshots: TlsResumptionSnapshot[] = []
   const count = reader.collectionCount(WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      const generation = reader.u64()
      const wormholeName = reader.string()
      snapshots.push({
         generation,
         wormholeName,
         keyRing: Array.from({ length: reader.collectionCount(WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES) }, () => decodeTlsResumptionKeyEpoch(reader))
      })
   }
   return snapshots
}

function decodeIPAddressArray(reader: Reader): IPAddress[]
{
   const values: IPAddress[] = []
   const count = reader.collectionCount(WIRE_IP_ADDRESS_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      values.push(decodeIPAddress(reader))
   }

   return values
}

function decodeTLSIdentity(reader: Reader): TlsIdentity
{
   return {
      name: reader.string(),
      generation: reader.u64(),
      notBeforeMs: reader.i64(),
      notAfterMs: reader.i64(),
      certPEM: reader.string(),
      keyPEM: reader.string(),
      chainPEM: reader.string(),
      dnsSANs: decodeStringArray(reader),
      ipSANs: decodeIPAddressArray(reader),
      tags: decodeStringArray(reader)
   }
}

function decodeApiCredential(reader: Reader): ApiCredential
{
   const metadata = new Map<string, string>()
   const name = reader.string()
   const provider = reader.string()
   const generation = reader.u64()
   const expiresAtMs = reader.i64()
   const activeFromMs = reader.i64()
   const sunsetAtMs = reader.i64()
   const material = reader.string()
   const metadataCount = reader.collectionCount(WIRE_STRING_PAIR_MIN_BYTES)

   for (let index = 0; index < metadataCount; index += 1)
   {
      metadata.set(reader.string(), reader.string())
   }

   return {
      name,
      provider,
      generation,
      expiresAtMs,
      activeFromMs,
      sunsetAtMs,
      material,
      metadata
   }
}

function decodeCredentialBundleFields(reader: Reader): CredentialBundle
{
   const tlsIdentities: TlsIdentity[] = []
   const apiCredentials: ApiCredential[] = []
   const tlsCount = reader.collectionCount(WIRE_TLS_IDENTITY_MIN_BYTES)

   for (let index = 0; index < tlsCount; index += 1)
   {
      tlsIdentities.push(decodeTLSIdentity(reader))
   }

   const apiCount = reader.collectionCount(WIRE_API_CREDENTIAL_MIN_BYTES)
   for (let index = 0; index < apiCount; index += 1)
   {
      apiCredentials.push(decodeApiCredential(reader))
   }

   const bundleGeneration = reader.u64()
   const tlsResumptionSnapshots = decodeTlsResumptionSnapshots(reader)
   return {
      tlsIdentities,
      apiCredentials,
      tlsResumptionSnapshots,
      bundleGeneration
   }
}

export function decodeCredentialBundle(data: Uint8Array): CredentialBundle
{
   const reader = new Reader(data)
   reader.expect(CREDENTIAL_BUNDLE_MAGIC)
   const bundle = decodeCredentialBundleFields(reader)
   if (!reader.done())
   {
      throw new ProtocolError("credential bundle has trailing bytes")
   }

   return bundle
}

export function decodeCredentialDelta(data: Uint8Array): CredentialDelta
{
   const reader = new Reader(data)
   reader.expect(CREDENTIAL_DELTA_MAGIC)
   const delta: CredentialDelta = {
      bundleGeneration: reader.u64(),
      updatedTLS: [],
      removedTLSNames: [],
      updatedAPI: [],
      removedAPINames: [],
      updatedResumptionSnapshots: [],
      removedResumptionWormholeNames: [],
      reason: ""
   }
   const updatedTLSCount = reader.collectionCount(WIRE_TLS_IDENTITY_MIN_BYTES)

   for (let index = 0; index < updatedTLSCount; index += 1)
   {
      delta.updatedTLS.push(decodeTLSIdentity(reader))
   }

   delta.removedTLSNames = decodeStringArray(reader)

   const updatedAPICount = reader.collectionCount(WIRE_API_CREDENTIAL_MIN_BYTES)
   for (let index = 0; index < updatedAPICount; index += 1)
   {
      delta.updatedAPI.push(decodeApiCredential(reader))
   }

   delta.removedAPINames = decodeStringArray(reader)
   delta.reason = reader.string()
   delta.updatedResumptionSnapshots = decodeTlsResumptionSnapshots(reader)
   delta.removedResumptionWormholeNames = decodeStringArray(reader)

   if (!reader.done())
   {
      throw new ProtocolError("credential delta has trailing bytes")
   }

   return delta
}

// The pairing body from `role` onward, as the startup parameters carry it:
// role u8, reserved u8 (0), serviceShardGroup u32, peerShardGroup u32, port u16,
// secret u128, address u128, nameLength u8, name.
function decodePairingTail(reader: Reader, activate: boolean): Pairing
{
   const role = reader.u8()
   const reserved = reader.u8()
   const serviceShardGroup = reader.u32()
   const peerShardGroup = reader.u32()
   const port = reader.u16()
   const secret = reader.u128()
   const address = reader.u128()
   const name = reader.raw(reader.u8())
   if (reserved !== 0)
   {
      throw new ProtocolError("pairing reserved byte is not zero")
   }
   if (!serviceRoleValid(role))
   {
      throw new ProtocolError(`invalid pairing role ${role}`)
   }
   if (!applicationNameValid(name))
   {
      throw new ProtocolError("invalid pairing peer application name")
   }

   return {
      activate,
      role,
      serviceShardGroup,
      peerShardGroup,
      port,
      secret,
      address,
      peerApplicationName: name.toString("latin1")
   }
}

function decodeStartupPairings(reader: Reader): Pairing[]
{
   const pairings: Pairing[] = []
   const count = reader.collectionCount(WIRE_STARTUP_PAIRING_MIN_BYTES)
   for (let index = 0; index < count; index += 1)
   {
      pairings.push(decodePairingTail(reader, true))
   }

   return pairings
}

const MAX_ISOLATED_CHILD_CGROUPS = 64
const OWN_ROLES_VALID_BITS = 0b0011_1110

export function decodeContainerParameters(data: Uint8Array): ContainerParameters
{
   const reader = new Reader(data)
   reader.expect(CONTAINER_PARAMETERS_MAGIC)

   const uuid = reader.u128()
   const memoryMB = reader.u32()
   const storageMB = reader.u32()
   const logicalCores = reader.u16()
   const isolatedChildCgroups: number[] = []
   const cgroupCount = reader.u8()
   if (cgroupCount > MAX_ISOLATED_CHILD_CGROUPS)
   {
      throw new ProtocolError("too many isolated child cgroups")
   }
   for (let index = 0; index < cgroupCount; index += 1)
   {
      const fd = reader.i32()
      if (fd < 3)
      {
         throw new ProtocolError("invalid isolated child cgroup fd")
      }
      isolatedChildCgroups.push(fd)
   }

   const backgroundChildCgroup = reader.i32()
   if (backgroundChildCgroup !== -1 && backgroundChildCgroup < 3)
   {
      throw new ProtocolError("invalid background child cgroup fd")
   }
   const neuronFD = reader.i32()
   const lowCPU = reader.i32()
   const highCPU = reader.i32()
   const applicationName = reader.raw(reader.u8())
   if (!applicationNameValid(applicationName))
   {
      throw new ProtocolError("invalid application name")
   }

   const ownRoles = reader.u8()
   if ((ownRoles & ~OWN_ROLES_VALID_BITS) !== 0)
   {
      throw new ProtocolError("invalid own roles")
   }

   const shardGroup = reader.u32()
   const shardGroups = reader.u32()
   const ownServices: OwnService[] = []
   const ownServiceCount = reader.collectionCount(WIRE_OWN_SERVICE_MIN_BYTES)
   for (let index = 0; index < ownServiceCount; index += 1)
   {
      const role = reader.u8()
      if (!serviceRoleValid(role))
      {
         throw new ProtocolError(`invalid own service role ${role}`)
      }
      ownServices.push({ role, shardGroup: reader.u32(), port: reader.u16() })
   }

   const parameters: ContainerParameters = {
      uuid,
      memoryMB,
      storageMB,
      logicalCores,
      isolatedChildCgroups,
      backgroundChildCgroup,
      neuronFD,
      lowCPU,
      highCPU,
      applicationName: applicationName.toString("latin1"),
      ownRoles,
      shardGroup,
      shardGroups,
      ownServices,
      subscriptionPairings: decodeStartupPairings(reader),
      advertisementPairings: decodeStartupPairings(reader),
      private6: decodeIPPrefix(reader),
      justCrashed: reader.boolean(),
      datacenterUniqueTag: reader.u8(),
      flags: [],
      credentialBundle: null,
      taskAttemptNumber: 0
   }

   const flagCount = reader.collectionCount(WIRE_FLAG_MIN_BYTES)
   for (let index = 0; index < flagCount; index += 1)
   {
      parameters.flags.push(reader.u64())
   }

   if (reader.boolean())
   {
      parameters.credentialBundle = decodeCredentialBundleFields(reader)
   }

   // deployment_id is carried on the wire but not exposed to applications.
   reader.u64()
   parameters.taskAttemptNumber = reader.u32()

   if (!reader.done())
   {
      throw new ProtocolError("container parameters have trailing bytes")
   }

   return parameters
}

function readAllFromFD(fd: number): Buffer
{
   if (fd < 0)
   {
      throw new ProtocolError(`invalid fd ${fd}`)
   }

   const chunks: Buffer[] = []
   let position = 0
   for (;;)
   {
      const buffer = Buffer.allocUnsafe(65536)
      const bytesRead = fs.readSync(fd, buffer, 0, buffer.length, position)
      if (bytesRead === 0)
      {
         return Buffer.concat(chunks)
      }

      chunks.push(buffer.subarray(0, bytesRead))
      position += bytesRead
      if (position > MAX_MESSAGE_FRAME_BYTES)
      {
         throw new ProtocolError("bootstrap payload exceeds limit")
      }
   }
}

export function loadContainerParametersFromEnvOrArgv(
   argv: string[] = process.argv,
   env: NodeJS.ProcessEnv = process.env): ContainerParameters
{
   const fdText = env.PRODIGY_PARAMS_FD
   if (fdText)
   {
      const fd = Number.parseInt(fdText, 10)
      if (!Number.isInteger(fd))
      {
         throw new ProtocolError(`invalid PRODIGY_PARAMS_FD ${fdText}`)
      }

      try
      {
         return decodeContainerParameters(readAllFromFD(fd))
      }
      finally
      {
         fs.closeSync(fd)
      }
   }

   if (argv.length > 2)
   {
      return decodeContainerParameters(Buffer.from(argv[2], "latin1"))
   }

   throw new ProtocolError("missing PRODIGY_PARAMS_FD and argv bootstrap payload")
}

function readExact(fd: number, size: number): Buffer
{
   const buffer = Buffer.allocUnsafe(size)
   let offset = 0
   while (offset < size)
   {
      const bytesRead = fs.readSync(fd, buffer, offset, size - offset, null)
      if (bytesRead === 0)
      {
         throw new ProtocolError("socket closed")
      }

      offset += bytesRead
   }

   return buffer
}

function writeAll(fd: number, data: Uint8Array): void
{
   let offset = 0
   const buffer = Buffer.from(data)
   while (offset < buffer.length)
   {
      const bytesWritten = fs.writeSync(fd, buffer, offset, buffer.length - offset)
      if (bytesWritten <= 0)
      {
         throw new ProtocolError("short write")
      }

      offset += bytesWritten
   }
}

export function buildMessageFrame(topic: ContainerTopic, payload: Uint8Array = Buffer.alloc(0)): Buffer
{
   if (payload.length > MAX_MESSAGE_FRAME_BYTES - FRAME_HEADER_SIZE)
   {
      throw new ProtocolError("frame exceeds limit")
   }
   const padding = (FRAME_ALIGNMENT - ((FRAME_HEADER_SIZE + payload.length) % FRAME_ALIGNMENT)) % FRAME_ALIGNMENT
   const size = FRAME_HEADER_SIZE + payload.length + padding
   const frame = Buffer.alloc(size)

   frame.writeUInt32LE(size, 0)
   frame.writeUInt16LE(topic, 4)
   frame[6] = padding
   frame[7] = FRAME_HEADER_SIZE
   Buffer.from(payload).copy(frame, FRAME_HEADER_SIZE)
   return frame
}

export function encodeResizeAdoptionDeclaration(declaration: ResizeAdoptionDeclaration): Buffer
{
   if (declaration.acknowledgesResize &&
      (!Number.isInteger(declaration.adoptionTimeoutSeconds) || declaration.adoptionTimeoutSeconds < 1 ||
         declaration.adoptionTimeoutSeconds > RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS))
   {
      throw new RangeError("resize adoption timeout must be 1..600 seconds")
   }

   const writer = new Writer()
   writer.u8(RESIZE_ADOPTION_DECLARATION_VERSION)
   writer.boolean(declaration.acknowledgesResize)
   writer.u16(declaration.acknowledgesResize ? declaration.adoptionTimeoutSeconds : RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS)
   return writer.finish()
}

export function decodeResizeAdoptionDeclaration(payload: Uint8Array): ResizeAdoptionDeclaration
{
   const reader = new Reader(payload)
   if (reader.u8() !== RESIZE_ADOPTION_DECLARATION_VERSION)
   {
      throw new ProtocolError("unsupported resize adoption declaration version")
   }

   const acknowledgesResize = reader.boolean()
   const timeoutSeconds = reader.u16()
   if (!reader.done())
   {
      throw new ProtocolError("resize adoption declaration has trailing bytes")
   }
   if (!acknowledgesResize)
   {
      return { acknowledgesResize, adoptionTimeoutSeconds: RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS }
   }
   if (timeoutSeconds < 1 || timeoutSeconds > RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS)
   {
      throw new ProtocolError("resize adoption timeout out of range")
   }

   return { acknowledgesResize, adoptionTimeoutSeconds: timeoutSeconds }
}

// The ready frame always carries the declaration; without one it declares
// that this container does not answer resizes.
export function buildReadyFrame(
   declaration: ResizeAdoptionDeclaration = { acknowledgesResize: false, adoptionTimeoutSeconds: RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS }): Buffer
{
   return buildMessageFrame(ContainerTopic.Healthy, encodeResizeAdoptionDeclaration(declaration))
}

export function buildRuntimeReadyFrame(): Buffer
{
   return buildMessageFrame(ContainerTopic.RuntimeReady)
}

// Builds one frame and does not split it.
export function buildStatisticsFrame(metrics: Iterable<MetricPair>): Buffer
{
   return buildMessageFrame(ContainerTopic.Statistics, encodeMetricPairs(metrics))
}

function resourceDeltaReasoned(phase: ResourceDeltaPhase): boolean
{
   return phase === ResourceDeltaPhase.Rejected || phase === ResourceDeltaPhase.Deferred
}

function resourceDeltaCPURangeValid(delta: ResourceDelta): boolean
{
   return delta.cpuMode === ResourceDeltaCPUMode.Shared ? (delta.lowCPU | delta.highCPU) === 0 : delta.lowCPU <= delta.highCPU
}

export function encodeResourceDeltaPayload(delta: ResourceDelta): Buffer
{
   const reason = Buffer.from(delta.reason, "utf8")
   const reasoned = resourceDeltaReasoned(delta.phase)
   if (delta.phase < ResourceDeltaPhase.Request || delta.phase > ResourceDeltaPhase.Deferred ||
      (delta.cpuMode !== ResourceDeltaCPUMode.Dedicated && delta.cpuMode !== ResourceDeltaCPUMode.Shared) ||
      delta.deltaId <= 0n || delta.deltaId > 0xffffffffffffffffn ||
      delta.reasonCode < ResourceDeltaReasonCode.Unspecified || delta.reasonCode > ResourceDeltaReasonCode.BelowAllocated ||
      reason.length > RESOURCE_DELTA_MAX_REASON_BYTES ||
      (!reasoned && (reason.length > 0 || delta.reasonCode !== ResourceDeltaReasonCode.Unspecified)) ||
      !resourceDeltaCPURangeValid(delta))
   {
      throw new RangeError("invalid resource delta")
   }

   const writer = new Writer()
   writer.u8(RESOURCE_DELTA_VERSION)
   writer.u8(delta.phase)
   writer.u64(delta.deltaId)
   writer.u8(delta.cpuMode)
   writer.u16(delta.logicalCores)
   writer.u32(delta.cpuMillis)
   writer.u32(delta.memoryMB)
   writer.u32(delta.storageMB)
   writer.u16(delta.lowCPU)
   writer.u16(delta.highCPU)
   writer.boolean(delta.isDownscale)
   writer.u32(delta.graceSeconds)
   writer.u8(delta.reasonCode)
   writer.u16(reason.length)
   writer.raw(reason)
   return writer.finish()
}

export function buildResourceDeltaFrame(delta: ResourceDelta): Buffer
{
   return buildMessageFrame(ContainerTopic.ResourceDelta, encodeResourceDeltaPayload(delta))
}

export function buildCredentialsRefreshAckFrame(payload: Uint8Array = Buffer.alloc(0)): Buffer
{
   return buildMessageFrame(ContainerTopic.CredentialsRefresh, payload)
}

const STATEFUL_MEMBER_RETIREMENT_VERSION = 2
const STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES = 1 + 8 + 16 + 16 + 4 + 16 + 16
const STATEFUL_MEMBER_RETIREMENT_ACK_VERSION = 1
const U64_MAX = 0xffffffffffffffffn

function isZeroU128(value: U128): boolean
{
   return value.bytes.every((byte) => byte === 0)
}

function sameU128(left: U128, right: U128): boolean
{
   return Buffer.from(left.bytes).equals(Buffer.from(right.bytes))
}

// version(1) = 2, sequence(8) containerUUID(16) address(16) shardGroup(4)
// replacementContainerUUID(16) replacementAddress(16): exactly 77 bytes.
export function decodeStatefulMemberRetirementPayload(payload: Uint8Array): StatefulMemberRetirement
{
   if (payload.length !== STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES)
   {
      throw new ProtocolError("stateful member retirement has invalid length")
   }

   const reader = new Reader(payload)
   if (reader.u8() !== STATEFUL_MEMBER_RETIREMENT_VERSION)
   {
      throw new ProtocolError("unsupported stateful member retirement version")
   }

   const retirement: StatefulMemberRetirement = {
      sequence: reader.u64(),
      containerUuid: reader.u128(),
      address: reader.u128(),
      shardGroup: reader.u32(),
      replacementContainerUuid: reader.u128(),
      replacementAddress: reader.u128()
   }

   if (!reader.done()
      || retirement.sequence === 0n
      || retirement.sequence === U64_MAX
      || isZeroU128(retirement.containerUuid)
      || sameU128(retirement.replacementContainerUuid, retirement.containerUuid)
      || (isZeroU128(retirement.replacementContainerUuid) && !isZeroU128(retirement.replacementAddress)))
   {
      throw new ProtocolError("invalid stateful member retirement")
   }

   return retirement
}

// version(1) sequence(8) retiredContainerUUID(16)
export function buildStatefulMemberRetiredAckPayload(retirement: StatefulMemberRetirement): Buffer
{
   if (retirement.sequence === 0n || retirement.sequence === U64_MAX || isZeroU128(retirement.containerUuid))
   {
      throw new RangeError("invalid stateful member retirement acknowledgement")
   }

   const writer = new Writer()
   writer.u8(STATEFUL_MEMBER_RETIREMENT_ACK_VERSION)
   writer.u64(retirement.sequence)
   writer.raw(retirement.containerUuid.bytes)
   return writer.finish()
}

export function buildStatefulMemberRetiredAckFrame(retirement: StatefulMemberRetirement): Buffer
{
   return buildMessageFrame(ContainerTopic.StatefulMemberRetired, buildStatefulMemberRetiredAckPayload(retirement))
}

// version(1) kind(1) generation(8) nameLength(2) name reasonLength(2) reason.
// The reason is cut to 128 bytes.
export function buildCredentialFailingPayload(kind: CredentialKind, name: string, generation: bigint, reason = ""): Buffer
{
   const nameBytes = Buffer.from(name, "utf8")
   const reasonBytes = Buffer.from(reason, "utf8").subarray(0, CREDENTIAL_FAILURE_MAX_REASON_BYTES)
   if (kind < CredentialKind.Api || kind > CredentialKind.TlsResumption || generation <= 0n || generation > U64_MAX
      || nameBytes.length === 0 || nameBytes.length > CREDENTIAL_FAILURE_MAX_NAME_BYTES)
   {
      throw new RangeError("invalid credential failure")
   }

   const writer = new Writer()
   writer.u8(CREDENTIAL_FAILURE_VERSION)
   writer.u8(kind)
   writer.u64(generation)
   writer.u16(nameBytes.length)
   writer.raw(nameBytes)
   writer.u16(reasonBytes.length)
   writer.raw(reasonBytes)
   return writer.finish()
}

export function buildCredentialFailingFrame(kind: CredentialKind, name: string, generation: bigint, reason = ""): Buffer
{
   return buildMessageFrame(ContainerTopic.CredentialFailing, buildCredentialFailingPayload(kind, name, generation, reason))
}

// The pairing handover notice: exactly 36 bytes, little-endian, packed:
// retiring u128, replacement u128, deadline_ms u32.
export const PAIRING_HANDOVER_NOTICE_BYTES = 36
export const PAIRING_HANDOVER_MAX_DEADLINE_MS = 600_000

// Both pairings by secret.
export interface PairingHandover
{
   retiring: U128
   replacement: U128
   deadlineMs: number
}

// Strict: exactly 36 bytes, two different nonzero secrets and a deadline of
// 1..600000 ms.
export function decodePairingHandoverNotice(payload: Uint8Array): PairingHandover
{
   if (payload.length !== PAIRING_HANDOVER_NOTICE_BYTES)
   {
      throw new ProtocolError("pairing handover notice must be exactly 36 bytes")
   }

   const reader = new Reader(payload)
   const handover: PairingHandover = {
      retiring: reader.u128(),
      replacement: reader.u128(),
      deadlineMs: reader.u32()
   }
   if (isZeroU128(handover.retiring)
      || isZeroU128(handover.replacement)
      || sameU128(handover.retiring, handover.replacement)
      || handover.deadlineMs === 0
      || handover.deadlineMs > PAIRING_HANDOVER_MAX_DEADLINE_MS)
   {
      throw new ProtocolError("invalid pairing handover")
   }

   return handover
}

// The 16 bytes of the retiring pairing's secret.
export function buildPairingHandoverConfirmPayload(retiring: U128): Buffer
{
   if (isZeroU128(retiring))
   {
      throw new RangeError("pairing handover confirmation needs a nonzero secret")
   }

   return Buffer.from(retiring.bytes)
}

export function buildPairingHandoverConfirmFrame(retiring: U128): Buffer
{
   return buildMessageFrame(ContainerTopic.PairingHandover, buildPairingHandoverConfirmPayload(retiring))
}

// Joining takes no traffic at the shared client addresses yet; Draining has
// stopped taking it. Both still replicate.
export const FleetClusterState =
{
   Joining: 1,
   Serving: 2,
   Draining: 3
} as const

export type FleetClusterState = (typeof FleetClusterState)[keyof typeof FleetClusterState]

// The fleet notice: 44 + 4n bytes, little-endian, packed: version u8 (1),
// local_tag u8, history_percent u8 (1-100), count u8, roster_generation u64
// (never 0), retired_tags 32 bytes, then count of { tag u8, state u8,
// reachable u8, replicates u8 } by ascending tag.
export const FLEET_CLUSTERS_NOTICE_VERSION = 1
export const FLEET_CLUSTERS_NOTICE_FIXED_BYTES = 44

export interface FleetCluster
{
   // The cluster's datacenter tag.
   tag: number
   state: FleetClusterState
   // What this container's cluster sees of its link: a hint, never a vote.
   reachable: boolean
   // Whether this store's cousins there exchange writes with it.
   replicates: boolean
}

// A store keeps the writes that a replicating cluster has not confirmed,
// reachable or not, up to historyPercent of its storage, and drops them once
// that cluster is retired. It never waits for one.
export interface FleetClusters
{
   // This container's own cluster. Once that was removed from the fleet it is
   // retired and missing from clusters, and nothing replicates.
   localTag: number
   historyPercent: number
   rosterGeneration: bigint
   // One bit for each tag whose cluster left for good; see fleetTagRetired.
   retiredTags: Buffer
   // Ascending by tag, with this container's own cluster among them.
   clusters: FleetCluster[]
}

export function fleetTagRetired(notice: FleetClusters, tag: number): boolean
{
   return ((notice.retiredTags[tag >> 3] ?? 0) & (1 << (tag & 7))) !== 0
}

// Strict: exactly 44 + 4n bytes, version 1, and a roster in which every listed
// tag is nonzero, ascending and not retired. The own cluster is listed without
// replicating, or it is retired and nothing replicates.
export function decodeFleetClustersNotice(payload: Uint8Array): FleetClusters
{
   if (payload.length < FLEET_CLUSTERS_NOTICE_FIXED_BYTES || payload.length !== FLEET_CLUSTERS_NOTICE_FIXED_BYTES + 4 * payload[3]!)
   {
      throw new ProtocolError("fleet notice must be exactly 44 + 4n bytes")
   }
   const buffer = Buffer.from(payload)
   if (buffer[0] !== FLEET_CLUSTERS_NOTICE_VERSION)
   {
      throw new ProtocolError("unsupported fleet notice version")
   }
   const notice: FleetClusters = {
      localTag: buffer[1]!,
      historyPercent: buffer[2]!,
      rosterGeneration: buffer.readBigUInt64LE(4),
      retiredTags: buffer.subarray(12, FLEET_CLUSTERS_NOTICE_FIXED_BYTES),
      clusters: []
   }
   if (notice.localTag === 0 || notice.historyPercent === 0 || notice.historyPercent > 100 ||
       notice.rosterGeneration === 0n || fleetTagRetired(notice, 0))
   {
      throw new ProtocolError("invalid fleet notice")
   }

   const removed = fleetTagRetired(notice, notice.localTag)
   let localListed = false
   let previous = 0
   for (let offset = FLEET_CLUSTERS_NOTICE_FIXED_BYTES; offset < buffer.length; offset += 4)
   {
      const [tag, state, reachable, replicates] = buffer.subarray(offset, offset + 4) as unknown as [number, number, number, number]
      const local = tag === notice.localTag
      if (tag <= previous || fleetTagRetired(notice, tag) || state < FleetClusterState.Joining || state > FleetClusterState.Draining ||
          reachable > 1 || replicates > 1 || (replicates === 1 && (local || removed)))
      {
         throw new ProtocolError(`invalid fleet cluster ${tag}`)
      }
      localListed ||= local
      previous = tag
      notice.clusters.push({ tag, state: state as FleetClusterState, reachable: reachable === 1, replicates: replicates === 1 })
   }
   if (localListed === removed)
   {
      throw new ProtocolError("fleet notice does not list its own cluster")
   }
   return notice
}

// Waiting: no cousin of that cluster is connected. Copying: taking or giving a
// full copy. Streaming: following writes. Behind: past its history, so the
// cousin must take a fresh copy.
export const CousinStreamState =
{
   Waiting: 1,
   Copying: 2,
   Streaming: 3,
   Behind: 4
} as const

export type CousinStreamState = (typeof CousinStreamState)[keyof typeof CousinStreamState]

// How far one stream of this container's shard group has got. Exactly one of
// the two tags is this container's own cluster. Only the sending side knows
// the two amounts; a receiving store leaves them 0.
export interface CousinProgress
{
   fromTag: number
   toTag: number
   state: CousinStreamState
   bytesBehind: bigint
   oldestWaitingMs: bigint
}

export const COUSIN_PROGRESS_VERSION = 1
export const COUSIN_PROGRESS_BYTES = 20

// version u8 (1), from_tag u8, to_tag u8, state u8, bytes_behind u64,
// oldest_waiting_ms u64.
export function buildCousinProgressPayload(progress: CousinProgress): Buffer
{
   const tagValid = (tag: number): boolean => Number.isInteger(tag) && tag >= 1 && tag <= 0xFF
   if (!tagValid(progress.fromTag) || !tagValid(progress.toTag) || progress.fromTag === progress.toTag ||
       !(Object.values(CousinStreamState) as number[]).includes(progress.state))
   {
      throw new RangeError("cousin progress needs two different nonzero tags and a valid state")
   }

   const payload = Buffer.alloc(COUSIN_PROGRESS_BYTES)
   payload[0] = COUSIN_PROGRESS_VERSION
   payload[1] = progress.fromTag
   payload[2] = progress.toTag
   payload[3] = progress.state
   payload.writeBigUInt64LE(progress.bytesBehind, 4)
   payload.writeBigUInt64LE(progress.oldestWaitingMs, 12)
   return payload
}

export function buildCousinProgressFrame(progress: CousinProgress): Buffer
{
   return buildMessageFrame(ContainerTopic.CousinProgress, buildCousinProgressPayload(progress))
}

export function aegisFrameBytesForPlaintext(plaintextBytes: number): number
{
   return (AEGIS_HEADER_BYTES + plaintextBytes + AEGIS_TAG_BYTES + (AEGIS_ALIGNMENT - 1)) & ~(AEGIS_ALIGNMENT - 1)
}

export function decodeAegisFrameHeader(frameBytes: Uint8Array): AegisFrameHeader
{
   const frame = Buffer.from(frameBytes)
   if (frame.length < AEGIS_HEADER_BYTES)
   {
      throw new ProtocolError("Aegis frame is truncated")
   }

   const size = frame.readUInt32LE(0)
   validateAegisFrameBytes(size)
   if (frame.length !== size)
   {
      throw new ProtocolError("Aegis frame byte length does not match declared size")
   }

   const encryptedDataSize = frame.readUInt32LE(20)
   if (encryptedDataSize < AEGIS_TAG_BYTES)
   {
      throw new ProtocolError("Aegis encrypted payload is smaller than the authentication tag")
   }
   if (encryptedDataSize > (size - AEGIS_HEADER_BYTES))
   {
      throw new ProtocolError("Aegis encrypted payload exceeds the declared frame size")
   }

   return {
      size,
      nonce: new U128(frame.subarray(4, 20)),
      encryptedDataSize,
   }
}

function validateAegisFrameBytes(frameBytes: number): void
{
   if (frameBytes < AEGIS_MIN_FRAME_BYTES)
   {
      throw new ProtocolError("Aegis frame is smaller than the minimum supported size")
   }
   if (frameBytes > AEGIS_MAX_FRAME_BYTES)
   {
      throw new ProtocolError("Aegis frame exceeds the maximum supported size")
   }
   if (frameBytes % AEGIS_ALIGNMENT !== 0)
   {
      throw new ProtocolError("Aegis frame is not aligned to 16 bytes")
   }
}

function validateMessageFrameSize(size: number): void
{
   if (size < FRAME_HEADER_SIZE || size > MAX_MESSAGE_FRAME_BYTES || size % FRAME_ALIGNMENT !== 0)
   {
      throw new ProtocolError("invalid frame size")
   }
}

export function parseMessageFrame(data: Uint8Array): MessageFrame
{
   const frame = Buffer.from(data)
   if (frame.length < FRAME_HEADER_SIZE)
   {
      throw new ProtocolError("truncated frame")
   }

   const size = frame.readUInt32LE(0)
   const topic = parseTopic(frame.readUInt16LE(4))
   const padding = frame[6]
   const headerSize = frame[7]

   if (headerSize !== FRAME_HEADER_SIZE)
   {
      throw new ProtocolError(`unexpected frame header size ${headerSize}`)
   }

   validateMessageFrameSize(size)

   if (size !== frame.length)
   {
      throw new ProtocolError("frame size does not match buffer length")
   }

   const bodyLength = size - FRAME_HEADER_SIZE
   if (padding > bodyLength)
   {
      throw new ProtocolError("invalid frame padding")
   }

   return {
      topic,
      payload: Buffer.from(frame.subarray(FRAME_HEADER_SIZE, size - padding))
   }
}

export class FrameDecoder
{
   private readonly buffer: number[] = []

   feed(data: Uint8Array): MessageFrame[]
   {
      for (const byte of data)
      {
         this.buffer.push(byte)
      }

      const frames: MessageFrame[] = []
      for (;;)
      {
         const frame = this.tryPopFrame()
         if (frame === null)
         {
            return frames
         }
         frames.push(frame)
      }
   }

   private tryPopFrame(): MessageFrame | null
   {
      if (this.buffer.length < FRAME_HEADER_SIZE)
      {
         return null
      }

      const header = Buffer.from(this.buffer.slice(0, FRAME_HEADER_SIZE))
      const size = header.readUInt32LE(0)
      const headerSize = header[7]
      if (headerSize !== FRAME_HEADER_SIZE)
      {
         throw new ProtocolError(`unexpected frame header size ${headerSize}`)
      }
      validateMessageFrameSize(size)
      if (size > this.buffer.length)
      {
         return null
      }

      const frame = Buffer.from(this.buffer.splice(0, size))
      return parseMessageFrame(frame)
   }
}

// Whether an error of the Neuron stream means that the Neuron is gone.
function neuronConnectionLost(error: unknown): boolean
{
   const code = (error as NodeJS.ErrnoException | null)?.code
   return code === "ECONNRESET" || code === "EPIPE" || code === "ENOTCONN"
}

function readMessageFrame(fd: number): MessageFrame
{
   const header = readExact(fd, FRAME_HEADER_SIZE)
   const size = header.readUInt32LE(0)
   const padding = header[6]
   const headerSize = header[7]

   if (headerSize !== FRAME_HEADER_SIZE)
   {
      throw new ProtocolError(`unexpected frame header size ${headerSize}`)
   }

   validateMessageFrameSize(size)

   const bodyLength = size - FRAME_HEADER_SIZE
   if (padding > bodyLength)
   {
      throw new ProtocolError("invalid frame padding")
   }

   const body = readExact(fd, bodyLength)
   return parseMessageFrame(Buffer.concat([header, body]))
}

function encodeMetricPairs(metrics: Iterable<MetricPair>): Buffer
{
   const writer = new Writer()
   for (const metric of metrics)
   {
      writer.u64(metric.key)
      writer.u64(metric.value)
   }

   return writer.finish()
}

export function decodeMetricPairs(payload: Uint8Array): MetricPair[]
{
   const buffer = Buffer.from(payload)
   if (buffer.length % METRIC_PAIR_SIZE !== 0)
   {
      throw new ProtocolError("statistics payload is not pair aligned")
   }

   const metrics: MetricPair[] = []
   for (let offset = 0; offset < buffer.length; offset += METRIC_PAIR_SIZE)
   {
      metrics.push({
         key: buffer.readBigUInt64LE(offset),
         value: buffer.readBigUInt64LE(offset + 8)
      })
   }

   return metrics
}

export const PAIRING_FRAME_VERSION = 2
export const PAIRING_FRAME_FIXED_BYTES = 47

// Strict: version 2, activate 0 or 1, a role of 1-5, reserved 0, a valid peer
// name of 1-96 bytes, and no byte beyond the name.
export function decodePairingPayload(payload: Uint8Array): Pairing
{
   if (payload.length < PAIRING_FRAME_FIXED_BYTES)
   {
      throw new ProtocolError("pairing is truncated")
   }

   const reader = new Reader(payload)
   if (reader.u8() !== PAIRING_FRAME_VERSION)
   {
      throw new ProtocolError("unsupported pairing version")
   }

   const activate = reader.u8()
   if (activate > 1)
   {
      throw new ProtocolError("invalid pairing activate flag")
   }

   const pairing = decodePairingTail(reader, activate === 1)
   if (!reader.done())
   {
      throw new ProtocolError("pairing has trailing bytes")
   }

   return pairing
}

export function encodePairingPayload(pairing: Pairing): Buffer
{
   const name = Buffer.from(pairing.peerApplicationName, "latin1")
   if (!serviceRoleValid(pairing.role) || !applicationNameValid(pairing.peerApplicationName))
   {
      throw new RangeError("pairing needs a role of 1-5 and a valid peer application name")
   }

   const writer = new Writer()
   writer.u8(PAIRING_FRAME_VERSION)
   writer.boolean(pairing.activate)
   writer.u8(pairing.role)
   writer.u8(0)
   writer.u32(pairing.serviceShardGroup)
   writer.u32(pairing.peerShardGroup)
   writer.u16(pairing.port)
   writer.raw(pairing.secret.bytes)
   writer.raw(pairing.address.bytes)
   writer.u8(name.length)
   writer.raw(name)
   return writer.finish()
}

export function decodeResourceDeltaPayload(payload: Uint8Array): ResourceDelta
{
   const reader = new Reader(payload)
   if (reader.u8() !== RESOURCE_DELTA_VERSION)
   {
      throw new ProtocolError("unsupported resource delta version")
   }

   const phase = reader.u8()
   const deltaId = reader.u64()
   const cpuMode = reader.u8()
   if (phase > ResourceDeltaPhase.Deferred || deltaId === 0n || cpuMode > ResourceDeltaCPUMode.Shared)
   {
      throw new ProtocolError("invalid resource delta")
   }

   const logicalCores = reader.u16()
   const cpuMillis = reader.u32()
   const memoryMB = reader.u32()
   const storageMB = reader.u32()
   const lowCPU = reader.u16()
   const highCPU = reader.u16()
   const isDownscale = reader.boolean()
   const graceSeconds = reader.u32()
   const reasonCode = reader.u8()
   const reasonBytes = reader.u16()
   if (reasonCode > ResourceDeltaReasonCode.BelowAllocated || reasonBytes > RESOURCE_DELTA_MAX_REASON_BYTES)
   {
      throw new ProtocolError("invalid resource delta reason")
   }

   const reason = reader.raw(reasonBytes)
   if (!reader.done())
   {
      throw new ProtocolError("resource delta has trailing bytes")
   }

   const delta: ResourceDelta = {
      phase: phase as ResourceDeltaPhase,
      deltaId,
      cpuMode: cpuMode as ResourceDeltaCPUMode,
      logicalCores,
      cpuMillis,
      memoryMB,
      storageMB,
      lowCPU,
      highCPU,
      isDownscale,
      graceSeconds,
      reasonCode: reasonCode as ResourceDeltaReasonCode,
      reason: decodeStrictUTF8(reason, "resource delta reason")
   }
   if ((!resourceDeltaReasoned(delta.phase) && (reasonBytes > 0 || reasonCode !== ResourceDeltaReasonCode.Unspecified)) ||
      !resourceDeltaCPURangeValid(delta))
   {
      throw new ProtocolError("invalid resource delta")
   }

   return delta
}

// The single-holder notice body: exactly 16 bytes, little-endian, packed:
// version u8 (2), role u8 (1-5), is_holder u8 (0 or 1), reserved u8 (0),
// shard_group u32, generation u64 (never 0).
export const SINGLE_HOLDER_NOTICE_VERSION = 2
export const SINGLE_HOLDER_NOTICE_BYTES = 16

export interface SingleHolderNotice
{
   role: ServiceRole
   shardGroup: number
   generation: bigint
   isHolder: boolean
}

// This member's latest status for one single-holder advertisement.  Before
// the first notice it is unknown, generation 0 and not the holder.
export interface SingleHolderState
{
   known: boolean
   generation: bigint
   isHolder: boolean
}

// Strict: exactly 16 bytes, version 2, a role of 1-5, is_holder 0 or 1,
// reserved 0 and a nonzero generation.
export function decodeSingleHolderNotice(payload: Uint8Array): SingleHolderNotice
{
   if (payload.length !== SINGLE_HOLDER_NOTICE_BYTES)
   {
      throw new ProtocolError("single holder notice must be exactly 16 bytes")
   }
   const buffer = Buffer.from(payload.buffer, payload.byteOffset, payload.length)
   if (buffer[0] !== SINGLE_HOLDER_NOTICE_VERSION)
   {
      throw new ProtocolError("unsupported single holder notice version")
   }
   const role = buffer[1]!
   if (!serviceRoleValid(role))
   {
      throw new ProtocolError(`invalid single holder role ${role}`)
   }
   const isHolder = buffer[2]!
   if (isHolder > 1)
   {
      throw new ProtocolError("invalid single holder flag")
   }
   if (buffer[3] !== 0)
   {
      throw new ProtocolError("single holder reserved byte is not zero")
   }
   const shardGroup = buffer.readUInt32LE(4)
   const generation = buffer.readBigUInt64LE(8)
   if (generation === 0n)
   {
      throw new ProtocolError("single holder notice needs a nonzero generation")
   }
   return { role, shardGroup, generation, isHolder: isHolder === 1 }
}

export function encodeSingleHolderNotice(notice: SingleHolderNotice): Buffer
{
   const body = Buffer.alloc(SINGLE_HOLDER_NOTICE_BYTES)
   body[0] = SINGLE_HOLDER_NOTICE_VERSION
   body[1] = notice.role
   body[2] = notice.isHolder ? 1 : 0
   body.writeUInt32LE(notice.shardGroup >>> 0, 4)
   body.writeBigUInt64LE(BigInt.asUintN(64, notice.generation), 8)
   return body
}

function singleHolderKey(role: ServiceRole, shardGroup: number): string
{
   return `${role}:${shardGroup >>> 0}`
}

export class NeuronHubDispatch
{
   endOfDynamicArgs(_hub: NeuronHub): void
   {
   }

   beginShutdown(_hub: NeuronHub): void
   {
   }

   advertisementPairing(_hub: NeuronHub, _pairing: AdvertisementPairing): void
   {
   }

   subscriptionPairing(_hub: NeuronHub, _pairing: SubscriptionPairing): void
   {
   }

   // A resize request. A hub that called declareResizeAdoption answers it, now
   // or later, with adoptResourceDelta, rejectResourceDelta or
   // deferResourceDelta and the request's deltaId; otherwise the Neuron's own
   // step has completed it and the hub's parameters already show the target.
   resourceDelta(_hub: NeuronHub, _delta: ResourceDelta): void
   {
   }

   credentialsRefresh(_hub: NeuronHub, _delta: CredentialDelta): void
   {
   }

   wormholesRefresh(_hub: NeuronHub, _payload: Buffer): void
   {
   }

   messageFromProdigy(_hub: NeuronHub, _payload: Buffer): void
   {
   }

   // Another member of this container's stateful application is permanently
   // retired; its identity never returns. Restarts, in-place updates and
   // transient disconnects never produce one. A non-zero replacement names the
   // member that took its place; its pairings were delivered first. Return
   // true once durably applied to auto-acknowledge (handleFrame then returns
   // the ack among its outbound frames); return false to acknowledge later
   // with NeuronHub.acknowledgeStatefulMemberRetired. Until acknowledged
   // Prodigy redelivers to each new process incarnation, so apply idempotently.
   statefulMemberRetired(_hub: NeuronHub, _retirement: StatefulMemberRetirement): boolean
   {
      return false
   }

   // This member's status for its shard group's single-holder service, named
   // by role and shard group.  Prodigy pairs subscribers of other applications
   // only with the holder; the generation grows on every holder change.
   singleHolder(_hub: NeuronHub, _role: ServiceRole, _shardGroup: number, _generation: bigint, _isHolder: boolean): void
   {
   }

   // Move from one subscription pairing to another, both named by secret; only
   // after NeuronHub.declarePairingHandover. Send new work on the replacement,
   // finish what is in flight on the retiring pairing, close that connection
   // and call NeuronHub.confirmPairingHandover; Prodigy then revokes it, and
   // does so anyway after deadlineMs. If the replacement is revoked first, the
   // retiring pairing is in normal use again. Ignore a pairing not held; a
   // notice may be repeated.
   pairingHandover(_hub: NeuronHub, _retiring: U128, _replacement: U128, _deadlineMs: number): void
   {
   }

   // The clusters of the fleet, whole each time; only a container whose plan
   // has a fleet section hears it, on every Neuron connection and on every
   // change. NeuronHub.fleetClusters() already returns this notice.
   fleetClusters(_hub: NeuronHub, _notice: FleetClusters): void
   {
   }
}

export class DefaultDispatch extends NeuronHubDispatch
{
}

// The listening socket a restarted Neuron connects to, which the Neuron
// passes as PRODIGY_NEURON_LISTENER_FD. Unset or empty: none, so a lost
// Neuron stream cannot be re-attached. Set: it must be a decimal descriptor
// number naming an open socket (Node cannot query SO_ACCEPTCONN, so the
// listening state is checked when AsyncNeuron starts accepting); anything
// else fails closed.
export function neuronListenerFDFromEnvironment(env: NodeJS.ProcessEnv = process.env): number | null
{
   const text = env.PRODIGY_NEURON_LISTENER_FD
   if (text === undefined || text === "")
   {
      return null
   }

   const fd = /^[0-9]+$/.test(text) ? Number(text) : Number.NaN
   if (!Number.isSafeInteger(fd) || fd > 0x7FFFFFFF)
   {
      throw new ProtocolError(`invalid PRODIGY_NEURON_LISTENER_FD ${text}`)
   }

   let stat: fs.Stats
   try
   {
      stat = fs.fstatSync(fd)
   }
   catch
   {
      throw new ProtocolError(`PRODIGY_NEURON_LISTENER_FD ${text} is not open`)
   }
   if (!stat.isSocket())
   {
      throw new ProtocolError(`PRODIGY_NEURON_LISTENER_FD ${text} is not a socket`)
   }

   return fd
}

export interface NeuronHubOptions
{
   // The Neuron listener; undefined reads PRODIGY_NEURON_LISTENER_FD from
   // process.env, null declares there is none.
   listenerFD?: number | null

   // Writes one whole encoded frame to the Neuron stream instead of a
   // blocking fs.writeSync on the fd. An event-loop transport (a net.Socket
   // owns a non-blocking fd) must use this: a synchronous write there can
   // fail with EAGAIN after part of a frame and desynchronize the stream.
   write?: (frame: Buffer) => void
}

export class NeuronHub
{
   readonly dispatch: NeuronHubDispatch
   readonly ownsTransport: boolean
   readonly listenerFD: number | null
   private currentFD: number
   private readonly transportWrite: ((frame: Buffer) => void) | null
   // Latched by signalReady and signalRuntimeReady and replayed, in that
   // order, on every re-attached Neuron stream.
   private readyLatched = false
   private runtimeReadyLatched = false
   private stopReceivedValue = false
   parameters: ContainerParameters
   // The latest single-holder notice per (role, shard group).
   private readonly singleHolderStates = new Map<string, SingleHolderState>()
   // Set by declareResizeAdoption; null declares that this container does not
   // answer resizes.
   private resizeAdoptionTimeoutSeconds: number | null = null
   // The pending request and this container's latest answer to it. The answer
   // is re-sent after every ready frame and on a repeated request, so an
   // adoption finished while disconnected is still heard.
   private pendingResourceDelta: ResourceDelta | null = null
   private pendingResourceDeltaReply: Buffer | null = null
   // Every credential reported failing, oldest first. A new Neuron connection
   // hears all of them again; the first credentialFailuresSent went out on
   // this one.
   private credentialFailures: { kind: CredentialKind, name: string, generation: bigint, payload: Buffer }[] = []
   private credentialFailuresSent = 0
   private neuronCapabilitiesAsked = false
   private neuronAcceptsCredentialFailures = false
   // Latched by declarePairingHandover and sent once per Neuron connection.
   private pairingHandoverDeclared = false
   private pairingHandoverDeclarationSent = false
   private neuronAcceptsPairingHandover = false
   // The latest fleet notice, and whether this connection carried one.
   private latestFleetClusters: FleetClusters | null = null
   private fleetClustersReceived = false

   constructor(
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: number | null = null,
      ownsTransport = true,
      options: NeuronHubOptions = {})
   {
      this.dispatch = dispatch
      this.parameters = parameters
      this.currentFD = fd ?? parameters.neuronFD
      this.ownsTransport = ownsTransport
      this.transportWrite = options.write ?? null
      if (this.currentFD < 0)
      {
         throw new ProtocolError("invalid neuron fd")
      }
      this.listenerFD = options.listenerFD === undefined ? neuronListenerFDFromEnvironment() : options.listenerFD
   }

   // The current Neuron stream descriptor; adoptNeuronFD replaces it.
   get fd(): number
   {
      return this.currentFD
   }

   // True once a stop frame arrived: a lost stream is then the end, never
   // re-attached.
   get stopReceived(): boolean
   {
      return this.stopReceivedValue
   }

   // What a new Neuron connection must hear first: the ready frames if
   // signalReady was called (healthy, then the pending resize answer), then
   // runtimeReady if signalRuntimeReady was called, then a ping if a
   // credential was reported failing or pairing handover was declared: those
   // follow the pong of a Neuron that accepts them.
   reattachFrames(): MessageFrame[]
   {
      const frames = this.readyLatched ? this.readyFrames() : []
      if (this.runtimeReadyLatched)
      {
         frames.push({ topic: ContainerTopic.RuntimeReady, payload: Buffer.alloc(0) })
      }
      this.credentialFailuresSent = 0
      this.neuronCapabilitiesAsked = false
      this.neuronAcceptsCredentialFailures = false
      this.pairingHandoverDeclarationSent = false
      this.neuronAcceptsPairingHandover = false
      this.fleetClustersReceived = false
      frames.push(...this.credentialFailureFrames(), ...this.pairingHandoverDeclarationFrames())
      return frames
   }

   // Re-attaches a blocking hub to a Neuron stream accepted on listenerFD
   // after the old one ended: closes the old descriptor if this hub owns its
   // transport, adopts fd and replays reattachFrames. Node has no blocking
   // accept, so runOnce reports the lost stream and the caller accepts; an
   // AsyncNeuron does all of this itself.
   adoptNeuronFD(fd: number): void
   {
      if (fd < 0)
      {
         throw new ProtocolError("invalid neuron fd")
      }
      if (this.ownsTransport && fd !== this.currentFD)
      {
         try
         {
            fs.closeSync(this.currentFD)
         }
         catch
         {
            // Already closed with the lost stream.
         }
      }
      this.currentFD = fd
      for (const frame of this.reattachFrames())
      {
         this.sendFrame(frame)
      }
   }

   static fromEnvOrArgv(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): NeuronHub
   {
      return new NeuronHub(dispatch, loadContainerParametersFromEnvOrArgv(argv, env), fd, true, {
         listenerFD: neuronListenerFDFromEnvironment(env),
      })
   }

   static forEventLoop(
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: number | null = null): NeuronHub
   {
      return NeuronHub.borrowedTransport(dispatch, parameters, fd)
   }

   static borrowedTransport(
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: number | null = null): NeuronHub
   {
      return new NeuronHub(dispatch, parameters, fd, false)
   }

   static fromEnvOrArgvForEventLoop(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): NeuronHub
   {
      return NeuronHub.fromEnvOrArgvBorrowedTransport(dispatch, argv, env, fd)
   }

   static fromEnvOrArgvBorrowedTransport(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): NeuronHub
   {
      return new NeuronHub(dispatch, loadContainerParametersFromEnvOrArgv(argv, env), fd, false, {
         listenerFD: neuronListenerFDFromEnvironment(env),
      })
   }

   close(): void
   {
      if (this.ownsTransport)
      {
         fs.closeSync(this.fd)
      }
   }

   private send(topic: ContainerTopic, payload: Uint8Array = Buffer.alloc(0)): void
   {
      this.sendEncoded(buildMessageFrame(topic, payload))
   }

   private sendEncoded(frame: Uint8Array): void
   {
      if (this.transportWrite !== null)
      {
         this.transportWrite(Buffer.from(frame))
         return
      }

      writeAll(this.fd, frame)
   }

   sendFrame(frame: MessageFrame): void
   {
      this.send(frame.topic, frame.payload)
   }

   // Declare that this container answers resizes. Call before signalReady;
   // the timeout (1..600 s) bounds how long the Neuron waits for an answer
   // that is not Deferred.
   declareResizeAdoption(timeoutSeconds: number = RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS): void
   {
      encodeResizeAdoptionDeclaration({ acknowledgesResize: true, adoptionTimeoutSeconds: timeoutSeconds })
      this.resizeAdoptionTimeoutSeconds = timeoutSeconds
   }

   resizeAdoptionDeclaration(): ResizeAdoptionDeclaration
   {
      return this.resizeAdoptionTimeoutSeconds === null
         ? { acknowledgesResize: false, adoptionTimeoutSeconds: RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS }
         : { acknowledgesResize: true, adoptionTimeoutSeconds: this.resizeAdoptionTimeoutSeconds }
   }

   // The ready frame, then the latest answer to the pending resize.
   readyFrames(): MessageFrame[]
   {
      const frames: MessageFrame[] = [{
         topic: ContainerTopic.Healthy,
         payload: encodeResizeAdoptionDeclaration(this.resizeAdoptionDeclaration())
      }]
      if (this.pendingResourceDeltaReply !== null)
      {
         frames.push({ topic: ContainerTopic.ResourceDelta, payload: Buffer.from(this.pendingResourceDeltaReply) })
      }
      return frames
   }

   signalReady(): void
   {
      this.readyLatched = true
      for (const frame of this.readyFrames())
      {
         this.sendFrame(frame)
      }
   }

   signalRuntimeReady(): void
   {
      this.runtimeReadyLatched = true
      this.sendEncoded(buildRuntimeReadyFrame())
   }

   // The ping that asks this connection's Neuron what it accepts, once.
   private neuronCapabilitiesFrames(): MessageFrame[]
   {
      if (this.neuronCapabilitiesAsked)
      {
         return []
      }
      this.neuronCapabilitiesAsked = true
      return [{ topic: ContainerTopic.Ping, payload: Buffer.alloc(0) }]
   }

   // The reports this connection has not carried. An older Neuron closes the
   // stream on an unknown topic, so the first report asks with a ping; the
   // reports follow a pong that names the capability.
   private credentialFailureFrames(): MessageFrame[]
   {
      if (this.credentialFailuresSent === this.credentialFailures.length)
      {
         return []
      }
      if (!this.neuronAcceptsCredentialFailures)
      {
         return this.neuronCapabilitiesFrames()
      }
      const unsent = this.credentialFailures.slice(this.credentialFailuresSent)
      this.credentialFailuresSent = this.credentialFailures.length
      return unsent.map((failure) => ({ topic: ContainerTopic.CredentialFailing, payload: failure.payload }))
   }

   // Tell Prodigy that a delivered credential does not work: the provider
   // refused it, or it cannot be loaded. name and generation are the delivered
   // credential's own; reason is a short text without credential material (cut
   // to 128 bytes). Call it on every failure: each (kind, name, generation) is
   // sent once per Neuron connection. Prodigy answers, when it holds a
   // generation this container has not reported, with an ordinary
   // credentialsRefresh; that one may be older than the failing one. Report
   // only a refusal of the credential itself, never a timeout or an outage.
   reportCredentialFailing(kind: CredentialKind, name: string, generation: bigint, reason = ""): void
   {
      const payload = buildCredentialFailingPayload(kind, name, generation, reason)
      if (this.credentialFailures.some((failure) => failure.kind === kind && failure.name === name && failure.generation === generation))
      {
         return
      }
      const sameCredential = (failure: { kind: CredentialKind, name: string }): boolean => failure.kind === kind && failure.name === name
      if (this.credentialFailures.filter(sameCredential).length === CREDENTIAL_FAILURE_MAX_PER_CREDENTIAL)
      {
         const oldest = this.credentialFailures.findIndex(sameCredential)
         this.credentialFailures.splice(oldest, 1)
         if (oldest < this.credentialFailuresSent)
         {
            this.credentialFailuresSent -= 1
         }
      }
      else if (this.credentialFailures.length === CREDENTIAL_FAILURE_MAX_REPORTS)
      {
         throw new RangeError("too many credential failures are outstanding")
      }
      this.credentialFailures.push({ kind, name, generation, payload })
      for (const frame of this.credentialFailureFrames())
      {
         this.sendFrame(frame)
      }
   }

   // A credential delivered again may fail again.
   private forgetRedeliveredCredentialFailures(delta: CredentialDelta): void
   {
      const kept = this.credentialFailures.map((failure) => !(
         failure.kind === CredentialKind.Api
            ? delta.updatedAPI.some((value) => value.name === failure.name && value.generation === failure.generation)
            : failure.kind === CredentialKind.TlsIdentity
               ? delta.updatedTLS.some((value) => value.name === failure.name && value.generation === failure.generation)
               : delta.updatedResumptionSnapshots.some((value) => value.wormholeName === failure.name && value.generation === failure.generation)))
      this.credentialFailuresSent = kept.slice(0, this.credentialFailuresSent).filter((keep) => keep).length
      this.credentialFailures = this.credentialFailures.filter((_, index) => kept[index])
   }

   // The declaration if this connection has not carried it, asked for like the
   // credential failure reports.
   private pairingHandoverDeclarationFrames(): MessageFrame[]
   {
      if (!this.pairingHandoverDeclared || this.pairingHandoverDeclarationSent)
      {
         return []
      }
      if (!this.neuronAcceptsPairingHandover)
      {
         return this.neuronCapabilitiesFrames()
      }
      this.pairingHandoverDeclarationSent = true
      return [{ topic: ContainerTopic.PairingHandover, payload: Buffer.alloc(0) }]
   }

   // Tell Prodigy that this container handles pairing handover notices; see
   // NeuronHubDispatch.pairingHandover. Call it once: every later Neuron
   // connection hears it again. Without it Prodigy activates the new pairing,
   // waits a fixed overlap and revokes the old one.
   declarePairingHandover(): void
   {
      this.pairingHandoverDeclared = true
      for (const frame of this.pairingHandoverDeclarationFrames())
      {
         this.sendFrame(frame)
      }
   }

   // Tell Prodigy that this container no longer uses the retiring pairing of a
   // notice. Sends nothing if this connection has not carried the declaration:
   // Prodigy then revokes the pairing at the deadline.
   confirmPairingHandover(retiring: U128): void
   {
      const payload = buildPairingHandoverConfirmPayload(retiring)
      if (this.pairingHandoverDeclarationSent)
      {
         this.send(ContainerTopic.PairingHandover, payload)
      }
   }

   // The latest fleet notice, or null before the first one. It outlives a lost
   // Neuron connection. Treat it as read-only.
   fleetClusters(): FleetClusters | null
   {
      return this.latestFleetClusters
   }

   // Tell Prodigy how far one cousin stream of this container's shard group
   // has got: at most once a second for each stream while it changes, and
   // every 30 seconds while it does not. Sends nothing before this connection
   // has carried a fleet notice, so report again after the next one.
   reportCousinProgress(progress: CousinProgress): void
   {
      const payload = buildCousinProgressPayload(progress)
      if (this.fleetClustersReceived)
      {
         this.send(ContainerTopic.CousinProgress, payload)
      }
   }

   publishStatistic(metric: MetricPair): void
   {
      this.publishStatistics([metric])
   }

   // Splits more pairs than one frame may carry into several frames, in order.
   publishStatistics(metrics: Iterable<MetricPair>): void
   {
      // Sent together: a send that fails holds none of the frames.
      const payload = encodeMetricPairs(metrics)
      const limit = MAX_METRIC_PAIRS_PER_FRAME * METRIC_PAIR_SIZE
      const frames: Buffer[] = []
      do
      {
         const offset = frames.length * limit
         frames.push(buildMessageFrame(ContainerTopic.Statistics, payload.subarray(offset, offset + limit)))
      }
      while (frames.length * limit < payload.length)
      this.sendEncoded(Buffer.concat(frames))
   }

   pendingResourceDeltaRequest(): ResourceDelta | null
   {
      return this.pendingResourceDelta === null ? null : { ...this.pendingResourceDelta }
   }

   // Answer the pending request; the answer echoes the request's CPU mode,
   // CPU range, isDownscale and graceSeconds. Adopted carries what the
   // container now uses and may be sent more than once as adoption
   // progresses; the latest wins.
   private answerResourceDelta(deltaId: bigint, answer: Partial<ResourceDelta> & { phase: ResourceDeltaPhase }): void
   {
      const pending = this.pendingResourceDelta
      if (pending === null || deltaId !== pending.deltaId)
      {
         throw new RangeError(`no pending resource delta ${deltaId}`)
      }

      const reply: ResourceDelta = {
         ...pending,
         reasonCode: ResourceDeltaReasonCode.Unspecified,
         reason: "",
         ...answer,
         deltaId: pending.deltaId,
         cpuMode: pending.cpuMode,
         lowCPU: pending.lowCPU,
         highCPU: pending.highCPU,
         isDownscale: pending.isDownscale,
         graceSeconds: pending.graceSeconds
      }
      const payload = encodeResourceDeltaPayload(reply)
      if (reply.phase === ResourceDeltaPhase.Adopted)
      {
         this.applyResourceDelta(reply)
      }
      this.pendingResourceDeltaReply = payload
      this.send(ContainerTopic.ResourceDelta, payload)
   }

   adoptResourceDelta(deltaId: bigint, logicalCores: number, cpuMillis: number, memoryMB: number, storageMB: number): void
   {
      this.answerResourceDelta(deltaId, { phase: ResourceDeltaPhase.Adopted, logicalCores, cpuMillis, memoryMB, storageMB })
   }

   // code says why in machine-readable form: RelaunchRequired when only a
   // relaunch at the new size can do it, BelowAllocated when the target is
   // below what the store has allocated.
   rejectResourceDelta(deltaId: bigint, reason: string, code: ResourceDeltaReasonCode = ResourceDeltaReasonCode.Unspecified): void
   {
      this.answerResourceDelta(deltaId, { phase: ResourceDeltaPhase.Rejected, reasonCode: code, reason })
   }

   deferResourceDelta(deltaId: bigint, reason: string, code: ResourceDeltaReasonCode = ResourceDeltaReasonCode.Unspecified): void
   {
      this.answerResourceDelta(deltaId, { phase: ResourceDeltaPhase.Deferred, reasonCode: code, reason })
   }

   private applyResourceDelta(delta: ResourceDelta): void
   {
      this.parameters.logicalCores = delta.logicalCores
      this.parameters.memoryMB = delta.memoryMB
      this.parameters.storageMB = delta.storageMB
      if (delta.cpuMode === ResourceDeltaCPUMode.Dedicated)
      {
         this.parameters.lowCPU = delta.lowCPU
         this.parameters.highCPU = delta.highCPU
      }
   }

   acknowledgeCredentialsRefresh(payload: Uint8Array = Buffer.alloc(0)): void
   {
      this.sendEncoded(buildCredentialsRefreshAckFrame(payload))
   }

   // Acknowledges a retirement the application has durably applied. Needed
   // only when NeuronHubDispatch.statefulMemberRetired returned false.
   acknowledgeStatefulMemberRetired(retirement: StatefulMemberRetirement): void
   {
      this.sendEncoded(buildStatefulMemberRetiredAckFrame(retirement))
   }

   // Status of one of this member's advertised services, by role and shard
   // group.  Before the first notice it is unknown (and not the holder).
   singleHolderState(role: ServiceRole, shardGroup: number): SingleHolderState
   {
      const state = this.singleHolderStates.get(singleHolderKey(role, shardGroup))
      return state === undefined ? { known: false, generation: 0n, isHolder: false } : { ...state }
   }

   handleFrame(frame: MessageFrame): MessageFrame[]
   {
      const outbound: MessageFrame[] = []

      switch (frame.topic)
      {
         case ContainerTopic.None:
         {
            this.dispatch.endOfDynamicArgs(this)
            break
         }
         case ContainerTopic.Ping:
         {
            outbound.push({
               topic: ContainerTopic.Ping,
               payload: Buffer.alloc(0)
            })
            break
         }
         case ContainerTopic.Pong:
         {
            const capabilities = frame.payload.length === 8 ? frame.payload.readBigUInt64LE(0) : 0n
            if ((capabilities & NEURON_CAPABILITY_CREDENTIAL_FAILING) !== 0n)
            {
               this.neuronAcceptsCredentialFailures = true
               outbound.push(...this.credentialFailureFrames())
            }
            if ((capabilities & NEURON_CAPABILITY_PAIRING_HANDOVER) !== 0n)
            {
               this.neuronAcceptsPairingHandover = true
               outbound.push(...this.pairingHandoverDeclarationFrames())
            }
            break
         }
         case ContainerTopic.Healthy:
         case ContainerTopic.RuntimeReady:
         case ContainerTopic.Statistics:
         {
            break
         }
         case ContainerTopic.Stop:
         {
            this.stopReceivedValue = true
            this.dispatch.beginShutdown(this)
            break
         }
         case ContainerTopic.AdvertisementPairing:
         {
            this.dispatch.advertisementPairing(this, decodePairingPayload(frame.payload))
            break
         }
         case ContainerTopic.SubscriptionPairing:
         {
            this.dispatch.subscriptionPairing(this, decodePairingPayload(frame.payload))
            break
         }
         case ContainerTopic.ResourceDelta:
         {
            const request = decodeResourceDeltaPayload(frame.payload)
            if (request.phase !== ResourceDeltaPhase.Request)
            {
               break
            }
            // The Neuron re-sends a pending request on every connection. The
            // same deltaId is the same resize: repeat the latest answer.
            if (this.pendingResourceDelta !== null && request.deltaId === this.pendingResourceDelta.deltaId)
            {
               if (this.pendingResourceDeltaReply !== null)
               {
                  outbound.push({ topic: ContainerTopic.ResourceDelta, payload: Buffer.from(this.pendingResourceDeltaReply) })
               }
               break
            }
            this.pendingResourceDelta = request
            this.pendingResourceDeltaReply = null
            if (this.resizeAdoptionTimeoutSeconds === null)
            {
               // Undeclared: the Neuron's own step completed the resize.
               this.applyResourceDelta(request)
            }
            this.dispatch.resourceDelta(this, { ...request })
            break
         }
         case ContainerTopic.DatacenterUniqueTag:
         {
            const reader = new Reader(frame.payload)
            this.parameters.datacenterUniqueTag = reader.u8()
            if (!reader.done())
            {
               throw new ProtocolError("datacenter tag has trailing bytes")
            }
            break
         }
         case ContainerTopic.Message:
         {
            this.dispatch.messageFromProdigy(this, Buffer.from(frame.payload))
            break
         }
         case ContainerTopic.CredentialsRefresh:
         {
            if (frame.payload.length > 0)
            {
               const delta = decodeCredentialDelta(frame.payload)
               this.forgetRedeliveredCredentialFailures(delta)
               this.dispatch.credentialsRefresh(this, delta)
            }
            break
         }
         case ContainerTopic.WormholesRefresh:
         {
            this.dispatch.wormholesRefresh(this, Buffer.from(frame.payload))
            break
         }
         case ContainerTopic.StatefulMemberRetired:
         {
            const retirement = decodeStatefulMemberRetirementPayload(frame.payload)
            if (this.dispatch.statefulMemberRetired(this, retirement))
            {
               outbound.push({
                  topic: ContainerTopic.StatefulMemberRetired,
                  payload: buildStatefulMemberRetiredAckPayload(retirement)
               })
            }
            break
         }
         case ContainerTopic.SingleHolder:
         {
            const notice = decodeSingleHolderNotice(frame.payload)
            this.singleHolderStates.set(singleHolderKey(notice.role, notice.shardGroup), { known: true, generation: notice.generation, isHolder: notice.isHolder })
            this.dispatch.singleHolder(this, notice.role, notice.shardGroup, notice.generation, notice.isHolder)
            break
         }
         case ContainerTopic.PairingHandover:
         {
            const handover = decodePairingHandoverNotice(frame.payload)
            this.dispatch.pairingHandover(this, handover.retiring, handover.replacement, handover.deadlineMs)
            break
         }
         case ContainerTopic.FleetClusters:
         {
            const notice = decodeFleetClustersNotice(frame.payload)
            this.latestFleetClusters = notice
            this.fleetClustersReceived = true
            this.dispatch.fleetClusters(this, notice)
            break
         }
         case ContainerTopic.StatefulStoreSeedAuthority:
         case ContainerTopic.StatefulStoreSourceCut:
         case ContainerTopic.StatefulStoreProofRecovery:
         case ContainerTopic.StatefulShardGroups:
         case ContainerTopic.ApplicationMetrics:
         case ContainerTopic.Panel:
         case ContainerTopic.ClientHandover:
         {
            break
         }
         default:
         {
            throw new ProtocolError(`unsupported inbound topic ${frame.topic}`)
         }
      }

      return outbound
   }

   runOnce(): ContainerTopic
   {
      const frame = readMessageFrame(this.fd)
      for (const outbound of this.handleFrame(frame))
      {
         try
         {
            this.sendFrame(outbound)
         }
         catch (error)
         {
            // A Neuron that has closed the stream no longer hears the answer,
            // but what it sent before is still there to read. The read that
            // finds the end of the stream reports the loss.
            if (!neuronConnectionLost(error))
            {
               throw error
            }
            break
         }
      }

      return frame.topic
   }

   // Serves the Neuron until it sends stop, then returns; the application
   // shuts down from there. A lost stream throws (Node has no blocking
   // accept: see adoptNeuronFD).
   runForever(): void
   {
      while (!this.stopReceived)
      {
         this.runOnce()
      }
   }
}

export const NeuronEvent = {
   Shutdown: "shutdown",
   Closed: "closed"
} as const

export type NeuronEvent = (typeof NeuronEvent)[keyof typeof NeuronEvent]

export type ReactorEvent<E> =
   | { app: E, neuron?: undefined }
   | { neuron: NeuronEvent, app?: undefined }

class AsyncQueue<T>
{
   private readonly values: T[] = []
   private readonly waiters: ((value: T) => void)[] = []

   push(value: T): void
   {
      const waiter = this.waiters.shift()
      if (waiter !== undefined)
      {
         waiter(value)
         return
      }

      this.values.push(value)
   }

   next(): Promise<T>
   {
      const value = this.values.shift()
      if (value !== undefined)
      {
         return Promise.resolve(value)
      }

      return new Promise((resolve) => {
         this.waiters.push(resolve)
      })
   }
}

export class ReactorSink<E>
{
   private readonly queue: AsyncQueue<ReactorEvent<E> | Error>

   constructor(queue: AsyncQueue<ReactorEvent<E> | Error>)
   {
      this.queue = queue
   }

   app(event: E): void
   {
      this.queue.push({ app: event })
   }

   neuron(event: NeuronEvent): void
   {
      this.queue.push({ neuron: event })
   }

   error(error: unknown): void
   {
      this.queue.push(error instanceof Error ? error : new Error(String(error)))
   }
}

export class Reactor<E>
{
   private readonly queue = new AsyncQueue<ReactorEvent<E> | Error>()

   sink(): ReactorSink<E>
   {
      return new ReactorSink(this.queue)
   }

   once(event: E, promise: PromiseLike<unknown>): void
   {
      const sink = this.sink()
      Promise.resolve(promise).then(
         () => sink.app(event),
         (error: unknown) => sink.error(error),
      )
   }

   attachNeuron(neuron: AsyncNeuron): AsyncNeuronHandle
   {
      return neuron.attach(this.sink())
   }

   async next(): Promise<ReactorEvent<E>>
   {
      const event = await this.queue.next()
      if (event instanceof Error)
      {
         throw event
      }

      return event
   }

   async *events(): AsyncGenerator<ReactorEvent<E>, never, void>
   {
      for (;;)
      {
         yield await this.next()
      }
   }

   [Symbol.asyncIterator](): AsyncGenerator<ReactorEvent<E>, never, void>
   {
      return this.events()
   }
}

class NodeNeuronDispatch extends NeuronHubDispatch
{
   owner: AsyncNeuron | null = null
   private readonly inner: NeuronHubDispatch

   constructor(inner: NeuronHubDispatch)
   {
      super()
      this.inner = inner
   }

   override endOfDynamicArgs(hub: NeuronHub): void
   {
      this.inner.endOfDynamicArgs(hub)
   }

   override beginShutdown(hub: NeuronHub): void
   {
      if (this.owner !== null)
      {
         this.owner.shutdownRequested = true
      }
      this.inner.beginShutdown(hub)
   }

   override advertisementPairing(hub: NeuronHub, pairing: AdvertisementPairing): void
   {
      this.inner.advertisementPairing(hub, pairing)
   }

   override subscriptionPairing(hub: NeuronHub, pairing: SubscriptionPairing): void
   {
      this.inner.subscriptionPairing(hub, pairing)
   }

   override resourceDelta(hub: NeuronHub, delta: ResourceDelta): void
   {
      this.inner.resourceDelta(hub, delta)
   }

   override credentialsRefresh(hub: NeuronHub, delta: CredentialDelta): void
   {
      // Apply first: the ack tells the Neuron this container now uses the
      // delta, so it follows the application's callback and is not sent if
      // that callback throws.
      this.inner.credentialsRefresh(hub, delta)
      if (this.owner?.autoAckCredentialsRefresh === true)
      {
         hub.acknowledgeCredentialsRefresh()
      }
   }

   override wormholesRefresh(hub: NeuronHub, payload: Buffer): void
   {
      this.inner.wormholesRefresh(hub, payload)
   }

   override messageFromProdigy(hub: NeuronHub, payload: Buffer): void
   {
      this.inner.messageFromProdigy(hub, payload)
   }

   override statefulMemberRetired(hub: NeuronHub, retirement: StatefulMemberRetirement): boolean
   {
      return this.inner.statefulMemberRetired(hub, retirement)
   }

   override singleHolder(hub: NeuronHub, role: ServiceRole, shardGroup: number, generation: bigint, isHolder: boolean): void
   {
      this.inner.singleHolder(hub, role, shardGroup, generation, isHolder)
   }

   override pairingHandover(hub: NeuronHub, retiring: U128, replacement: U128, deadlineMs: number): void
   {
      this.inner.pairingHandover(hub, retiring, replacement, deadlineMs)
   }

   override fleetClusters(hub: NeuronHub, notice: FleetClusters): void
   {
      this.inner.fleetClusters(hub, notice)
   }
}

// One server per inherited listener descriptor in this process. Listening
// twice on one descriptor would let two servers race for each connection, so
// AsyncNeurons share this entry: the live one receives connections, and one
// that arrives while none is live waits for the next.
interface NeuronListenerEntry
{
   server: net.Server
   // The AsyncNeuron that receives connections, until it finishes.
   owner: AsyncNeuron | null
   // The latest connection that arrived while no AsyncNeuron was live.
   waiting: net.Socket | null
   // A server error while no AsyncNeuron was attached, for the next attach.
   error: Error | null
   // Set when the descriptor is not an AF_UNIX listener: it is never closed
   // (that would close the inherited descriptor), so it stays registered and
   // refuses every connection and every later AsyncNeuron.
   invalid: ProtocolError | null
}

const neuronListeners = new Map<number, NeuronListenerEntry>()

export class AsyncNeuron
{
   readonly hub: NeuronHub
   private readonly dispatch: NodeNeuronDispatch
   private decoder = new FrameDecoder()
   // The current Neuron stream. A Neuron that restarts, or that lost the
   // stream, connects to the listener again and the accepted socket
   // replaces this one.
   private socket: net.Socket
   // False while no Neuron stream is open: frames are refused, never written
   // to a descriptor number the process may have reused.
   private connected = true
   // Set once Shutdown, Closed or an error has been delivered to the sink.
   private finished = false
   private sink: ReactorSink<unknown> | null = null
   private listener: NeuronListenerEntry | null = null
   // A connection accepted while the current stream was still open; it is
   // adopted when that stream closes.
   private pendingSocket: net.Socket | null = null
   // Whole frames written while no Neuron stream was open, in order.
   private heldFrames: Buffer[] = []
   private heldBytes = 0
   shutdownRequested = false
   autoAckCredentialsRefresh = false

   constructor(
      dispatch: NeuronHubDispatch,
      parameters: ContainerParameters,
      fd: number | null = null,
      options: { listenerFD?: number | null } = {})
   {
      this.dispatch = new NodeNeuronDispatch(dispatch)
      // Every frame goes through the socket, which queues whole frames in
      // order while the Neuron is not reading.
      this.hub = new NeuronHub(this.dispatch, parameters, fd, false, {
         listenerFD: options.listenerFD,
         write: (frame) => { this.write(frame) },
      })
      this.dispatch.owner = this
      // Validate the listener now; it is claimed only by attach, so a
      // construction that throws below, or an AsyncNeuron that is never
      // attached, leaves it free for the next AsyncNeuron.
      this.listener = this.neuronListenerEntry()
      this.socket = new net.Socket({
         fd: this.hub.fd,
         readable: true,
         writable: true,
      })
   }

   static fromEnvOrArgv(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): AsyncNeuron
   {
      return new AsyncNeuron(dispatch, loadContainerParametersFromEnvOrArgv(argv, env), fd, {
         listenerFD: neuronListenerFDFromEnvironment(env),
      })
   }

   static fromProcess(
      dispatch: NeuronHubDispatch,
      argv: string[] = process.argv,
      env: NodeJS.ProcessEnv = process.env,
      fd: number | null = null): AsyncNeuron
   {
      return AsyncNeuron.fromEnvOrArgv(dispatch, argv, env, fd)
   }

   // Declare resize adoption on the hub; see NeuronHub.declareResizeAdoption.
   withResizeAdoption(timeoutSeconds: number = RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS): this
   {
      this.hub.declareResizeAdoption(timeoutSeconds)
      return this
   }

   withCredentialsRefreshAck(): this
   {
      this.autoAckCredentialsRefresh = true
      return this
   }

   withAutoAcks(): this
   {
      return this.withCredentialsRefreshAck()
   }

   private write(frame: Buffer): void
   {
      if (this.connected && !this.socket.destroyed)
      {
         this.socket.write(frame)
         return
      }

      // Between a lost stream and the re-attached one the frame is held for
      // the next Neuron, which hears it after the replay (see adopt).
      if (this.reattachable())
      {
         // A report of cousin progress was for the connection that is gone.
         if (frame.readUInt16LE(4) === ContainerTopic.CousinProgress)
         {
            return
         }
         if (this.heldBytes + frame.length > MAX_HELD_FRAME_BYTES)
         {
            throw new ProtocolError(`frames held for the next Neuron would exceed ${MAX_HELD_FRAME_BYTES} bytes`)
         }
         this.heldFrames.push(Buffer.from(frame))
         this.heldBytes += frame.length
         return
      }

      throw new ProtocolError("neuron stream is closed")
   }

   private reattachable(): boolean
   {
      return this.hub.listenerFD !== null && !this.finished && !this.shutdownRequested
   }

   private finish(deliver: () => void): void
   {
      if (this.finished)
      {
         return
      }

      this.finished = true
      // No re-attach after Shutdown, Closed or an error. Closing the server
      // would close the inherited PRODIGY_NEURON_LISTENER_FD, which the SDK
      // never closes: give the listener up, so it no longer keeps the process
      // alive and a later AsyncNeuron receives its connections.
      const entry = this.listener
      if (entry !== null && entry.owner === this)
      {
         entry.owner = null
         entry.server.unref()
         if (this.pendingSocket !== null)
         {
            entry.waiting?.destroy()
            entry.waiting = this.pendingSocket
         }
      }
      else
      {
         this.pendingSocket?.destroy()
      }
      this.pendingSocket = null
      this.heldFrames = []
      this.heldBytes = 0
      deliver()
   }

   private bindSocket(socket: net.Socket): void
   {
      const sink = this.sink!
      socket.on("data", (chunk: Buffer) => {
         // After Shutdown, keep reading to the end of the stream without
         // dispatching, so the stream still drains and reports its end.
         if (this.finished || socket !== this.socket)
         {
            return
         }

         try
         {
            for (const frame of this.decoder.feed(chunk))
            {
               for (const outbound of this.hub.handleFrame(frame))
               {
                  this.hub.sendFrame(outbound)
               }
            }
            if (this.shutdownRequested)
            {
               // The Neuron ends the stream only once this process has
               // exited, so an idle stream must not keep it running. Node
               // still finishes the writes already queued on it.
               socket.unref()
               this.finish(() => sink.neuron(NeuronEvent.Shutdown))
            }
         }
         catch (error)
         {
            this.finish(() => sink.error(error))
            socket.destroy()
         }
      })

      // The error listener stays for the socket's lifetime: an error after
      // Shutdown (a reset while bytes are unread) must not become an
      // unhandled 'error' event that kills the process.
      let streamError: Error | null = null
      socket.on("error", (error) => {
         streamError ??= error
      })
      socket.once("close", () => {
         if (socket === this.socket)
         {
            this.streamLost(streamError)
         }
      })
   }

   private streamLost(error: Error | null): void
   {
      this.connected = false
      const sink = this.sink!
      const lost = error === null || neuronConnectionLost(error)
      if (!lost || !this.reattachable())
      {
         this.finish(() => {
            if (error !== null) sink.error(error)
            else sink.neuron(NeuronEvent.Closed)
         })
         return
      }

      // Bytes of a frame the old stream cut short must not prefix the new one.
      this.decoder = new FrameDecoder()
      const pending = this.pendingSocket
      this.pendingSocket = null
      if (pending !== null)
      {
         this.adopt(pending)
      }
   }

   private accepted(socket: net.Socket): void
   {
      // A waiting connection may fail before it is adopted; that is its end,
      // not an unhandled 'error' event.
      socket.on("error", () => {})
      if (this.finished)
      {
         socket.destroy()
         return
      }

      if (this.connected)
      {
         // The Neuron connects again only once it has given up the current
         // stream; adopt this one when that stream's close arrives.
         this.pendingSocket?.destroy()
         this.pendingSocket = socket
         return
      }

      this.adopt(socket)
   }

   private adopt(socket: net.Socket): void
   {
      this.socket = socket
      this.connected = true
      this.bindSocket(socket)
      const replay = this.hub.reattachFrames()
      for (const frame of replay)
      {
         this.hub.sendFrame(frame)
      }
      // Then what was written while disconnected, minus what the replay
      // already carries: ready and runtimeReady, and the latest resize
      // answer when ready was replayed. Credential failures and the pairing
      // handover declaration wait for the new Neuron's pong; a handover
      // confirmation was for the old connection.
      const readyReplayed = replay.some((frame) => frame.topic === ContainerTopic.Healthy)
      const held = this.heldFrames
      this.heldFrames = []
      this.heldBytes = 0
      for (const frame of held)
      {
         const topic = frame.readUInt16LE(4)
         if (topic === ContainerTopic.Healthy || topic === ContainerTopic.RuntimeReady ||
             topic === ContainerTopic.CredentialFailing || topic === ContainerTopic.PairingHandover ||
             (readyReplayed && topic === ContainerTopic.ResourceDelta))
         {
            continue
         }
         this.socket.write(frame)
      }
      socket.resume()
   }

   // The process's server for PRODIGY_NEURON_LISTENER_FD, listening on the
   // descriptor the first time, so an invalid descriptor fails here.
   private neuronListenerEntry(): NeuronListenerEntry | null
   {
      const listenerFD = this.hub.listenerFD
      if (listenerFD === null)
      {
         return null
      }

      const entry = neuronListeners.get(listenerFD) ?? AsyncNeuron.listenOnNeuronListener(listenerFD)
      if (entry.invalid !== null)
      {
         throw entry.invalid
      }
      return entry
   }

   // Node cannot query SO_ACCEPTCONN or SO_DOMAIN: listen() fails at once on
   // a socket that is not listening (Node then closes that descriptor
   // itself), and a non-null address() is a TCP socket, not AF_UNIX. In a
   // node:cluster worker, listen({ fd }) is sent to the primary and finishes
   // later (Node ignores `exclusive` for a descriptor), so a worker listens
   // through Server._listen2, the step listen() itself runs in the primary:
   // local and synchronous. The server stays unreferenced until an
   // AsyncNeuron attaches.
   private static listenOnNeuronListener(listenerFD: number): NeuronListenerEntry
   {
      // Accepted sockets stay paused until adopted, so nothing is read from a
      // stream before it becomes the current one.
      const entry: NeuronListenerEntry = {
         server: net.createServer({ pauseOnConnect: true }, (socket) => {
            // A waiting connection may fail before it is adopted; that is its
            // end, not an unhandled 'error' event.
            socket.on("error", () => {})
            if (entry.invalid !== null)
            {
               socket.destroy()
               return
            }
            const owner = entry.owner
            if (owner !== null)
            {
               owner.accepted(socket)
               return
            }
            entry.waiting?.destroy()
            entry.waiting = socket
            socket.once("close", () => {
               if (entry.waiting === socket) entry.waiting = null
            })
         }),
         owner: null,
         waiting: null,
         error: null,
         invalid: null,
      }
      entry.server.on("error", (error) => {
         const owner = entry.owner
         if (owner !== null && owner.sink !== null)
         {
            const sink = owner.sink
            owner.finish(() => sink.error(error))
            return
         }
         entry.error ??= error
      })
      if (cluster.isWorker)
      {
         const server = entry.server as net.Server & {
            _listen2(address: null, port: null, addressType: null, backlog: undefined, fd: number): void
         }
         server._listen2(null, null, null, undefined, listenerFD)
      }
      else
      {
         entry.server.listen({ fd: listenerFD })
      }
      entry.server.unref()
      if (!entry.server.listening)
      {
         throw new ProtocolError(`PRODIGY_NEURON_LISTENER_FD ${listenerFD} is not a listening socket`)
      }
      neuronListeners.set(listenerFD, entry)
      if (entry.server.address() !== null)
      {
         entry.invalid = new ProtocolError(`PRODIGY_NEURON_LISTENER_FD ${listenerFD} is not an AF_UNIX socket`)
      }
      return entry
   }

   attach<E>(sink: ReactorSink<E>): AsyncNeuronHandle
   {
      const entry = this.listener
      if (entry !== null)
      {
         // One live AsyncNeuron per listener: it receives the connections.
         if (entry.owner !== null && entry.owner !== this)
         {
            throw new ProtocolError(`PRODIGY_NEURON_LISTENER_FD ${this.hub.listenerFD} belongs to a live AsyncNeuron`)
         }
         entry.owner = this
      }
      this.sink = sink as ReactorSink<unknown>
      this.bindSocket(this.socket)
      if (entry !== null && entry.owner === this)
      {
         entry.server.ref()
         const error = entry.error
         entry.error = null
         if (error !== null)
         {
            this.finish(() => sink.error(error))
         }
         else if (entry.waiting !== null)
         {
            const waiting = entry.waiting
            entry.waiting = null
            this.accepted(waiting)
         }
      }

      return new AsyncNeuronHandle(this.hub.parameters, this.hub)
   }
}

export class AsyncNeuronHandle
{
   private readySent = false
   private runtimeReadySent = false
   private readonly parametersValue: ContainerParameters
   private readonly hub: NeuronHub

   constructor(
      parametersValue: ContainerParameters,
      hub: NeuronHub)
   {
      this.parametersValue = parametersValue
      this.hub = hub
   }

   parameters(): ContainerParameters
   {
      return this.parametersValue
   }

   private6Address(): string
   {
      if (!this.parametersValue.private6.isIPv6)
      {
         throw new ProtocolError("container does not have a private IPv6 address")
      }

      return formatIPv6Address(this.parametersValue.private6.address)
   }

   private6Addr(): string
   {
      return this.private6Address()
   }

   singleHolderState(role: ServiceRole, shardGroup: number): SingleHolderState
   {
      return this.hub.singleHolderState(role, shardGroup)
   }

   async ready(): Promise<void>
   {
      if (this.readySent)
      {
         return
      }

      this.hub.signalReady()
      this.readySent = true
   }

   // Tells the Neuron this process can handle live pairings, so the Brain
   // pairs it. An advertiser calls it once its listener is bound; a
   // subscriber calls it before waiting for its first pairing. Sent once.
   async runtimeReady(): Promise<void>
   {
      if (this.runtimeReadySent)
      {
         return
      }

      this.hub.signalRuntimeReady()
      this.runtimeReadySent = true
   }

   // See NeuronHub.reportCredentialFailing.
   reportCredentialFailing(kind: CredentialKind, name: string, generation: bigint, reason = ""): void
   {
      this.hub.reportCredentialFailing(kind, name, generation, reason)
   }

   // See NeuronHub.declarePairingHandover.
   declarePairingHandover(): void
   {
      this.hub.declarePairingHandover()
   }

   // See NeuronHub.confirmPairingHandover.
   confirmPairingHandover(retiring: U128): void
   {
      this.hub.confirmPairingHandover(retiring)
   }

   // See NeuronHub.fleetClusters.
   fleetClusters(): FleetClusters | null
   {
      return this.hub.fleetClusters()
   }

   // See NeuronHub.reportCousinProgress.
   reportCousinProgress(progress: CousinProgress): void
   {
      this.hub.reportCousinProgress(progress)
   }
}

export { Reactor as NodeReactor, AsyncNeuron as NodeNeuron, AsyncNeuronHandle as NodeNeuronHandle }

export function formatIPv6Address(bytes: Uint8Array): string
{
   const groups: string[] = []
   for (let index = 0; index < 16; index += 2)
   {
      groups.push(((bytes[index] << 8) | bytes[index + 1]).toString(16))
   }

   return groups.join(":").replace(/(^|:)0(:0)+(:|$)/, "::")
}

export function sameIPv6Address(left: string, right: string): boolean
{
   const leftGroups = expandIPv6(left)
   const rightGroups = expandIPv6(right)
   if (leftGroups === null || rightGroups === null)
   {
      return false
   }

   return leftGroups.every((value, index) => value === rightGroups[index])
}

function expandIPv6(value: string): number[] | null
{
   if (net.isIP(value) !== 6)
   {
      return null
   }

   const sides = value.toLowerCase().split("::")
   if (sides.length > 2)
   {
      return null
   }

   const parseSide = (text: string): number[] => {
      if (text.length === 0)
      {
         return []
      }

      return text.split(":").map((field) => Number.parseInt(field || "0", 16))
   }

   const head = parseSide(sides[0] ?? "")
   const tail = parseSide(sides[1] ?? "")
   const zeroes = new Array(Math.max(0, 8 - head.length - tail.length)).fill(0)
   const expanded = sides.length === 1 ? head : head.concat(zeroes, tail)
   return expanded.length === 8 ? expanded : null
}

const AEGIS_PAIRING_HASH_KEYS = Uint32Array.of(
   0xF2784542, 0xB09D3E21, 0x89C222E5, 0xFC3BC28E,
   0x03FCE279, 0xCB6B2E9B, 0xB361DC58, 0x39132BD9,
   0xD0012E32, 0x689D2B7D, 0x5544B1B7, 0xC78B122B,
)

const AES_SBOX = Uint8Array.of(
   0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
   0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
   0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
   0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
   0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
   0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
   0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
   0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
   0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
   0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
   0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
   0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
   0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
   0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
   0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
   0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)

function gxhash16(input: Uint8Array): bigint
{
   // gxhash adds the input length to each byte for a single vector.
   const partial = Uint8Array.from(input, (byte) => byte + 16)
   const key0 = loadAegisPairingHashKey(0)
   const key4 = loadAegisPairingHashKey(4)
   const key8 = loadAegisPairingHashKey(8)
   const seedVector = packRepeatedI64(AEGIS_PAIRING_HASH_SEED)

   let hash = aesEncrypt(partial, seedVector)
   hash = aesEncrypt(hash, key0)
   hash = aesEncrypt(hash, key4)
   hash = aesEncryptLast(hash, key8)
   return readBigUInt64LE(hash, 0)
}

function loadAegisPairingHashKey(offset: number): Uint8Array
{
   const key = Buffer.allocUnsafe(16)
   for (let index = 0; index < 4; index += 1)
   {
      key.writeUInt32LE(AEGIS_PAIRING_HASH_KEYS[offset + index]!, index * 4)
   }
   return key
}

function packRepeatedI64(value: bigint): Uint8Array
{
   const out = Buffer.allocUnsafe(16)
   out.writeBigInt64LE(value, 0)
   out.writeBigInt64LE(value, 8)
   return out
}

function aesEncrypt(state: Uint8Array, roundKey: Uint8Array): Uint8Array
{
   return addRoundKey(mixColumns(shiftRows(subBytes(state))), roundKey)
}

function aesEncryptLast(state: Uint8Array, roundKey: Uint8Array): Uint8Array
{
   return addRoundKey(shiftRows(subBytes(state)), roundKey)
}

function subBytes(state: Uint8Array): Uint8Array
{
   const out = Uint8Array.from(state)
   for (let index = 0; index < out.length; index += 1)
   {
      out[index] = AES_SBOX[out[index]!]!
   }
   return out
}

function shiftRows(state: Uint8Array): Uint8Array
{
   const out = new Uint8Array(16)
   for (let row = 0; row < 4; row += 1)
   {
      for (let column = 0; column < 4; column += 1)
      {
         const sourceColumn = (column + row) & 3
         out[row + (4 * column)] = state[row + (4 * sourceColumn)]!
      }
   }
   return out
}

function mixColumns(state: Uint8Array): Uint8Array
{
   const out = Uint8Array.from(state)
   for (let column = 0; column < 4; column += 1)
   {
      const offset = column * 4
      const s0 = out[offset + 0]!
      const s1 = out[offset + 1]!
      const s2 = out[offset + 2]!
      const s3 = out[offset + 3]!
      out[offset + 0] = gmul2(s0) ^ gmul3(s1) ^ s2 ^ s3
      out[offset + 1] = s0 ^ gmul2(s1) ^ gmul3(s2) ^ s3
      out[offset + 2] = s0 ^ s1 ^ gmul2(s2) ^ gmul3(s3)
      out[offset + 3] = gmul3(s0) ^ s1 ^ s2 ^ gmul2(s3)
   }
   return out
}

function addRoundKey(state: Uint8Array, roundKey: Uint8Array): Uint8Array
{
   const out = Uint8Array.from(state)
   for (let index = 0; index < out.length; index += 1)
   {
      out[index] ^= roundKey[index]!
   }
   return out
}

function gmul2(value: number): number
{
   return (value & 0x80) !== 0 ? (((value << 1) ^ 0x11b) & 0xff) : ((value << 1) & 0xff)
}

function gmul3(value: number): number
{
   return gmul2(value) ^ value
}

function readBigUInt64LE(bytes: Uint8Array, offset: number): bigint
{
   const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
   return view.getBigUint64(offset, true)
}
