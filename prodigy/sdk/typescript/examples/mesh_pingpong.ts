// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

import { fileURLToPath } from "node:url"
import * as net from "node:net"
import process from "node:process"

import {
   AegisSession,
   type AdvertisementPairing,
   AsyncNeuron,
   type ContainerParameters,
   type CredentialDelta,
   DefaultDispatch,
   formatIPv6Address,
   type NeuronHub,
   NeuronEvent,
   type Pairing,
   Reactor,
   type ResourceDelta,
   type ReactorSink,
   sameIPv6Address,
   ServiceRole,
   type SubscriptionPairing,
   type TlsIdentity,
} from "../neuron_hub.ts"

const EXCHANGE_COUNT = 3
const SUBSCRIBER_TIMEOUT_MS = 45_000
const CONNECT_TIMEOUT_MS = 2_000
const RETRY_DELAY_MS = 250
const STAT_PAIRINGS = 1n
const STAT_ACTIVE_PAIRINGS = 2n
const STAT_RESOURCE_DELTAS = 3n
const STAT_CREDENTIAL_REFRESHES = 4n
const STAT_DATACENTER_TAG = 5n
// The subscriber dials the advertiser application's `clients` service.
const ADVERTISER_APPLICATION = "TypeScriptMeshPingPongAdvertiser"

export const Event = {
   PairingsChanged: "pairings-changed",
   MeshReady: "mesh-ready",
} as const

export type Event = (typeof Event)[keyof typeof Event]
type Role = "advertiser" | "subscriber"

function isAdvertiserClients(pairing: SubscriptionPairing): boolean
{
   return pairing.peerApplicationName === ADVERTISER_APPLICATION && pairing.role === ServiceRole.Clients
}

export class PairingDispatch extends DefaultDispatch
{
   readonly advertisementPairings: AdvertisementPairing[] = []
   readonly subscriptionPairings: SubscriptionPairing[] = []
   subscriberDeadline?: number
   private readonly onPairingsChanged: () => void
   private readonly tlsIdentities = new Map<string, TlsIdentity>()
   private pairingEvents = 0
   private resourceDeltaEvents = 0
   private credentialsRefreshEvents = 0

   constructor(onPairingsChanged: () => void)
   {
      super()
      this.onPairingsChanged = onPairingsChanged
   }

   seed(parameters: ContainerParameters): void
   {
      this.advertisementPairings.length = 0
      this.subscriptionPairings.length = 0
      this.pairingEvents = 0
      this.resourceDeltaEvents = 0
      this.credentialsRefreshEvents = 0
      this.tlsIdentities.clear()
      for (const identity of parameters.credentialBundle?.tlsIdentities ?? [])
      {
         this.tlsIdentities.set(identity.name, identity)
      }
      for (const pairing of parameters.advertisementPairings)
      {
         this.applyAdvertisementPairing(pairing)
      }
      for (const pairing of parameters.subscriptionPairings)
      {
         this.applySubscriptionPairing(pairing)
      }
   }

   publishStats(hub: NeuronHub): void
   {
      hub.publishStatistics([
         { key: STAT_PAIRINGS, value: BigInt(this.pairingEvents) },
         { key: STAT_ACTIVE_PAIRINGS, value: BigInt(this.advertisementPairings.length + this.subscriptionPairings.length) },
         { key: STAT_RESOURCE_DELTAS, value: BigInt(this.resourceDeltaEvents) },
         { key: STAT_CREDENTIAL_REFRESHES, value: BigInt(this.credentialsRefreshEvents) },
         { key: STAT_DATACENTER_TAG, value: BigInt(hub.parameters.datacenterUniqueTag) },
      ])
   }

   override advertisementPairing(hub: NeuronHub, pairing: AdvertisementPairing): void
   {
      this.applyAdvertisementPairing(pairing)
      this.publishStats(hub)
      this.onPairingsChanged()
   }

   override subscriptionPairing(hub: NeuronHub, pairing: SubscriptionPairing): void
   {
      this.applySubscriptionPairing(pairing)
      this.publishStats(hub)
      this.onPairingsChanged()
   }

   override resourceDelta(hub: NeuronHub, _delta: ResourceDelta): void
   {
      // This example declares no resize adoption: the Neuron's own step has
      // already applied the grant.
      this.resourceDeltaEvents += 1
      this.publishStats(hub)
   }

   override credentialsRefresh(hub: NeuronHub, delta: CredentialDelta): void
   {
      for (const name of delta.removedTLSNames)
      {
         this.tlsIdentities.delete(name)
      }
      for (const identity of delta.updatedTLS)
      {
         this.tlsIdentities.set(identity.name, identity)
      }
      this.credentialsRefreshEvents += 1
      hub.acknowledgeCredentialsRefresh()
      this.publishStats(hub)
   }

   private applyAdvertisementPairing(pairing: AdvertisementPairing): void
   {
      this.pairingEvents += 1
      if (pairing.activate)
      {
         upsertAdvertisementPairing(this.advertisementPairings, pairing)
         return
      }

      removeAdvertisementPairing(this.advertisementPairings, pairing)
   }

   private applySubscriptionPairing(pairing: SubscriptionPairing): void
   {
      this.pairingEvents += 1
      if (pairing.activate)
      {
         if (isAdvertiserClients(pairing))
         {
            this.subscriberDeadline ??= performance.now() + SUBSCRIBER_TIMEOUT_MS
         }
         upsertSubscriptionPairing(this.subscriptionPairings, pairing)
         return
      }

      removeSubscriptionPairing(this.subscriptionPairings, pairing)
   }
}

export class MeshPingPong
{
   private readonly dispatch: PairingDispatch
   private readonly sink: ReactorSink<Event>
   private readonly role: Role
   private readonly localPrivate6Address: string
   private readonly listenPort: number
   private server: net.Server | null = null
   private ready = false
   private closed = false
   private readonly tried = new Set<SubscriptionPairing>()
   private dial?: { pairing: SubscriptionPairing, socket: net.Socket }
   private retry?: NodeJS.Timeout
   private deadline?: NodeJS.Timeout
   private readonly sockets = new Set<net.Socket>()

   constructor(
      parameters: ContainerParameters,
      dispatch: PairingDispatch,
      sink: ReactorSink<Event>,
      localPrivate6Address: string,
   )
   {
      this.dispatch = dispatch
      this.sink = sink
      this.localPrivate6Address = localPrivate6Address
      this.role = inferRole(parameters)
      this.listenPort = parameters.ownServices[0]?.port ?? 0
   }

   async start(): Promise<void>
   {
      if (this.role !== "advertiser")
      {
         return
      }

      const server = net.createServer((socket) => {
         void this.handleInbound(socket)
      })

      server.on("error", (error) => {
         this.sink.error(error)
      })

      await new Promise<void>((resolve, reject) => {
         const fail = (error: unknown): void =>
         {
            server.removeListener("listening", succeed)
            reject(error instanceof Error ? error : new Error(String(error)))
         }

         const succeed = (): void =>
         {
            server.removeListener("error", fail)
            resolve()
         }

         server.once("error", fail)
         server.once("listening", succeed)
         server.listen({
            host: "::",
            ipv6Only: true,
            port: this.listenPort,
         })
      })

      this.server = server
   }

   // Leaves nothing open that would keep the process running after stop.
   async close(): Promise<void>
   {
      this.closed = true
      clearTimeout(this.retry)
      clearTimeout(this.deadline)
      for (const socket of this.sockets)
      {
         socket.destroy()
      }

      const server = this.server
      this.server = null
      if (server === null)
      {
         return
      }

      await new Promise<void>((resolve) => {
         server.close(() => resolve())
      })
   }

   refresh(): void
   {
      if (this.closed || this.ready || this.role !== "subscriber")
      {
         return
      }

      const expires = this.dispatch.subscriberDeadline
      if (this.deadline === undefined && expires !== undefined)
      {
         this.deadline = setTimeout(() => {
            void this.close()
            this.sink.error(new Error("mesh subscriber timed out"))
         }, expires - performance.now())
      }

      const active = this.dispatch.subscriptionPairings
      if (this.dial !== undefined)
      {
         if (!active.includes(this.dial.pairing))
         {
            this.dial.socket.destroy(new Error("pairing withdrawn"))
         }
         return
      }

      const pairing = active.find((value) => !this.tried.has(value) && isAdvertiserClients(value))
      if (pairing !== undefined)
      {
         clearTimeout(this.retry)
         this.retry = undefined
         this.tried.add(pairing)
         void this.runSubscriber(pairing)
      }
      else if (this.tried.size > 0 && this.retry === undefined)
      {
         this.retry = setTimeout(() => {
            this.retry = undefined
            this.tried.clear()
            this.refresh()
         }, RETRY_DELAY_MS)
      }
   }

   private track(socket: net.Socket): void
   {
      if (this.closed)
      {
         socket.destroy()
         return
      }

      this.sockets.add(socket)
      socket.once("close", () => {
         this.sockets.delete(socket)
      })
   }

   private async handleInbound(socket: net.Socket): Promise<void>
   {
      this.track(socket)
      const pairing = this.advertisementFor(socket.remoteAddress)
      if (pairing === undefined)
      {
         socket.destroy()
         return
      }

      try
      {
         await servePingPong(socket, AegisSession.fromAdvertisement(pairing))
         this.signalMeshReady()
      }
      catch
      {
      }
      finally
      {
         socket.destroy()
      }
   }

   // Each subscriber has its own pairing, and so its own secret. A rolling
   // update of the subscribers holds several at once.
   private advertisementFor(remoteAddress: string | undefined): AdvertisementPairing | undefined
   {
      if (remoteAddress === undefined)
      {
         return undefined
      }

      return this.dispatch.advertisementPairings.find((pairing) =>
         sameIPv6Address(remoteAddress, formatIPv6Address(pairing.address.bytes)),
      )
   }

   private async runSubscriber(pairing: SubscriptionPairing): Promise<void>
   {
      const socket = new net.Socket()
      this.dial = { pairing, socket }
      this.track(socket)
      // Bound the exchange too: an advertiser can accept but never reply.
      const timeout = setTimeout(() => socket.destroy(new Error("mesh attempt timed out")), CONNECT_TIMEOUT_MS)
      try
      {
         socket.connect({
            family: 6,
            host: formatIPv6Address(pairing.address.bytes),
            port: pairing.port,
            localAddress: this.localPrivate6Address,
         })
         await drivePingPong(socket, AegisSession.fromSubscription(pairing))
         if (!this.closed && this.dispatch.subscriptionPairings.includes(pairing))
         {
            this.signalMeshReady()
         }
      }
      catch
      {
         // Try the next active pairing below.
      }
      finally
      {
         clearTimeout(timeout)
         socket.destroy()
         this.dial = undefined
      }
      this.refresh()
   }

   private signalMeshReady(): void
   {
      if (this.ready)
      {
         return
      }

      clearTimeout(this.deadline)
      this.ready = true
      this.sink.app(Event.MeshReady)
   }
}

async function main(): Promise<void>
{
   const reactor = new Reactor<Event>()
   const sink = reactor.sink()
   const dispatch = new PairingDispatch(() => {
      sink.app(Event.PairingsChanged)
   })
   const asyncNeuron = AsyncNeuron.fromProcess(dispatch)
   const neuron = reactor.attachNeuron(asyncNeuron)
   const role = inferRole(neuron.parameters())
   let readySent = false

   dispatch.seed(neuron.parameters())
   dispatch.publishStats(asyncNeuron.hub)

   const mesh = new MeshPingPong(
      neuron.parameters(),
      dispatch,
      sink,
      neuron.private6Address(),
   )

   await mesh.start()
   // The Brain pairs this container only after runtimeReady: the advertiser
   // sends it once its listener is bound, the subscriber before it waits
   // for the advertiser's pairing.
   await neuron.runtimeReady()
   if (role === "advertiser")
   {
      await neuron.ready()
      readySent = true
   }
   sink.app(Event.PairingsChanged)

   for await (const event of reactor)
   {
      if (event.neuron !== undefined)
      {
         // A Neuron restart is not Closed: AsyncNeuron accepts the restarted
         // Neuron on PRODIGY_NEURON_LISTENER_FD and replays ready and
         // runtimeReady itself. Closed means the stream ended with no way
         // back (no listener, or after stop).
         if (event.neuron === NeuronEvent.Shutdown || event.neuron === NeuronEvent.Closed)
         {
            await mesh.close()
            return
         }

         continue
      }

      if (event.app === Event.PairingsChanged)
      {
         mesh.refresh()
         continue
      }

      if (event.app === Event.MeshReady && !readySent)
      {
         await neuron.ready()
         readySent = true
      }
   }
}

function inferRole(parameters: ContainerParameters): Role
{
   return parameters.ownServices.length > 0 ? "advertiser" : "subscriber"
}

function upsertAdvertisementPairing(pairings: AdvertisementPairing[], next: AdvertisementPairing): void
{
   const key = advertisementPairingKey(next)
   const index = pairings.findIndex((value) => advertisementPairingKey(value) === key)
   if (index >= 0)
   {
      pairings[index] = next
      return
   }

   pairings.push(next)
}

function removeAdvertisementPairing(pairings: AdvertisementPairing[], target: AdvertisementPairing): void
{
   const index = pairings.findIndex((value) => revokes(target, value))
   if (index >= 0)
   {
      pairings.splice(index, 1)
   }
}

function sameEndpoint(left: SubscriptionPairing, right: SubscriptionPairing): boolean
{
   return left.port === right.port && Buffer.from(left.address.bytes).equals(right.address.bytes)
}

function upsertSubscriptionPairing(pairings: SubscriptionPairing[], next: SubscriptionPairing): void
{
   const key = subscriptionPairingKey(next)
   const index = pairings.findIndex((value) => subscriptionPairingKey(value) === key)
   if (index >= 0)
   {
      if (!sameEndpoint(pairings[index], next)) pairings[index] = next
      return
   }

   pairings.push(next)
}

function removeSubscriptionPairing(pairings: SubscriptionPairing[], target: SubscriptionPairing): void
{
   const index = pairings.findIndex((value) => revokes(target, value))
   if (index >= 0)
   {
      pairings.splice(index, 1)
   }
}

// A peer that moved has its old address revoked under the same secret.
function revokes(revoke: Pairing, held: Pairing): boolean
{
   return Buffer.from(revoke.secret.bytes).equals(held.secret.bytes) && Buffer.from(revoke.address.bytes).equals(held.address.bytes)
}

// The secret is unique to one pairing, so it keys the pairing tables.
function advertisementPairingKey(pairing: AdvertisementPairing): string
{
   return Buffer.from(pairing.secret.bytes).toString("hex")
}

function subscriptionPairingKey(pairing: SubscriptionPairing): string
{
   return Buffer.from(pairing.secret.bytes).toString("hex")
}

export async function servePingPong(socket: net.Socket, session: AegisSession): Promise<void>
{
   const reader = new FrameReader(socket)

   for (let round = 1; round <= EXCHANGE_COUNT; round += 1)
   {
      const { plaintext } = session.decrypt(await reader.next())
      if (plaintext.equals(Buffer.from(`ping ${round}\n`, "utf8")) === false)
      {
         throw new Error(`unexpected ping payload ${plaintext.toString("utf8")}`)
      }

      await writeFrame(socket, session.encrypt(Buffer.from(`pong ${round}\n`, "utf8")))
   }
}

async function drivePingPong(socket: net.Socket, session: AegisSession): Promise<void>
{
   const reader = new FrameReader(socket)

   for (let round = 1; round <= EXCHANGE_COUNT; round += 1)
   {
      await writeFrame(socket, session.encrypt(Buffer.from(`ping ${round}\n`, "utf8")))
      const { plaintext } = session.decrypt(await reader.next())
      if (plaintext.equals(Buffer.from(`pong ${round}\n`, "utf8")) === false)
      {
         throw new Error(`unexpected pong payload ${plaintext.toString("utf8")}`)
      }
   }
}

class FrameReader
{
   private readonly socket: net.Socket
   private buffer = Buffer.alloc(0)

   constructor(socket: net.Socket)
   {
      this.socket = socket
      // Reads and writes report the error themselves. Node ends the process
      // when it finds no listener at all, as between two of them.
      socket.on("error", () => {})
   }

   async next(): Promise<Buffer>
   {
      for (;;)
      {
         if (this.buffer.length >= 4)
         {
            const frameBytes = this.buffer.readUInt32LE(0)
            if (frameBytes < 48 || frameBytes > (2 * 1024 * 1024) || (frameBytes % 16) !== 0)
            {
               throw new Error(`invalid Aegis frame size ${frameBytes}`)
            }
            if (this.buffer.length >= frameBytes)
            {
               const frame = this.buffer.subarray(0, frameBytes)
               this.buffer = this.buffer.subarray(frameBytes)
               return Buffer.from(frame)
            }
         }

         this.buffer = Buffer.concat([this.buffer, await readChunk(this.socket)])
      }
   }
}

async function readChunk(socket: net.Socket): Promise<Buffer>
{
   return await new Promise((resolve, reject) => {
      const onData = (chunk: Buffer): void =>
      {
         cleanup()
         resolve(Buffer.from(chunk))
      }

      const onClose = (): void =>
      {
         cleanup()
         reject(new Error("socket closed"))
      }

      const onError = (error: Error): void =>
      {
         cleanup()
         reject(error)
      }

      const cleanup = (): void =>
      {
         socket.removeListener("data", onData)
         socket.removeListener("close", onClose)
         socket.removeListener("end", onClose)
         socket.removeListener("error", onError)
      }

      socket.once("data", onData)
      socket.once("close", onClose)
      socket.once("end", onClose)
      socket.once("error", onError)
   })
}

async function writeFrame(socket: net.Socket, frame: Buffer): Promise<void>
{
   await new Promise<void>((resolve, reject) => {
      const onError = (error: Error): void =>
      {
         cleanup()
         reject(error)
      }

      const cleanup = (): void =>
      {
         socket.removeListener("error", onError)
      }

      socket.once("error", onError)
      socket.write(frame, (error?: Error | null) => {
         if (error !== undefined && error !== null)
         {
            cleanup()
            reject(error)
            return
         }

         cleanup()
         resolve()
      })
   })
}

if (process.argv[1] === fileURLToPath(import.meta.url))
{
   await main().catch((error: unknown) => {
      console.error(error)
      // The Neuron's stream and listener stay open and would keep it running.
      process.exit(1)
   })
}
