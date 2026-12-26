// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// A container process for the AsyncNeuron self-tests. The parent plays the
// Neuron: it hands this process one connected Neuron stream as fd 4 (and,
// for re-attach, the listener in PRODIGY_NEURON_LISTENER_FD), drives frames
// and reads what the SDK writes. Progress lines go to stdout as JSON.

import cluster from "node:cluster"
import * as fs from "node:fs"
import * as path from "node:path"
import process from "node:process"
import { fileURLToPath } from "node:url"

import * as sdk from "../neuron_hub.ts"

const NEURON_FD = 4

function report(value: unknown): void
{
   process.stdout.write(`${JSON.stringify(value)}\n`)
}

function fixtureParameters(): sdk.ContainerParameters
{
   const fixtureDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "fixtures")
   return sdk.decodeContainerParameters(fs.readFileSync(path.join(fixtureDir, "startup.container_parameters.full.bin")))
}

class Dispatch extends sdk.DefaultDispatch
{
   onCredentialsRefresh: ((hub: sdk.NeuronHub) => void) | null = null
   onPairingHandover: ((retiring: sdk.U128, replacement: sdk.U128, deadlineMs: number) => void) | null = null
   onFleetClusters: ((notice: sdk.FleetClusters) => void) | null = null

   override credentialsRefresh(hub: sdk.NeuronHub, _delta: sdk.CredentialDelta): void
   {
      this.onCredentialsRefresh?.(hub)
   }

   override pairingHandover(_hub: sdk.NeuronHub, retiring: sdk.U128, replacement: sdk.U128, deadlineMs: number): void
   {
      this.onPairingHandover?.(retiring, replacement, deadlineMs)
   }

   override fleetClusters(_hub: sdk.NeuronHub, notice: sdk.FleetClusters): void
   {
      this.onFleetClusters?.(notice)
   }
}

async function nextNeuronEvent(reactor: sdk.Reactor<string>): Promise<sdk.NeuronEvent | string>
{
   const event = await reactor.next()
   return event.neuron ?? `app:${event.app}`
}

async function main(): Promise<void>
{
   const mode = process.argv[2]
   if (mode === "cluster")
   {
      // The primary only forks: its worker inherits the listener (fd 3) and
      // the Neuron stream (fd 4) and constructs an AsyncNeuron there.
      cluster.setupPrimary({
         exec: fileURLToPath(import.meta.url),
         args: ["construct"],
         execArgv: ["--experimental-strip-types"],
         stdio: ["ignore", "inherit", "inherit", 3, 4, "ipc"],
      })
      const worker = cluster.fork()
      const code = await new Promise<number>((resolve) => { worker.once("exit", (exitCode) => resolve(exitCode)) })
      process.exit(code)
   }
   if (mode === "unclaimed")
   {
      // A construction that throws, and one that is never attached, must not
      // keep the listener from the AsyncNeuron that is attached afterwards.
      const listenerFD = sdk.neuronListenerFDFromEnvironment(process.env)
      const fileFD = fs.openSync(fileURLToPath(import.meta.url), "r")
      try
      {
         new sdk.AsyncNeuron(new Dispatch(), fixtureParameters(), fileFD, { listenerFD })
         report({ fileStream: "constructed" })
      }
      catch (error)
      {
         report({ fileStream: error instanceof Error ? error.name : String(error) })
      }
      new sdk.AsyncNeuron(new Dispatch(), fixtureParameters(), NEURON_FD, { listenerFD })
      report({ abandoned: true })
      const live = new sdk.AsyncNeuron(new Dispatch(), fixtureParameters(), 5, { listenerFD })
      new sdk.Reactor<string>().attachNeuron(live)
      report({ attached: true })
      process.exit(0)
   }
   const dispatch = new Dispatch()
   // The listener, if any, comes from PRODIGY_NEURON_LISTENER_FD like in a container.
   const neuron = new sdk.AsyncNeuron(dispatch, fixtureParameters(), NEURON_FD, {
      listenerFD: sdk.neuronListenerFDFromEnvironment(process.env),
   })
   const reactor = new sdk.Reactor<string>()

   switch (mode)
   {
      case "backpressure":
      {
         // The parent does not read: frames far beyond the socket buffer must
         // queue whole, never fail mid-frame.
         reactor.attachNeuron(neuron)
         const metrics = Array.from({ length: 1024 }, (_, index) => ({ key: BigInt(index), value: BigInt(index) * 3n }))
         for (let frame = 0; frame < 128; frame += 1)
         {
            neuron.hub.publishStatistics(metrics)
         }
         report({ queued: 128 })
         report({ event: await nextNeuronEvent(reactor) })
         return
      }
      case "shutdown-reset":
      {
         // After stop, the Neuron resets the stream while it still holds
         // unread container bytes: the socket error must not crash the process.
         reactor.attachNeuron(neuron)
         report({ event: await nextNeuronEvent(reactor) })
         // 1 MiB: more than the paused Neuron end reads ahead into memory.
         const metrics = Array.from({ length: 1024 }, (_, index) => ({ key: BigInt(index), value: 1n }))
         for (let frame = 0; frame < 64; frame += 1)
         {
            neuron.hub.publishStatistics(metrics)
         }
         report({ sent: true })
         await new Promise((resolve) => setTimeout(resolve, 300))
         report({ alive: true })
         return
      }
      case "shutdown-exit":
      {
         // After stop, the Neuron keeps the stream open until this process
         // exits: returning must be enough, once what was written is sent.
         reactor.attachNeuron(neuron)
         report({ event: await nextNeuronEvent(reactor) })
         const metrics = Array.from({ length: 1024 }, (_, index) => ({ key: BigInt(index), value: BigInt(index) * 3n }))
         for (let frame = 0; frame < 128; frame += 1)
         {
            neuron.hub.publishStatistics(metrics)
         }
         report({ queued: 128 })
         return
      }
      case "closed-write":
      {
         // A write after the stream closed must fail, not reach whatever the
         // closed descriptor number names next.
         reactor.attachNeuron(neuron)
         report({ event: await nextNeuronEvent(reactor) })
         await new Promise((resolve) => setImmediate(resolve))
         const file = path.join(process.argv[3]!, "reused-fd")
         const fd = fs.openSync(file, "w")
         let threw = "none"
         try
         {
            neuron.hub.publishStatistic({ key: 1n, value: 2n })
         }
         catch (error)
         {
            threw = error instanceof Error ? error.name : String(error)
         }
         await new Promise((resolve) => setTimeout(resolve, 100))
         fs.closeSync(fd)
         report({ threw, fileBytes: fs.statSync(file).size })
         return
      }
      case "credentials":
      {
         // The automatic ack follows the application's apply: the marker the
         // callback publishes must precede it, and a failed apply sends none.
         let deliveries = 0
         dispatch.onCredentialsRefresh = (hub) => {
            deliveries += 1
            if (deliveries === 2)
            {
               throw new Error("apply failed")
            }
            hub.publishStatistic({ key: 77n, value: 1n })
         }
         reactor.attachNeuron(neuron.withCredentialsRefreshAck())
         report({ attached: true })
         try
         {
            await reactor.next()
         }
         catch (error)
         {
            report({ error: error instanceof Error ? error.message : String(error) })
         }
         return
      }
      case "runtime-ready":
      {
         // runtimeReady is sent once however often it is called.
         const handle = reactor.attachNeuron(neuron)
         await handle.runtimeReady()
         await handle.runtimeReady()
         await handle.ready()
         report({ signalled: true })
         report({ event: await nextNeuronEvent(reactor) })
         return
      }
      case "reattach":
      {
         // The Neuron restarts: the stream ends and a new Neuron connects to
         // the listener. The container must stay attached and replay its
         // ready and runtimeReady signals; Shutdown ends it.
         const handle = reactor.attachNeuron(neuron.withResizeAdoption(45))
         await handle.ready()
         await handle.runtimeReady()
         report({ signalled: true })
         report({ event: await nextNeuronEvent(reactor) })
         // The SDK never closes the inherited listener descriptor.
         await new Promise((resolve) => setImmediate(resolve))
         let listenerOpen = true
         try
         {
            fs.fstatSync(neuron.hub.listenerFD!)
         }
         catch
         {
            listenerOpen = false
         }
         report({ listenerOpen })
         return
      }
      case "reattach-queued":
      {
         // Frames written while no Neuron stream is open go to the next
         // Neuron after its replay; a ready or runtimeReady written meanwhile
         // is not repeated, since the replay carries it.
         const handle = reactor.attachNeuron(neuron.withResizeAdoption(45))
         await handle.ready()
         await handle.runtimeReady()
         report({ signalled: true })
         const lost = path.join(process.argv[3]!, "stream-lost")
         while (!fs.existsSync(lost))
         {
            await new Promise((resolve) => setTimeout(resolve, 10))
         }
         neuron.hub.signalReady()
         neuron.hub.signalRuntimeReady()
         neuron.hub.publishStatistic({ key: 9n, value: 10n })
         report({ queued: true })
         report({ event: await nextNeuronEvent(reactor) })
         return
      }
      case "pairing-handover":
      {
         // The first notice is confirmed only after its Neuron is gone, which
         // the next Neuron must not hear; the second one at once.
         const handle = reactor.attachNeuron(neuron)
         let notices = 0
         dispatch.onPairingHandover = (retiring, replacement, deadlineMs) => {
            notices += 1
            report({ retiring: Buffer.from(retiring.bytes).toString("hex"), replacement: Buffer.from(replacement.bytes).toString("hex"), deadlineMs })
            if (notices === 2) handle.confirmPairingHandover(retiring)
         }
         handle.declarePairingHandover()
         const lost = path.join(process.argv[3]!, "handover-stream-lost")
         while (!fs.existsSync(lost))
         {
            await new Promise((resolve) => setTimeout(resolve, 10))
         }
         handle.confirmPairingHandover(new sdk.U128(Buffer.alloc(16, 1)))
         neuron.hub.publishStatistic({ key: 9n, value: 10n })
         report({ queued: true })
         report({ event: await nextNeuronEvent(reactor) })
         return
      }
      case "fleet-clusters":
      {
         // Reports at every notice, and once while no Neuron stream is open,
         // which the next Neuron must not hear.
         const handle = reactor.attachNeuron(neuron)
         const progress = { fromTag: 23, toTag: 7, state: sdk.CousinStreamState.Streaming, bytesBehind: 0x1112131415161718n, oldestWaitingMs: 1500n }
         dispatch.onFleetClusters = (notice) => {
            report({ localTag: notice.localTag, latest: handle.fleetClusters() === notice, tags: notice.clusters.map((it) => it.tag) })
            handle.reportCousinProgress(progress)
         }
         const lost = path.join(process.argv[3]!, "fleet-stream-lost")
         while (!fs.existsSync(lost))
         {
            await new Promise((resolve) => setTimeout(resolve, 10))
         }
         handle.reportCousinProgress(progress)
         neuron.hub.publishStatistic({ key: 9n, value: 10n })
         report({ queued: true })
         report({ event: await nextNeuronEvent(reactor) })
         return
      }
      case "held-bound":
      {
         // While no Neuron stream is open, write 16 KiB statistics frames
         // until the held-frame bound refuses one.
         reactor.attachNeuron(neuron)
         report({ attached: true })
         const lost = path.join(process.argv[3]!, "stream-lost")
         while (!fs.existsSync(lost))
         {
            await new Promise((resolve) => setTimeout(resolve, 10))
         }
         const metrics = Array.from({ length: 1024 }, (_, index) => ({ key: BigInt(index), value: 1n }))
         let accepted = 0
         let threw = "none"
         while (accepted < 4096)
         {
            try
            {
               neuron.hub.publishStatistics(metrics)
            }
            catch (error)
            {
               threw = error instanceof Error ? error.name : String(error)
               break
            }
            accepted += 1
         }
         report({ accepted, threw })
         report({ event: await nextNeuronEvent(reactor) })
         return
      }
      case "sequential":
      {
         // A first AsyncNeuron finishes at stop; a second one, on its own
         // stream (fd 5), uses the same listener afterwards.
         reactor.attachNeuron(neuron)
         report({ attached: true })
         report({ first: await nextNeuronEvent(reactor) })
         const second = new sdk.AsyncNeuron(new Dispatch(), fixtureParameters(), 5, {
            listenerFD: sdk.neuronListenerFDFromEnvironment(process.env),
         })
         const secondReactor = new sdk.Reactor<string>()
         const handle = secondReactor.attachNeuron(second)
         await handle.ready()
         report({ second: true })
         report({ event: await nextNeuronEvent(secondReactor) })
         return
      }
      case "construct":
      {
         // Construction alone: an invalid listener must already have failed.
         report({ constructed: true })
         // The unattached Neuron stream would keep the process alive.
         process.exit(0)
      }
      default:
      {
         throw new Error(`unknown mode ${mode}`)
      }
   }
}

await main().catch((error: unknown) => {
   report({ error: error instanceof Error ? `${error.name}: ${error.message}` : String(error) })
   process.exitCode = 1
})
