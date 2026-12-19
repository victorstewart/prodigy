// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// A container process for the AsyncNeuron self-tests. The parent plays the
// Neuron: it hands this process one connected Neuron stream as fd 4 (and,
// for re-attach, the listener in PRODIGY_NEURON_LISTENER_FD), drives frames
// and reads what the SDK writes. Progress lines go to stdout as JSON.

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

   override credentialsRefresh(hub: sdk.NeuronHub, _delta: sdk.CredentialDelta): void
   {
      this.onCredentialsRefresh?.(hub)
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
   const dispatch = new Dispatch()
   const neuron = new sdk.AsyncNeuron(dispatch, fixtureParameters(), NEURON_FD)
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
