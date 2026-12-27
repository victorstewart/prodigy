# prodigy-sdk

Transport-neutral TypeScript SDK for the Prodigy neuron/container control protocol.

- SDK version: `2.0.0`
- Wire series: `WIRE_V3`
- Wire protocol version: `9`

The package does not impose a runtime framework. Consumers keep stream ownership and can integrate the decoder and frame builders into their own event loop, worker, or socket abstraction.

For a concise Node async shape, use `Reactor` plus `AsyncNeuron`. For paired services, use `AegisSession` to turn `subscriptionPairing` / `advertisementPairing` secrets into transport-neutral pairing hashes, TFO bytes, and encrypted frames.

Both pairing callbacks carry one `Pairing` record: `activate`, `role` (`ServiceRole.Clients`, `Siblings`, `Cousins`, `Seeding` or `Sharding`), `serviceShardGroup`, `peerShardGroup` (`NO_SHARD_GROUP` when stateless), `port`, `secret`, `address` and `peerApplicationName`. On a subscription, `peerApplicationName`, `role` and `serviceShardGroup` identify the advertised service. On an advertisement, the name identifies the subscriber and the role and service group describe the local service. `peerShardGroup` always describes the peer. The `secret` identifies one pairing.

The eight-byte Aegis pairing hash uses only the 16 secret bytes. Live pairings use version 2 and reject version 1. Startup parameters (`PRDPAR04`) expose the container's own `applicationName`, `ownRoles`, `shardGroup`, `shardGroups` and `ownServices`. `singleHolderState(role, shardGroup)` reads the latest single-holder notice.

An application can take part in [pairing handovers](../INTERFACES.md#pairing-handover), which let Prodigy move it to another advertiser without cutting off requests in flight. Call `declarePairingHandover()` once on the hub or on the `AsyncNeuronHandle`. When `pairingHandover(hub, retiring, replacement, deadlineMs)` arrives, send new work on the replacement, finish what is in flight on the retiring pairing, close that connection, then call `confirmPairingHandover(retiring)`. This is optional.

An application whose plan has a `fleet` section learns the clusters it runs in from the [fleet notice](../INTERFACES.md#fleet-clusters). `fleetClusters(hub, notice)` on the dispatch reports every change, and `fleetClusters()` on the hub or on the `AsyncNeuronHandle` returns the latest one, or `null` before the first. A store reports how far each stream to or from another cluster has got with `reportCousinProgress(progress)`. Nothing is sent until the connection has carried a notice.

The mesh pingpong example uses the neuron socket as one reactor source and pairings as the trigger for the application’s own IPv6 server/client work:

```ts
const reactor = new Reactor<Event>()
const sink = reactor.sink()
const dispatch = new PairingDispatch(() => {
   sink.app(Event.PairingsChanged)
})
const neuron = reactor.attachNeuron(
   AsyncNeuron.fromProcess(dispatch).withAutoAcks(),
)
dispatch.seed(neuron.parameters())
await mesh.start()
// Pairings arrive only after runtimeReady: an advertiser sends it once its
// listener is bound, a subscriber before it waits for its first pairing.
await neuron.runtimeReady()

for await (const event of reactor)
{
   if (event.neuron !== undefined)
   {
      if (event.neuron === NeuronEvent.Shutdown || event.neuron === NeuronEvent.Closed)
      {
         return
      }

      continue
   }

   if (event.app === Event.PairingsChanged)
   {
      mesh.refresh()
      continue
   }

   if (event.app === Event.MeshReady)
   {
      await neuron.ready()
   }
}
```

Neuron restarts: the Neuron passes a listening socket as `PRODIGY_NEURON_LISTENER_FD`, and a restarted Neuron (or one that lost the stream) connects to it. `AsyncNeuron` accepts that connection, drops any partial inbound frame, and writes the latched signals first: the ready frames if `ready()` was called (`healthy` with the resize declaration, then the pending resize answer), then `runtimeReady` if `runtimeReady()` was called. Bytes not yet written to the lost stream are dropped; frames written while no stream is open are held and written to the next Neuron after that replay (a `healthy`, `runtimeReady` or, once ready is replayed, resize answer among them is not repeated). At most `MAX_HELD_FRAME_BYTES` (16 MiB) of encoded frames are held; a write past that throws `ProtocolError` and holds nothing. With no listener, or after the last event, a write while no stream is open throws. `NeuronEvent.Closed` is delivered only when the stream ends and there is no listener; after `stop`, `NeuronEvent.Shutdown` is the last event and the end of the stream is not re-attached. From then on the stream no longer keeps the process running: when your own work is closed, Node sends what is still queued and exits. The SDK never closes the inherited listener descriptor: the process keeps one server per descriptor, an `AsyncNeuron` gives it up after its last event, and a later `AsyncNeuron` on the same descriptor receives its connections (one that arrives in between waits for it). The descriptor is claimed by `attach`, not by construction, so a constructor that throws or an `AsyncNeuron` never attached leaves it free; only one attached `AsyncNeuron` per descriptor may be live, and attaching a second throws. An attached `AsyncNeuron` dropped before its last event keeps the descriptor for the life of the process: the SDK cannot detect it. In a `node:cluster` worker the listen stays in the worker.

Listener checks: Node cannot read `SO_ACCEPTCONN` or the socket family. Every constructor fails when `PRODIGY_NEURON_LISTENER_FD` is set to anything but a decimal descriptor naming an open socket. `AsyncNeuron` also listens on it at construction and fails there for a socket that is not listening (Node closes that descriptor while failing) or that is TCP rather than `AF_UNIX`. The blocking `NeuronHub` checks only that the descriptor is an open socket.

The blocking `NeuronHub.runForever` returns once it has handled `stop`; frames after it stay unread. This is a behaviour change: before re-attach existed, `runForever` (typed `never`) never returned at `stop`, kept answering pings after it, and ended only by throwing when the stream ended. It now returns `void` at `stop` whether or not `PRODIGY_NEURON_LISTENER_FD` is set. `runOnce` cannot accept (Node has no blocking accept): it throws on the lost stream, and a caller that accepts on `hub.listenerFD` itself calls `hub.adoptNeuronFD(fd)` to adopt the new stream and replay the same frames.

`AsyncNeuron` writes every frame through its `net.Socket`, so frames queue whole while the Neuron is not reading. With `withCredentialsRefreshAck()`, the ack is sent after the `credentialsRefresh` callback returns, and not at all if it throws.

Example files:

- `examples/aegis_roundtrip.ts`
  Standalone Aegis quickstart with pairing hash, TFO bytes, and one encrypt/decrypt cycle.
- `examples/mesh_pingpong.ts`
  Current control-plane reference example with startup pairings, live updates, ACK policy, `runtimeReady` before pairing, and ready signaling. This example expects Prodigy runtime startup state or a deployment-plan-driven bring-up.
- `examples/mesh_pingpong.advertiser.deployment.plan.v1.json`
- `examples/mesh_pingpong.subscriber.deployment.plan.v1.json`

Verification:

- `npm run build`
- `npm run self-test`
- `node --experimental-strip-types examples/aegis_roundtrip.ts`

Licensed under Apache-2.0.
