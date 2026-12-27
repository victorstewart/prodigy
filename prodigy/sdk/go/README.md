# prodigy-sdk (Go)

Transport-neutral Go module for the Prodigy neuron/container control protocol.

- Module path: `github.com/victorstewart/prodigy/prodigy/sdk/go/v2`
- SDK version: `2.0.0`
- Wire series: `WIRE_V3`
- Wire protocol version: `9`

The module keeps socket ownership external by default so applications can integrate the decoder and frame builders into their own netpoll or goroutine model.

Pairings and identity:

- Each pairing arrives as one `Pairing` record (`AdvertisementPairing` and `SubscriptionPairing` are aliases) carrying the peer's `PeerApplicationName`, the paired service's `Role` (`ServiceRoleClients`, `ServiceRoleSiblings`, `ServiceRoleCousins`, `ServiceRoleSeeding` or `ServiceRoleSharding`), `ServiceShardGroup`, `PeerShardGroup` (`NoShardGroup` when stateless), `Port`, `Secret` and `Address`. `DecodePairingPayload` and `EncodePairingPayload` handle the frame body.
- A subscription names the advertiser and its service. An advertisement names the subscriber and the receiving member’s own service. The peer group belongs to the peer in either direction.
- Key pairing tables by `Secret`: Prodigy draws a fresh secret for every pairing, so it alone identifies one. `(PeerApplicationName, Role, ServiceShardGroup)` names a peer service and selects the pairings to it, but it is not unique per peer: every member of a three-member shard group shares it. The DNS resolver is the peer named `"DNS"` with role `ServiceRoleClients`.
- Live pairings use version 2 (47 bytes plus the peer name). Startup pairings use 45 bytes plus the name. The eight-byte Aegis hash uses gxhash64 over the 16 secret bytes alone.
- `ContainerParameters` (startup magic `PRDPAR04`) carries this member's own `ApplicationName`, `OwnRoles` bitmask (`HoldsRole(...)`), `ShardGroup`, `ShardGroups` and `OwnServices`, plus `IsolatedChildCgroups`, `TaskAttemptNumber` and the startup pairing arrays. The wire's `deployment_id` is read and discarded.
- The optional `SingleHolderDispatch.SingleHolder(hub, role, shardGroup, generation, isHolder)` reports single-holder status; `NeuronHub.SingleHolderState(role, shardGroup)` returns the latest.
- Decoders reject malformed or truncated pairing, single-holder and retirement frames with an error.
- An application can take part in [pairing handovers](../INTERFACES.md#pairing-handover), which let Prodigy move it to another advertiser without cutting off requests in flight. Call `DeclarePairingHandover()` once on the hub or on the reactor's handle. When the optional `PairingHandoverDispatch.PairingHandover(hub, retiring, replacement, deadlineMs)` is called, send new work on the replacement, finish what is in flight on the retiring pairing, close that connection, then call `ConfirmPairingHandover(retiring)`. This is optional.
- An application whose plan has a `fleet` section learns the clusters it runs in from the [fleet notice](../INTERFACES.md#fleet-clusters). The optional `FleetClustersDispatch.FleetClusters(hub, notice)` reports every change, and `FleetClusters()` on the hub or on the reactor's handle returns the latest one and whether there is one. A store reports how far each stream to or from another cluster has got with `ReportCousinProgress(progress)`. Nothing is sent until the connection has carried a notice.

Neuron restarts:

- `NewNeuronHub` reads `PRODIGY_NEURON_LISTENER_FD`, the listening unix socket a restarted Neuron connects to. Unset or empty means no re-attach; a set value that is not a listening `AF_UNIX` stream socket fails hub creation. `NeuronListenerFDFromEnvironment()` exposes the same check for borrowed transports.
- `SignalReady` and `SignalRuntimeReady` latch. When the stream ends (EOF, reset or broken pipe) before a `stop` frame, `Run` and the `Reactor` reader call `Reattach()`: it accepts the next connection on the listener, drops any partially read frame, writes the ready frames (with the latest pending resize answer) if ready was signalled, then `runtimeReady` if it was signalled, then one ping if a credential was reported failing or pairing handover was declared (both follow its pong), and reading continues. Callers driving `RunOnce` themselves call `Reattach()` when it returns an end-of-stream error. While the Neuron is gone, sends are dropped rather than failed.
- `stop` ends both loops and is never re-attached: `Run` returns nil once it has handled `stop`, and the reactor reports `NeuronEventShutdown` as its last Neuron event and stops reading. This changes `Run`: earlier releases kept reading after `stop`, still answered pings, and returned `io.EOF` only when the Neuron closed the stream. Code that waited for that `io.EOF` (or treated a nil return as impossible) must now treat nil as the end of a stopped container. Without a listener, a clean end of stream before `stop` is `io.EOF` from `Run` and `NeuronEventClosed` from the reactor; any other read error (a truncated frame, a reset) is returned as an error.
- `Close` ends a `Reattach` waiting on the listener with `os.ErrClosed`; a closed hub never adopts a new connection.

For ergonomic goroutine-based integration, the module now also includes:

- `Reactor[T]` for generic app/neuron event multiplexing; its queue is unbounded, so `Emit` and the Neuron reader never wait for the consumer. `Next`/`Wait` read the queue directly; `Events()` starts one goroutine that feeds a channel, and `Reactor.Close()` stops it
- `Reactor.Sink()` for feeding app events back into the same reactor from pairing callbacks or other goroutines
- `AttachNeuron(...)` for treating an initialized `NeuronHub` as one reactor source; its handle's `RuntimeReady(ctx)` / `SignalRuntimeReady()` sends `runtimeReady` once (the Brain pairs the container only after it: an advertiser calls it after binding its listener, a subscriber before waiting for its first pairing), and `Ready(ctx)` / `SignalReady()` sends `healthy` once the application can serve
- `SubscriptionPairing.Target()` and `AdvertisementPairing.PeerAddr()` for turning pairing payloads into `netip` addresses
- `AegisSession` (built from a `Pairing`; its side is an `AegisRole`) for transport-neutral paired-service encrypt/decrypt, pairing hash derivation, and TFO payload construction
- `examples/aegis_roundtrip/main.go` for the minimal pairing-driven secure exchange example
- `examples/mesh_pingpong/main.go` for the minimal service-mesh pingpong example
- `examples/mesh_pingpong.advertiser.deployment.plan.v1.json` and `examples/mesh_pingpong.subscriber.deployment.plan.v1.json` for the matching mesh plans

Recommended example order:

1. `examples/aegis_roundtrip/main.go`
   Standalone Aegis quickstart with pairing hash, TFO bytes, and one encrypt/decrypt cycle.
2. `examples/mesh_pingpong/main.go`
   Current control-plane reference example with startup pairings, live updates, ACK policy, `runtimeReady` (the advertiser after binding its listener, the subscriber before waiting for a pairing), and ready signaling. The subscriber recognizes its pairing by the advertiser's application name and the `clients` role. This example expects Prodigy runtime startup state or a deployment-plan-driven bring-up.

Example shape:

```go
reactor := neuronhub.NewReactor[meshEvent]()
dispatch := &meshDispatch{sink: reactor.Sink()}
hub, _ := neuronhub.NewNeuronHub(dispatch, nil)
neuron, _ := reactor.AttachNeuron(hub.WithAutoAcks())
_ = neuron.RuntimeReady(ctx) // before waiting for a pairing

reactor.Once(meshEvent{Kind: eventSubscriberPong}, func() error {
   return runSubscriberPing(pairing)
})
```

Verification:

- `go test ./...`
- `go run ./examples/aegis_roundtrip`
- `go run ./examples/mesh_pingpong`

Licensed under Apache-2.0.
