# prodigy-sdk

Rust SDK for the Prodigy neuron/container control protocol and paired-service Aegis helpers.

- SDK version: `2.0.0`
- Wire series: `WIRE_V3`
- Wire protocol version: `9`

The crate keeps transport ownership with the caller by default. Borrowed-fd integration is the primary model; blocking helpers remain optional convenience paths.

The crate surface is split into:

- transport-neutral control-plane types and `NeuronHub`
- portable Aegis helpers under `prodigy_sdk::aegis`
- opinionated pairing-driven helpers under `prodigy_sdk::opinionated`
- optional Tokio integration under `prodigy_sdk::tokio_support`

Pairings and identity:

- Each pairing arrives as one `Pairing` record (`AdvertisementPairing` and `SubscriptionPairing` are aliases) carrying the peer's `peer_application_name`, the paired service's `role` (`ServiceRole::Clients`, `Siblings`, `Cousins`, `Seeding` or `Sharding`), `service_shard_group`, `peer_shard_group` (`NO_SHARD_GROUP` when stateless), `port`, `secret` and `address`.
- A subscription names the advertiser and its service. An advertisement names the subscriber and the receiving member’s own service. The peer group belongs to the peer in either direction.
- Key pairing tables by `secret`: it names one specific pairing. `(peer_application_name, role, service_shard_group)` selects the pairings to one peer service and is not unique per peer (every member of a three-member shard group shares it). The DNS resolver is the peer named `"DNS"` with role `Clients`.
- `PairingBook` returns no action for an activate identical to the pairing it holds (the Neuron replays pairings after every connect), replaces a pairing whose endpoint changed under the same secret, and ignores a revoke for an address it no longer holds.
- Live pairings use version 2 (47 bytes plus the peer name). Startup pairings use 45 bytes plus the name. The eight-byte Aegis hash uses gxhash64 over the 16 secret bytes alone.
- `ContainerParameters` (startup magic `PRDPAR04`) carries this member's own `application_name`, `own_roles` bitmask (`holds_role(...)`), `shard_group`, `shard_groups` and `own_services`, plus the startup pairing arrays.
- `Dispatch::single_holder(hub, role, shard_group, generation, is_holder)` reports single-holder status; `NeuronHub::single_holder_state(role, shard_group)` returns the latest.
- An application can take part in [pairing handovers](../INTERFACES.md#pairing-handover), which let Prodigy move it to another advertiser without cutting off requests in flight. Call `declare_pairing_handover()` once on the hub or on the `TokioNeuronHandle`. When `Dispatch::pairing_handover(hub, retiring, replacement, deadline_ms)` is called, send new work on the replacement, finish what is in flight on the retiring pairing, close that connection, then call `confirm_pairing_handover(retiring)`. Inside a callback, use `queue_pairing_handover_declaration()` and `queue_pairing_handover_confirmation(retiring)`. `PairingBook::apply_pairing_handover(retiring, replacement)` records the notice, and `PairingBook::is_retiring(key)` is then true until either pairing is revoked. This is optional.
- An application whose plan has a `fleet` section learns the clusters it runs in from the [fleet notice](../INTERFACES.md#fleet-clusters). `Dispatch::fleet_clusters(hub, notice)` reports every change, and `NeuronHub::fleet_clusters()` returns the latest one, or `None` before the first. A store reports how far each stream to or from another cluster has got with `report_cousin_progress(progress)` on the hub or on the `TokioNeuronHandle`; inside a callback, use `queue_cousin_progress(progress)`. Nothing is sent until the connection has carried a notice.
- Decoders reject malformed or truncated pairing, single-holder and retirement frames with an `io::Error`.

Neuron restarts:

- A container outlives its Neuron. `NeuronHub::new` and `TokioNeuron::new` take the listener named by `PRODIGY_NEURON_LISTENER_FD` (unset: no listener; set but not a listening unix stream socket: an error). When the Neuron stream ends before `stop`, `run_forever` and the Tokio reactor accept the restarted Neuron's connection on it, replay the ready frames (with the latest resize answer) and `runtimeReady` the application had signalled, ask with one ping if a credential was reported failing or pairing handover was declared (both follow its pong), and keep going; the reactor reports `NeuronEvent::Reattached`. Without a listener the end of the stream ends the loop (`NeuronEvent::Closed`). `stop` ends both: `run_forever` returns `Ok(())` when it handles `stop`, and the reactor reports `NeuronEvent::Shutdown` as its last event; neither re-attaches after `stop`. This is a behaviour change from earlier releases: `run_forever` used to keep reading after `stop` until the Neuron closed the stream, answering pings and dispatching frames on the way, and returned `Ok(())` at that EOF. Code after `run_forever()` now runs as soon as `stop` is handled, with the Neuron stream still open; an application that relied on frames after `stop` must drive `run_once` itself. While it waits for a restarted Neuron, the reactor holds the frames the application produces for that Neuron, at most `MAX_HELD_FRAME_BYTES` (16 MiB) of them; a resize answer that would pass the bound fails with `ErrorKind::OutOfMemory` and is not held. The hub owns a close-on-exec duplicate of the listener; the inherited descriptor is never closed.
- Callers driving `run_once` themselves call `NeuronHub::reattach()` after an end of stream (`Ok(false)`) or an error for which `neuron_connection_lost` is true. Borrowed-transport callers take the listener with `neuron_listener_from_environment()` and write `NeuronHub::reattach_frames()` first on each accepted stream.

Core features:

- `DefaultDispatch` for no-op callback handling
- `NeuronHub::handle_bytes(...)` for decode-and-dispatch in one step
- `NeuronHub::declare_resize_adoption(timeout_seconds)` to answer resizes with `adopt_resource_delta`, `reject_resource_delta` or `defer_resource_delta`, and `NeuronHub::with_credentials_refresh_ack()` for the credentials ACK policy
- `NeuronHub::queue_ready()` plus `NeuronHub::drain_outbound_bytes()` for ready/queued outbound writes without manual frame building
- `aegis::AegisSession` (built from a `Pairing`; its side is an `aegis::AegisRole`) for pairing hash, TFO bytes, and AEGIS-128L frame encode/decode
- `opinionated::AegisStream` and `opinionated::PairingBook` for the higher-level paired-service flow
- `tokio_support::TokioReactor` and `TokioNeuron::with_auto_acks()` behind the optional `tokio` feature for a reactor-style Tokio integration where the neuron socket is just one event source among others

Licensed under Apache-2.0.

Recommended example order:

- [`examples/aegis_roundtrip.rs`](./examples/aegis_roundtrip.rs)
  Current transport-neutral Aegis quickstart. It starts from a `SubscriptionPairing`, builds TFO bytes, encrypts one frame, and decrypts it on the peer side.
- [`examples/mesh_pingpong.rs`](./examples/mesh_pingpong.rs)
  The advertiser calls `runtime_ready().await?` after binding its listener; both sides keep running across a Neuron restart (`NeuronEvent::Reattached`) and exit on `Shutdown` or `Closed`. The subscriber calls it before waiting for a pairing, then calls `ready().await?` after three successful exchanges. The subscriber recognizes its pairing by the advertiser's application name and the `clients` role. Submit both deployment plans with `mothership deploy ... --submit-only` and check both applications with `applicationReport`. The subscriber can initialize while the advertiser starts.
- [`examples/opinionated_aegis_roundtrip.rs`](./examples/opinionated_aegis_roundtrip.rs)
  Higher-level paired-service example using `PairingBook` and `AegisStream`.

Build the transport-neutral Aegis example with:

`cargo run --example aegis_roundtrip`

Build the mesh example binary with:

`cargo build --example mesh_pingpong --features tokio`

Build the opinionated Aegis example with:

`cargo run --example opinionated_aegis_roundtrip`
