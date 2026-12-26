# prodigy-sdk

Transport-neutral Python SDK for the Prodigy neuron/container control protocol.

- SDK version: `2.0.0`
- Wire series: `WIRE_V3`
- Wire protocol version: `9`

The package is intentionally runtime-neutral. Applications keep ownership of the socket and feed bytes into the decoder from their own `asyncio`, selector, thread, or process model.

Both pairing callbacks carry one `Pairing` record: `activate`, `role` (`ServiceRole.CLIENTS`, `SIBLINGS`, `COUSINS`, `SEEDING` or `SHARDING`), `service_shard_group`, `peer_shard_group` (`NO_SHARD_GROUP` when stateless), `port`, `secret`, `address` and `peer_application_name`. On a subscription, `peer_application_name`, `role` and `service_shard_group` identify the advertised service. On an advertisement, the name identifies the subscriber and the role and service group describe the local service. `peer_shard_group` always describes the peer. The `secret` identifies one pairing.

The eight-byte Aegis pairing hash uses only the 16 secret bytes. Live pairings use version 2 and reject version 1. Startup parameters (`PRDPAR04`) expose the container's own `application_name`, `own_roles`, `shard_group`, `shard_groups` and `own_services`. `single_holder_state(role, shard_group)` reads the latest single-holder notice.

An application can take part in [pairing handovers](../INTERFACES.md#pairing-handover), which let Prodigy move it to another advertiser without cutting off requests in flight. Call `declare_pairing_handover()` once on the hub or on the `AsyncioNeuronHandle`. When `pairing_handover(hub, retiring, replacement, deadline_ms)` arrives, send new work on the replacement, finish what is in flight on the retiring pairing, close that connection, then call `confirm_pairing_handover(retiring)`. This is optional.

An application whose plan has a `fleet` section learns the clusters it runs in from the [fleet notice](../INTERFACES.md#fleet-clusters). `fleet_clusters(hub, notice)` on the dispatch reports every change, and `NeuronHub.fleet_clusters()` returns the latest one, or `None` before the first. A store reports how far each stream to or from another cluster has got with `report_cousin_progress(progress)` on the hub or on the `AsyncioNeuronHandle`. Nothing is sent until the connection has carried a notice.

For ergonomic `asyncio` integration, the package now also includes:

- `AsyncioReactor` for generic app/neuron event multiplexing
- `AsyncioNeuron` for treating the neuron socket as one reactor source; its handle's `runtime_ready()` sends `runtimeReady` once (the Brain pairs a container only after it) and `ready()` sends `healthy` once. Every frame goes through the event loop in call order. With `with_auto_acks()`, the credentials-refresh ACK is sent after the application's `credentials_refresh` callback returns, never before
- `AegisSession` for transport-neutral paired-service encrypt/decrypt, pairing hash derivation, and TFO payload construction
- `examples/aegis_roundtrip.py` for a minimal pairing-driven secure exchange example
- `examples/async_mesh_pingpong.py` for a single-binary advertiser/subscriber mesh pairing example that reacts to pairing callbacks and exchanges IPv6 ping/pong traffic before signaling ready

## Neuron restarts

The Neuron hands each container a listening socket in `PRODIGY_NEURON_LISTENER_FD`; a restarted Neuron connects to it. `NeuronHub` reads it at construction (`listener_fd`, `None` when the variable is unset; a value that is not a listening unix stream socket raises `ValueError`). When the Neuron stream ends or resets, `run_forever` and `AsyncioNeuron` accept the new connection and send, in order, the ready frames if `signal_ready` / `ready()` was called (with the latest pending resize answer) and `runtimeReady` if `signal_runtime_ready` / `runtime_ready()` was. Partial inbound frames and unsent outbound bytes of the old stream are dropped. `stop` ends serving: `run_forever` returns and the reactor reports `NeuronEvent.SHUTDOWN` as its last event; neither re-attaches after it. This is a behaviour change from earlier releases, whose `run_forever` kept reading after `stop`, still answering pings, until the stream ended and then raised `EOFError`; it now returns once it has handled `stop`, with or without a listener. Without a listener the end of the stream is final: `run_forever` raises `EOFError` and the reactor reports `NeuronEvent.CLOSED`. `AsyncioNeuron` writes frames sent while no stream is open to the next Neuron after the replayed frames, skipping `healthy`, `runtimeReady` and (when ready is replayed) the resize answer, which the replay carries. It holds at most `MAX_HELD_FRAME_BYTES` (16 MiB) of them; a send past that raises `OSError` (`ENOBUFS`). Once no re-attach will follow (no listener, after `stop`, or the reactor has ended) a send raises `BrokenPipeError`. Callers driving `run_once` themselves call `reattach()` (or `accept_neuron()` and `adopt_neuron_fd(fd)`, which returns the frames to send first) when `can_reattach()` is true. The new Neuron replays the current pairings as live frames, so key pairing tables by `secret` and treat an activate for a held secret as already applied.

Recommended example order:

1. `examples/aegis_roundtrip.py`
   Standalone Aegis quickstart with pairing hash, TFO bytes, and one encrypt/decrypt cycle.
2. `examples/async_mesh_pingpong.py`
   Current control-plane reference example with startup pairings, live updates, ACK policy, and ready signaling. The advertiser calls `runtime_ready()` after binding its listener; the subscriber calls it before waiting for its first pairing, then calls `ready()` after three successful exchanges. This example expects Prodigy runtime startup state or a deployment-plan-driven bring-up.

Verification:

- `PYTHONPATH=. python tests/test_neuron_hub.py`
- `PYTHONPATH=. python examples/aegis_roundtrip.py`
- `PYTHONPATH=. python examples/async_mesh_pingpong.py`

Licensed under Apache-2.0.
