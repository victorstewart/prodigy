# Neuron <-> Container Contract

This file is the short lifecycle summary for the current Prodigy SDK contract.

Use [`INTERFACES.md`](./INTERFACES.md) as the canonical semantic reference and [`WIRE.md`](./WIRE.md) as the packed byte-format reference. This file exists to make the runtime callback model easy to scan.

## Current Sources Of Truth

The current contract is implemented by:

- the transport-agnostic SDKs under [`./`](./)
- the standard-library-only C++ SDK in [`cpp/neuron_hub.h`](./cpp/neuron_hub.h)
- the current packed writers in [`../wire.h`](../wire.h)

The older Ring-backed implementation in Prodigy follows the same control-topic model, but it is not the canonical contract source for new SDKs.

## Startup Contract

Bootstrap loading precedence:

1. `PRODIGY_PARAMS_FD`
2. `argv[1]`
3. fail if neither is present

Startup payload type:

- packed `PRDPAR04` `ContainerParameters`, which names the container's own `application_name`, `own_roles`, `shard_group`, `shard_groups` and `own_services`
- runtimes must reject every other startup tag

Before processing live control frames, runtimes should seed local state from startup pairings and initial parameters.

Every wire `string`, including credential material such as `key_pem` and API `material`, must be valid UTF-8. Every SDK rejects invalid bytes as a malformed payload; none replaces or passes them through.

The Neuron also passes `PRODIGY_NEURON_LISTENER_FD`, the container's listening `AF_UNIX` stream socket. When it is unset or empty, the SDK has no listener and cannot re-attach. When it is set, it must name such a socket; otherwise hub construction fails. The descriptor belongs to the process, not to a hub: an SDK never closes it and closes only duplicates it made. Node cannot query socket options, so TypeScript checks less. The blocking `NeuronHub` checks only that the value is decimal and names an open socket, not its family, type or listening state. `AsyncNeuron` listens on it at construction, once per descriptor per process (a later `AsyncNeuron` on the same descriptor shares that server). `attach` claims the descriptor, so a constructor that throws or an `AsyncNeuron` never attached leaves it free; only one attached `AsyncNeuron` may be live at a time. An attached `AsyncNeuron` dropped before its last event cannot be detected and keeps the descriptor for the life of the process. Construction fails when that listen fails (a connected socket; Node then closes that descriptor itself) or when the socket has an address (a TCP socket, whose server then refuses every connection). It cannot reject a bound `AF_UNIX` socket that is not yet listening, which `listen` turns into a listener, and it does not check the socket type directly. In a `node:cluster` worker it listens through Node's undocumented `Server._listen2` so the listen stays local. A server a finished `AsyncNeuron` gave up stays registered for the life of the process, because Node can stop accepting only by closing the descriptor. See [Neuron Reconnect](#neuron-reconnect).

## Inbound Callback Mapping

These are the semantic callbacks every SDK should expose, even if the exact language names vary.

- `none`
  - callback: `endOfDynamicArgs`
  - note: the Neuron sends it empty; every SDK ignores any payload
- `stop`
  - callback: `beginShutdown`
  - note: set local shutdown state before or alongside callback delivery; any payload is ignored. `stop` ends serving: an owned blocking loop returns success once it has handled `stop`, without waiting for EOF, and a reactor reports its shutdown event as its last Neuron event and stops reading the stream. Neither re-attaches after `stop`. A caller driving single reads itself sees EOF and stream errors as its SDK reports them. This is a behaviour change for Go `Run`, Rust `run_forever`, Python `run_forever` and TypeScript `runForever`: earlier releases kept reading after `stop`, still dispatching frames and answering pings, and ended only at the end of the stream (Go `io.EOF`, Rust `Ok(())`, Python `EOFError`, TypeScript a thrown error). They now return at `stop`, as the native hub and the C `run_forever` always did; the reactors already ended at `stop`
- `advertisementPairing`
  - callback: `advertisementPairing`
- `subscriptionPairing`
  - callback: `subscriptionPairing`
  - note: both callbacks carry one pairing record: `activate`, `role`, `serviceShardGroup`, `peerShardGroup`, `port`, `secret`, `address` and `peerApplicationName`; a malformed body is rejected with no callback
- `resourceDelta`
  - callback: `resourceDelta`
  - note: only for a request with a new `delta_id`; a repeated request re-sends the latest answer instead, and an answer-phase frame is ignored
- `credentialsRefresh`
  - callback: `credentialsRefresh`
  - note: only when payload is non-empty
  - TLS note: apply `updatedTls` to the in-memory identity source for future handshakes before ACKing; leave existing connections on their current context
- `message`
  - callback: `messageFromProdigy`
  - note: payload stays opaque bytes
- `singleHolder` (topic 38, Neuron -> container only)
  - callback: `singleHolder(role, shardGroup, generation, isHolder)`, no-op by default
  - note: store the latest state per `(role, shardGroup)` before the callback and expose it through a `singleHolderState(role, shardGroup)` getter; reject a malformed 16-byte body with no callback and no state change
- `pairingHandover` (topic 45)
  - callback: `pairingHandover(retiring, replacement, deadlineMs)`, no-op by default; both pairings by secret
  - note: only a container that declared it hears it; reject a malformed 36-byte body with no callback
- `fleetClusters` (topic 46, Neuron -> container only)
  - callback: `fleetClusters(notice)`, no-op by default
  - note: only a container whose plan has a `fleet` section hears it. Store the notice before the callback and expose it through a `fleetClusters()` getter; reject a malformed body with no callback and no state change

No callback is required for:

- `ping`
- `pong`
- `runtimeReady`
- `healthy`
- `statistics`
- `datacenterUniqueTag`
- empty inbound `credentialsRefresh` ack frames
- typed inbound `credentialsRefresh` credential/resumption ACK frames

## Default Frame-Handler Semantics

The shared frame handler should behave like this:

- `ping`
  - return one empty outbound `ping` frame; any inbound payload is ignored
- `pong`
  - an 8-byte payload names what the Neuron accepts; with bit 0 set, return every `credentialFailing` report this connection has not carried; with bit 2 set, return the pairing handover declaration if the application made it and this connection has not carried it
  - any other payload is ignored
- `runtimeReady` and `healthy`
  - Neither triggers a callback or reply. The C handler rejects nonempty inbound payloads on either topic with `PRODIGY_RESULT_PROTOCOL`. The other five SDK handlers ignore both topics.
- `statistics`
  - no-op
- `resourceDelta`
  - request with the pending `delta_id`: return the latest answer, if any; no callback
  - request with a new `delta_id`: store it, clear the old answer, apply the target to the cached parameters if undeclared, then notify the callback
  - answer phases: no-op
- topic `11`
  - retired; reject
- `datacenterUniqueTag`
  - update cached `parameters.datacenter_unique_tag`
- `singleHolder`
  - decode strictly, record `{ known: true, generation, isHolder }` for the `(role, shardGroup)` (latest wins), then notify the callback
- empty inbound `credentialsRefresh`
  - treat as ack or no-op, not as a callback
- typed inbound `credentialsRefresh`
  - treat as a resumption ACK, not as a credentials-refresh callback
  - resumption entries must identify `wormholeName`, generation, success/failure, and must not carry secret material

Credential failure reports:

- `reportCredentialFailing(kind, name, generation, reason)` tells Prodigy that a delivered credential does not work. An application calls it on every refusal of the credential itself, never for a timeout or an outage
- the hub sends each `(kind, name, generation)` once per Neuron connection. It keeps the last 4 generations reported of each credential, so a loop that retries cannot repeat an older report, and at most 256 reports in all; past that a new one is refused. A reactor that queued the report logs that refusal and keeps running
- the first report on a connection sends an empty `ping`; the reports follow a `pong` that names the capability, and are never sent to a Neuron that does not
- a new Neuron connection replays that `ping` after `healthy` and `runtimeReady`
- a `credentialsRefresh` that delivers a reported generation clears its report, so it can be reported again. The C hub, which does not decode the delta, clears every report
- Prodigy answers, when it holds a usable generation the container has not reported, with an ordinary `credentialsRefresh`. Its generation may be lower than the failing one: apply what is delivered without comparing generations

Pairing handover (optional; [`INTERFACES.md`](./INTERFACES.md#pairing-handover) says what the application does):

- `declarePairingHandover()` tells Prodigy that this container handles handover notices. The hub latches it, asks with an empty `ping` if this connection has not asked yet, and sends the empty `pairingHandover` frame once per Neuron connection after a `pong` that names the capability. It never sends it to a Neuron that does not
- a new Neuron connection replays that `ping` after `healthy` and `runtimeReady`; one `ping` serves the declaration and the credential failure reports
- `confirmPairingHandover(retiring)` tells Prodigy that the container no longer uses that pairing. If this connection has not carried the declaration, nothing is sent and that is not an error: Prodigy revokes at the deadline. A zero secret is refused
- a reactor does not carry a confirmation over to another connection
- an application that never declares gets no notice: Prodigy activates the replacement, waits a fixed overlap, then revokes the old pairing

Fleet clusters and cousin progress ([`INTERFACES.md`](./INTERFACES.md#fleet-clusters) says what the application does):

- the latest `fleetClusters` notice outlives a lost connection; whether this connection has carried one does not
- `reportCousinProgress(progress)` tells Prodigy how far one stream to or from another cluster has got. If this connection has not carried a `fleetClusters`, nothing is sent and that is not an error. A zero tag, two equal tags or an unknown state is refused either way
- a reactor neither holds a report for another connection nor counts it against its bound for held frames
- `cousinProgress` goes only to the Neuron: one that arrives from it is a protocol error

Ack behavior is policy-driven:

- `resourceDelta`
  - an application that declared resize adoption answers with adopt, reject or defer and the request's `delta_id`; there is no automatic answer
  - an undeclared application sends nothing; the Neuron's own step completes the resize
- `credentialsRefresh`
  - application may explicitly send an empty `credentialsRefresh` ack
  - empty ACK marks non-resumption credential updates, including public/private `TlsIdentity` generations, as successfully applied by that container for master-brain freshness tracking
  - application may send a typed `CredentialApplyAck` to report `TlsIdentity` generation success or rejection
  - application must include typed resumption results when it applies TLS resumption snapshots or deltas, because resumption readiness is per wormhole and generation
  - or the SDK may auto-queue one if configured, but only after the `credentialsRefresh` callback has returned with the delta applied; an ACK never precedes the application's apply

## Required Outbound Operations

Every SDK should provide helpers for:

- `signalRuntimeReady`
  - Send an empty `runtimeReady` frame when the process can handle live pairings. Subscribers must signal before waiting for their first pairing. The Brain pairs no advertiser that has not sent it.
  - Every owned reactor exposes it next to its ready operation, sent once and latched for re-attach: C `prodigy_io_uring_neuron_runtime_ready`, C++ `NeuronHandle::runtimeReady`, Rust `runtime_ready()`, Go `NeuronHandle.RuntimeReady`, Python `runtime_ready()`, TypeScript `runtimeReady()`.
- `declareResizeAdoption(timeoutSeconds)`
  - Register the resize handler before the first `healthy` frame to declare `acknowledgesResize = 1` with that timeout.
- `signalReady`
  - When the application can serve requests, send `healthy` with the four-byte resize adoption declaration. Follow it with the latest answer to the pending resize, if any.
- `publishStatistic`
  - sends one metric pair inside `statistics`
- `publishStatistics`
  - sends many metric pairs inside `statistics`, split in order into frames of at most 1024 pairs: the Neuron closes the stream on a larger one
- `adoptResourceDelta`, `rejectResourceDelta`, `deferResourceDelta`
  - send a `resourceDelta` answer for the pending `delta_id` and keep it for re-sending
- `acknowledgeCredentialsRefresh`
  - sends an empty `credentialsRefresh` frame

If an SDK offers queueing helpers, queued responses should preserve caller order and should be encodable without rebuilding frame logic in user code.

## Neuron Reconnect

The Neuron reconnects to a live container through `PRODIGY_NEURON_LISTENER_FD` after it restarts or loses the control stream. The startup `neuron_fd` is one end of a socketpair and is never reused. Every SDK follows the native hub ([`../neuron.hub.h`](../neuron.hub.h)):

- `signalReady` and `signalRuntimeReady`, and their reactor equivalents, latch their state before sending, so a frame that could not be written is still replayed.
- Connection loss is EOF, or a reset, broken-pipe or not-connected error on a read or write. Without a listener, loss ends the owned loop with the same result it had before re-attach existed: C `PRODIGY_RESULT_EOF` or the I/O error, Rust `Ok(())` at a clean EOF or the error, Go `io.EOF` or the error, Python `EOFError` or the `OSError`, TypeScript a thrown error; a reactor reports its closed event at a clean EOF and an error otherwise. Loss after `stop` cannot reach an owned loop, which has already returned.
- A Neuron can send frames and close the stream right after them, and it does not send them again. A failed write is therefore not yet the end: the SDK handles every whole frame the stream still holds (a pairing, a credential, `stop`), drops the answers it can no longer send, and treats the end of the stream as the loss. TypeScript `AsyncNeuron` cannot: Node closes the socket at the failed write.
- Otherwise the SDK closes the old stream, discards buffered partial inbound bytes, accepts one connection on the listener and makes it the current stream. It then writes, in order, the ready frames if ready is latched (`healthy` with the resize adoption declaration, then the latest answer to the pending resize, if any) and an empty `runtimeReady` if runtime-ready is latched, and resumes reading.
- Outbound bytes not yet written to the lost stream are dropped; the replay above restores the Neuron's view of readiness and the pending resize answer.
- A reactor holds a frame the application or the hub produces while no stream is open only when a re-attach can follow: there is a listener and `stop` has not been handled. Otherwise the send fails as it did before re-attach existed. Held frames are bounded at 16 MiB (16777216 bytes) of encoded frames, not counting the replay: C `PRODIGY_HELD_FRAME_BYTES_MAX`, C++ `maxHeldFrameBytes`, Rust `MAX_HELD_FRAME_BYTES`, Python `MAX_HELD_FRAME_BYTES`, TypeScript `MAX_HELD_FRAME_BYTES`. A send that would pass the bound fails and nothing of it is held (C `PRODIGY_RESULT_IO` with `ENOBUFS`, C++ `Result::io`, Rust an `OutOfMemory` error, Python `OSError(ENOBUFS)`, TypeScript `ProtocolError`). On the new stream every SDK reactor writes the replay first, then the held frames in order, leaving out held `healthy` and `runtimeReady` frames and, when ready is latched, a held resize answer, since the replay carries the latest one. The native hub differs: it keeps such frames in its write buffer ahead of the replay and sends a held `healthy` and a held resize answer as well as the replay's. The SDKs write the replay first because the Neuron reads the resize adoption declaration from `healthy` and only then asks a pending resize again on the new connection ([`../neuron/neuron.h`](../neuron/neuron.h) `containerHandler`, `ContainerTopic::healthy` and `ContainerTopic::resourceDelta`): the declaration arrives before any answer, and the only answer is the latest one. The blocking hubs, and the Go reactor, which sends through its hub, hold nothing: a frame sent while no stream is open is never delivered (the Go hub drops it without an error; the others report the write error).
- Blocking SDKs also expose an explicit re-attach operation for callers that drive single reads themselves: C `prodigy_neuron_hub_reattach`, Rust `NeuronHub::reattach`, Go `NeuronHub.Reattach`, Python `NeuronHub.reattach`, Rattle `NeuronHub::reattach`. C++ has no blocking loop: its io_uring reactor accepts and reports `NeuronEvent::reattached`, and `AttachedNeuron::reattach()` is the blocking form. Node has no blocking accept: TypeScript `AsyncNeuron` re-attaches itself, and a caller driving `runOnce` accepts on its own and passes the stream to `adoptNeuronFD`.
- The new Neuron replays the current pairings as live frames. An activate for a pairing the application already holds, with the same secret, address and port, needs no new connection.
- The address is part of a pairing's identity. When the Brain re-attests a container's address it sends a revoke for the old address, then an activate for the new one, under the same secret. A pairing table must therefore ignore a revoke whose address differs from the entry it holds for that secret; the C++, Rust and Rattle `PairingBook` do this, and return no action for an activate identical to the held entry.

## Transport Model

The transport-neutral SDK contract is intentionally scheduler-agnostic:

- borrowed transport is a first-class path
- the SDK should expose an incremental decoder and a frame handler
- owned blocking or reactor helpers are convenience layers, not the protocol boundary

The control contract should not require:

- Bitsery
- C++ object layout knowledge
- runtime-private headers
- a specific reactor, scheduler, or async framework

## Networking Rules

- Prodigy-managed container-to-container traffic stays IPv6-only.
- The SDK should not add a parallel control-plane protocol.
- The control stream is one shared framed byte stream for all current control topics.

## Supporting Documents

- [`AEGIS.md`](./AEGIS.md)
- [`INTERFACES.md`](./INTERFACES.md)
- [`WIRE.md`](./WIRE.md)
- [`README.md`](./README.md)
