# Prodigy Wire

Document version: `6`

Wire series: `WIRE_V3`

This document defines the packed wire format native C, C++, Rust, Go, Python, and TypeScript runtimes should target.

For the canonical SDK contract surface, including callback semantics, pairing rules, and Aegis session rules, see [`INTERFACES.md`](./INTERFACES.md).

## Status

Current authoritative emitters and readers live in:

- [`../wire.h`](../wire.h)
- [`../neuron/containers.h`](../neuron/containers.h)

If this file conflicts with an older SDK or an older fixture, the current writers above win.

## Encoding Rules

All scalar fields are little-endian.

- `u8`: 1 byte
- `u16`: 2 bytes
- `u32`: 4 bytes
- `u64`: 8 bytes
- `i32`: 4 bytes two's-complement
- `i64`: 8 bytes two's-complement
- `u128`: 16 bytes little-endian
- `bool`: encoded as `u8`, where `0` is false and `1` is true
- `bytes`: `u32 length` followed by `length` raw bytes
- `string`: `bytes` holding valid UTF-8; every SDK decoder rejects invalid UTF-8 as a malformed payload
- `array<T>`: `u32 count` followed by `count` encoded elements
- `map<string,string>`: `u32 count` followed by repeated `string key, string value`
- `name`: `u8 length` (1-96) followed by that many bytes of `[A-Za-z0-9_.-]`, the first not a digit; an application name

The wire format never uses host alignment, native `bool`, native `int`, or compiler padding as protocol semantics.

Decoder limits (identical in every SDK, exported as `MaxMessageFrameBytes` /
`MaxWireCollectionElements` or the language's naming equivalent):

- a control frame, and a bootstrap blob read from `PRODIGY_PARAMS_FD`, may be at most 256 MiB
  (`256 * 1024 * 1024` bytes, the neuron's own control-frame ceiling)
- every `array<T>` and `map<string,string>` count may be at most 16384 (`16 * 1024`)
- a count is also rejected when the bytes remaining in the blob cannot hold that many minimally
  encoded elements (for example 4 bytes per `string`, 8 per `u64`, 17 per IP address)
- both checks run before any allocation for the collection

## Startup Objects

### `ContainerParameters`

Magic: `PRDPAR04`

Public SDKs accept only `PRDPAR04`. The native full serializer uses `PRDPBF04`.
Both forms include the signed background child descriptor before the Neuron
descriptor. Readers reject every other tag. Build each launcher and its
consumers from the same wire definitions; C consumers use ABI 14.

`low_cpu` and `high_cpu` are the cores a dedicated-CPU container launched on, or -1 for a shared-CPU container. The Neuron may move a dedicated container's cores while it runs: a defrag shifts them, and an in-place step extends them. The Neuron moves each pinned thread to the same index in the new range. A container that pins a thread later reads its current cores from the kernel at that moment, never from these launch values. It does this with a short-lived thread that asks for every CPU and reads back the affinity the kernel grants, which is the container's cpuset. It then pins, reads the range again, and pins again if the range changed. Prodigy's C++ hub exposes this as `NeuronHub::currentCPURange` and `NeuronHub::pinThisThreadToCPUIndex` (`prodigy/container.cpu.range.h`). The SDKs expose the same pair on Linux: C `prodigy_container_current_cpu_range` and `prodigy_pin_this_thread_to_container_cpu_index`; C++ `ProdigySDK::NeuronHub::currentCPURange` and `pinThisThreadToCPUIndex`; Rust `container_current_cpu_range` and `pin_this_thread_to_container_cpu_index`; Go `CurrentContainerCPURange` and `PinThisThreadToContainerCPUIndex` (after `runtime.LockOSThread`); Python `current_container_cpu_range` and `pin_this_thread_to_container_cpu_index`. Node.js has no thread-affinity interface, so the TypeScript SDK offers neither.

Field order:

1. `uuid: u128`
2. `memory_mb: u32`
3. `storage_mb: u32`
4. `logical_cores: u16`
5. `isolated_child_cgroups: u8 count` (at most 64), then `count × i32` (each at least 3)
6. `background_child_cgroup: i32`, the background child's cgroup FD, `-1` when there is none, otherwise at least 3
7. `neuron_fd: i32`
8. `low_cpu: i32`
9. `high_cpu: i32`
10. `application_name: name`, this container's own application
11. `own_roles: u8`, bit `r` set when this member holds role `r` (1-5); bits 0, 6 and 7 must be 0.
    The sharding bit (5) means the plan is sharded.
12. `shard_group: u32`, this member's group, `0xFFFFFFFF` (`NoShardGroup`) when stateless
13. `shard_groups: u32`, the plan's group count, `0` when stateless
14. `own_services: array<{ role: u8 (1-5), shard_group: u32, port: u16 }>`, what this member advertises
15. `subscription_pairings: array<pairing tail>`
16. `advertisement_pairings: array<pairing tail>`
17. `private6: { address: u128, is_ipv6: bool, cidr: u8 }`
18. `just_crashed: bool`
19. `datacenter_unique_tag: u8`
20. `flags: array<u64>` (index 2 is the initial-store disposition)
21. `has_credential_bundle: bool`
22. `credential_bundle` if present
23. `deployment_id: u64`, the container's own deployment identity: nonzero, and stable for the container's whole life. Prodigy's C++ hub (`ContainerParameters::deploymentID`) and the Rust SDK (`deployment_id`) expose it; the C, C++, Go, Python and TypeScript SDKs read past it
24. `task_attempt_number: u32`

No byte may follow `task_attempt_number`.

Bootstrap loading precedence:

1. `PRODIGY_PARAMS_FD`
2. `argv[1]`
3. fail if neither is present

Bootstrap pairing rules:

- a startup pairing is the pairing body (see `advertisementPairing` and `subscriptionPairing`)
  from `role` onward: `role`, `reserved`, `service_shard_group`, `peer_shard_group`, `port`,
  `secret`, `address`, `peer_application_name`, so 45 + n bytes
- it carries no `version` and no `activate`; startup pairings imply `activate = true`
- it is validated exactly like a live pairing body

Current writer boundary:

- The compact startup path is serialized as `PRDPAR04`.
- The current [runtime startup writer](../neuron/containers.h) uses the full Bitsery serializer, prefixed with `PRDPBF04`, when wormholes, whiteholes, or full stateful topology are present. The public SDK `PRDPAR04` readers reject that payload. The [HTTP evaluation example](../../examples/hello-prodigy/README.md) uses the existing native runtime hub for this path; these formats must not be treated as interchangeable.
- In `PRDPBF04` each pairing element is exactly the startup pairing above (45 + n bytes, `reserved` = 0, then n name bytes); the native reader rejects a nonzero `reserved` byte and a name length of 0 or above 96.
- Both forms carry at most 16384 own services and 16384 pairings in each direction. The Neuron refuses a pairing activation that would give a container more, and reports the refusal to the Brain, so a container's startup parameters can always be written.

Compatibility note:

- some historical SDKs and historical fixtures carried `public6`, `requires_public4`, and `requires_public6` between `private6` and `just_crashed`
- current `ProdigyWire::serializeContainerParameters(...)` writers do not emit those fields
- those fields are not part of the latest wire contract

### `CredentialBundle`

Magic: `PRDBUN01`

Readers must reject any credential bundle whose magic is not `PRDBUN01`.

Field order:

1. `tls_identities: array<TlsIdentity>`
2. `api_credentials: array<ApiCredential>`
3. `bundle_generation: u64`
4. `tls_resumption_snapshots: array<TlsResumptionSnapshot>`

### `CredentialDelta`

Magic: `PRDDEL01`

Readers must reject any credential delta whose magic is not `PRDDEL01`.

Field order:

1. `bundle_generation: u64`
2. `updated_tls: array<TlsIdentity>`
3. `removed_tls_names: array<string>`
4. `updated_api: array<ApiCredential>`
5. `removed_api_names: array<string>`
6. `reason: string`
7. `updated_resumption_snapshots: array<TlsResumptionSnapshot>`
8. `removed_resumption_wormhole_names: array<string>`

### `TlsResumptionSnapshot`

Field order:

1. `generation: u64`
2. `wormhole_name: string`
3. `key_ring: array<TlsResumptionKeyEpoch>`

The delivered snapshot is keyed by `wormhole_name` and only carries the key epochs for that declared wormhole. Application IDs, deployment IDs, ports, SNI/ALPN declarations, and policy metadata are not part of the SDK delivery contract. Key material is secret and must not be logged.

### `TlsResumptionApplyResult`

Field order:

1. `wormhole_name: string`
2. `generation: u64`
3. `success: bool`
4. `failure_reason: string`

This ACK result must never include ticket values, key IDs, master secrets, TLS private keys, API credential material, or other secret material.

### `CredentialApplyAck`

Magic: `PRDCAC01`

Container-to-neuron credential-refresh ACKs should carry this payload when the application wants to report TLS identity apply success or rejection, optionally alongside resumption results.

Field order:

1. `tls_results: array<TlsIdentityApplyResult>`
2. `resumption_results: array<TlsResumptionApplyResult>`

### `TlsIdentityApplyResult`

Field order:

1. `identity_name: string`
2. `generation: u64`
3. `success: bool`
4. `failure_reason: string`

## Control Socket Frame

The neuron `<->` container control stream keeps one shared outer frame:

1. `size: u32`
2. `topic: u16`
3. `padding: u8`
4. `header_size: u8`
5. `payload: bytes`
6. `tail_padding: padding bytes`

Header rules:

- `header_size` is always `8`
- `size` includes header, payload, and tail padding
- `padding` is the number of tail bytes after the payload
- `size` must be a multiple of 16
- payload bytes are packed with no internal alignment gaps
- writers should zero-fill tail padding bytes

Parser requirements:

1. Wait until at least 8 bytes are buffered.
2. Read `size` and `header_size`.
3. Reject the frame if:
   - `header_size != 8`
   - `size < 8`
   - `size > 256 MiB`
   - `size % 16 != 0`
4. Wait until `size` bytes are buffered.
5. Read `topic` and `padding`.
6. Reject the frame if:
   - `topic` is not a defined control topic
   - `padding > size - 8`
7. Payload length is `size - 8 - padding`.
8. Parse exactly that payload region and ignore the tail padding bytes after validation.

Builder requirements:

1. Compute `base_size = 8 + payload_size`.
2. Compute `padding = (16 - (base_size % 16)) % 16`.
3. Emit `size = base_size + padding`.
4. Emit `topic`, `padding`, and `header_size = 8`.
5. Emit payload bytes.
6. Emit `padding` zero bytes.

## Topics

### Neuron -> Container

#### `none`

Payload: empty

#### `ping`

Payload: empty

#### `pong`

The answer to a container's `ping`. Payload: empty from an older Neuron, otherwise `capabilities: u64`. Bit 0 says the Neuron accepts `credentialFailing`, bit 1 `applicationMetrics`, bit 2 `pairingHandover` and bit 3 `clientHandover`; readers ignore unknown bits.

#### `stop`

Payload: empty

`stop` is the only shutdown signal; no application opts in to draining. In a
planned stop of a stateless container whose public ports other copies serve
too, Neuron sends `stop` only after every router has stopped admitting new
flows to it, so the application can finish its existing connections and exit.
An application that wants more time for that takes part in
[`clientHandover`](#clienthandover), which then comes before `stop`. A
stateless container that has not exited 15 seconds
after `stop` (or sooner, if its `sTilKillable` is shorter) is killed with
every process in its cgroup. Stateful and task containers are killed when
their own `sTilKillable` expires: Mothership accepts 1 to 120000 seconds.
Topic `36`, which carried a retired single-application
graceful-drain capability and receipt, is reserved; both directions reject it.

#### `resourceDelta`

The same payload in both directions: the Neuron's request (phase `0`) and the container's answers (phases `1` to `3`).

Payload:

1. `version: u8` (currently `2`)
2. `phase: u8`: `0` request (Neuron -> container); `1` adopted, `2` rejected, `3` deferred (container -> Neuron)
3. `delta_id: u64`: assigned by the Brain, non-zero, monotonic per container; every answer echoes it
4. `cpu_mode: u8`: `0` dedicated, `1` shared
5. `logical_cores: u16`: dedicated: whole cores; shared: the core hint only
6. `cpu_millis: u32`: shared: the real grant; dedicated: cores * 1000
7. `memory_mb: u32`
8. `storage_mb: u32`
9. `low_cpu: u16`, `high_cpu: u16`: dedicated: the inclusive CPU range of the grant; shared: `0`, `0`
10. `is_downscale: bool`
11. `grace_seconds: u32`
12. `reason_code: u8`: `0` unspecified, `1` relaunchRequired (only a relaunch at the new size can do this), `2` belowAllocated (the target is below what the store has allocated); non-zero only on rejected and deferred
13. `reason_length: u16`, then that many reason bytes (at most 256; rejected and deferred only)

Packed payload length: 37 bytes plus the reason bytes. A request and an adopted answer carry no reason.

A request carries the target for every dimension (an unchanged dimension carries its current value). An adopted answer carries what the container now uses and may be sent more than once as adoption progresses; the latest wins. Rejected and deferred carry the request's values with a reason code and reason. Every answer echoes the request's `cpu_mode`, `low_cpu`, `high_cpu`, `is_downscale` and `grace_seconds`. Deferred means the grant is fine and an adopted answer will follow with the same `delta_id`.

#### `advertisementPairing` and `subscriptionPairing`

Topics `4` (`advertisementPairing`) and `5` (`subscriptionPairing`) carry one payload type; the
direction supplies the meaning. The reference encoder and decoder is
[`../pairing.wire.h`](../pairing.wire.h); the role enum is
[`cpp/prodigy_service_role.h`](./cpp/prodigy_service_role.h).

Payload:

1. `version: u8`, always `2`
2. `activate: u8`, `0` revoke, `1` add or refresh
3. `role: u8`, the paired service's role: `clients = 1`, `siblings = 2`, `cousins = 3`,
   `seeding = 4`, `sharding = 5`
4. `reserved: u8`, always `0`
5. `service_shard_group: u32`, the paired service's group: the advertiser's group, or
   `0xFFFFFFFF` (`NoShardGroup`) for a stateless advertiser
6. `peer_shard_group: u32`, the peer member's own group, or `NoShardGroup` if the peer is stateless
7. `port: u16`, the advertiser's port (in the advertiser's own frame, its own port)
8. `secret: u128`
9. `address: u128`, the peer container's address
10. `peer_application_name: name`

Packed payload length: 47 + n bytes, at most 143

Meaning in each direction:

- In a subscriber's frame (topic 5) the peer is the advertiser: its application, the role it
  advertises, and its group.
- In an advertiser's frame (topic 4) the peer is the subscriber's application. `role` and
  `service_shard_group` say which of the container's own services the pairing is for;
  `peer_shard_group` is the subscriber's own group.

Decode is strict. A reader rejects the whole frame, with no event, when:

- the payload is shorter than 48 bytes, or any byte follows the name
- `version != 2`
- `activate > 1`
- `role` is `0` or above `5`
- `reserved != 0`
- the name length is `0` or above `96`, a name byte is outside `[A-Za-z0-9_.-]`, or the name starts with a digit

Version 2 removes the internal service number. The [Aegis pairing hash](./AEGIS.md#pairing-hash) uses only the 16-byte secret.

Fixtures:

- `payload.subscription_pairing.activate.bin` (56 bytes): `activate = 1`, `clients`,
  `service_shard_group = 2`, `peer_shard_group = 2`, port `3210`, peer `"Inventory"`
- `payload.advertisement_pairing.activate.bin` (54 bytes): `activate = 1`, `clients`,
  `service_shard_group = 2`, `peer_shard_group = NoShardGroup`, port `3210`, peer `"Gateway"`
- both: `secret` bytes `0x00..0x0f`, `address` bytes `0x20..0x2f`

#### `datacenterUniqueTag`

Payload:

1. `datacenter_unique_tag: u8`

Packed payload length: 1 byte

#### `message`

Payload: raw remaining frame payload

This stays opaque to the SDK layer.

#### `credentialsRefresh`

Payload: raw `CredentialDelta` blob encoded with `PRDDEL01`

No extra length prefix is needed inside the frame because frame size already bounds the payload.

#### `statefulMemberRetired`

Topic value: `37`. Topics `30` through `36` are Prodigy-internal; SDK frame parsing must keep rejecting them.

Payload:

1. `version: u8`, always `2` (version `1` is rejected)
2. `sequence: u64`
3. `container_uuid: u128` (the retired member)
4. `address: u128`
5. `shard_group: u32`
6. `replacement_container_uuid: u128` (zero when nothing replaced the member)
7. `replacement_address: u128`

Packed payload length: exactly 77 bytes

#### `singleHolder` (topic 38)

Direction: Neuron -> container only. A container never sends it.

This member's status for its shard group's single-holder service (a stateful deployment whose `stateful.writerMode` is not `allMasters`), named by role and shard group. The core encoder and decoder live in [`../single.holder.wire.h`](../single.holder.wire.h); Brain relays the same body through the member's Neuron unchanged.

Payload, little-endian, packed:

1. `version: u8`, always `2` (version `1` is rejected)
2. `role: u8`, `1`-`5`
3. `is_holder: u8`, `1` when this member holds the role, `0` when it does not
4. `reserved: u8`, always `0`
5. `shard_group: u32`
6. `generation: u64`, the holder generation of that service, never `0`

Packed payload length: exactly 16 bytes

Decode is strict. A reader rejects the whole frame, with no event and no state change, when:

- the payload is not exactly 16 bytes
- `version != 2`
- `role` is `0` or above `5`
- `is_holder` is not `0` or `1`
- `reserved != 0`
- `generation == 0`

A later notice for the same `(role, shard_group)` replaces the earlier one. Readers store the latest notice as delivered and do not enforce generation order themselves; Prodigy never sends a member a lower generation for a service.

Fixtures: `payload.single_holder.holder.bin` and `frame.single_holder.holder.bin` (`clients`, shard group `2`, generation `7`, holder).

### Container -> Neuron

#### `ping`

Payload: empty

#### `runtimeReady`

Send topic 14 with an empty payload (0 bytes) when the container can handle live pairings, before waiting for a dependency.

#### `healthy`

Send topic 6 when the application can serve requests. Its four-byte `ResizeAdoptionDeclaration` contains these fields in order.

1. `version: u8` (currently `1`)
2. `acknowledges_resize: bool`
3. `adoption_timeout_seconds: u16` (little-endian), 1 through 600 when `acknowledges_resize` is true (default 30). Otherwise the SDK writes 30 and the Neuron ignores it.

Every `healthy` frame carries the declaration, including on reconnect. Immediately after `healthy`, the SDK re-sends its latest `resourceDelta` answer for the pending `delta_id`, if it has one.

#### `resourceDelta` (answers)

See `resourceDelta` above: adopted, rejected and deferred share the request's payload and topic. Topic `11`, which carried the retired one-byte resource delta ack, is reserved and rejected in both directions.

#### `statistics`

Payload: repeated packed pairs until payload end:

1. `metric_key: u64`
2. `metric_value: u64`

Payload length must be a multiple of 16 bytes.

One frame carries at most 1024 pairs. The Neuron closes the stream on a larger one. Every SDK's publish and queue calls split more pairs into several frames, in order; the functions that build a single frame do not.

A metric key is the 64-bit FNV-1a hash of the metric's name with the offset basis `1469598103934665603`, which is one digit shorter than the usual one; `runtime.users.connected` has the key `0x0634e4ece47afe6e`. An application chooses its own names, and a plan's scalers read them. Prodigy itself reads two that an application may report if it wants the effect. Report them at least every 10 seconds, zero included: a copy that has been silent for about 35 seconds counts as unknown.

- `runtime.users.connected`: the people connected to this container. With a plan that says how many one copy may hold, they decide the number of copies (see [Scaling on connected people](../docs/reference/configuration.md#scaling-on-connected-people)).
- `runtime.ingress.load.udp.<port>` and `runtime.ingress.load.tcp.<port>`, one for each container port of a wormhole, with the port in decimal: how full this container is for that port, in thousandths of its own limit. Copies that are emptier than the others behind the same public port then get more of its new connections. A container that never reports it keeps an equal share. Prodigy keeps no history of it (see [Shares of new connections](../docs/reference/configuration.md#shares-of-new-connections)).

#### `credentialsRefresh`

Payload: empty, or raw `CredentialApplyAck` encoded with `PRDCAC01` (a resumption-only acknowledgement carries no TLS identity results)

Empty payload is accepted only as a success ACK for a non-resumption credential refresh. `CredentialApplyAck` reports TLS identity apply success or rejection. A typed resumption result is required when acknowledging TLS resumption snapshots or deltas, because resumption readiness depends on `wormhole_name`, generation, and success/failure.

#### `statefulMemberRetired`

Acknowledgement of a `statefulMemberRetired` notice.

Payload:

1. `version: u8`, always `1` (the acknowledgement keeps version `1` while the notice is version `2`)
2. `sequence: u64` (copied from the notice)
3. `container_uuid: u128` (the retired member's UUID, copied from the notice)

Packed payload length: 25 bytes

#### `credentialFailing`

Topic value: `42`. The container reports that a credential it was delivered does not work.

Payload, packed:

1. `version: u8`, always `1`
2. `kind: u8`: `1` API credential, `2` TLS identity, `3` TLS resumption snapshot
3. `generation: u64` (the delivered credential's, never `0`)
4. `name_length: u16`, 1 through 256
5. `name` (the API credential's or TLS identity's name, or the snapshot's wormhole name)
6. `reason_length: u16`, 0 through 128
7. `reason` (short text, never credential material)

An older Neuron closes the stream on this topic. Send it only after a `pong` on the same connection carried 8 bytes with bit 0 set.

Fixtures: `payload.credential_failing.api.bin`, `frame.credential_failing.api.bin` and `frame.pong.capabilities.bin`.

#### `applicationMetrics`

Topic value: `43`. Numbers an application reports about itself, for the operator apps. Only the C++ SDK and Prodigy's own hub send it so far.

The container offers metrics with an empty payload, once per Neuron connection, and only after a `pong` on that connection carried 8 bytes with bit 1 set. An older Neuron closes the stream on this topic.

The Neuron asks with `request_id: u64`, never `0`, and only while an operator is looking. A new request replaces an unanswered one.

The container answers within about ten seconds. Payload, packed:

1. `request_id: u64`, copied from the request
2. `version: u8`, always `1`
3. `metric_count: u16`, at most 128
4. per metric: `group_length: u8`, `group`, `name_length: u8` (at least 1), `name`, `unit: u8`, `value: f64`, `step_seconds: u32`, `history_count: u16` (at most 366), then `history_count` values of `f64`

Text is at most 64 bytes of UTF-8 without control characters. `unit` is `0` count, `1` percent, `2` bytes, `3` milliseconds, `4` per second or `5` dollars. Every `f64` is a finite little-endian IEEE 754 value. `history` is oldest first, one value every `step_seconds`, and ends before `value`; `step_seconds` is `0` exactly when it is empty. The payload after `request_id` is at most 64 KiB. The Neuron closes the stream on a malformed answer.

#### `panel`

Topic value: `44`. One read of a page that the application adds to the operator apps. Prodigy sends it only to a container whose deployment plan declares `panels`, and only while an operator has a panel open. Only the C++ SDK and Prodigy's own hub answer it so far; an application on another SDK must not declare a panel.

The Neuron asks. Payload, packed:

1. `request_id: u64`, never `0`
2. `offset: u64`, where the part to send starts
3. `target`, the remaining 1 to 4096 bytes: an absolute path and an optional query, printable ASCII without spaces

Several requests may be open at once. The container answers each within about ten seconds, in any order. Payload, packed:

1. `request_id: u64`, copied from the request
2. `status: u16`, as in HTTP (`200`, `404`, ...), 100 to 599
3. `total_bytes: u64`, the size of the whole
4. the bytes from `offset`, at most 512 KiB; the panel reads the rest by offset

`offset` plus the bytes never exceeds `total_bytes`. The Neuron closes the stream on a malformed answer and drops one that nobody asked for.

#### `pairingHandover`

Topic value: `45`. Prodigy moves a subscriber from one advertiser to another without a gap. Taking part is optional.

The container declares that it handles the notice with an empty payload, once per Neuron connection, and only after a `pong` on that connection carried 8 bytes with bit 2 set. An older Neuron closes the stream on this topic.

The Neuron sends the notice only to a container that declared, and always after the replacement's activate. Payload, packed, exactly 36 bytes:

1. `retiring: u128`, the secret of the subscription pairing that Prodigy will revoke
2. `replacement: u128`, the secret of the subscription pairing that takes its place
3. `deadline_ms: u32`, 1 through 600000: Prodigy revokes the retiring pairing this long after the notice even without a confirmation

Decode is strict. A reader rejects the whole frame, with no event, when the payload is not exactly 36 bytes, a secret is zero, both secrets are the same, or `deadline_ms` is `0` or above `600000`.

The container confirms that it no longer uses the retiring pairing. Payload, exactly 16 bytes:

1. `retiring: u128`, copied from the notice

Fixtures: `frame.pairing_handover.declare.bin`, `payload.pairing_handover.notice.bin`, `frame.pairing_handover.notice.bin`, `payload.pairing_handover.confirm.bin`, `frame.pairing_handover.confirm.bin` and `frame.pong.capabilities_handover.bin`.

#### `fleetClusters`

Topic value: `46`. Neuron -> container only. The clusters of the container's fleet, whole each time. A container whose plan has a `fleet` section gets it on every Neuron connection and again whenever it changes.

Payload, packed, exactly 44 + 4n bytes:

1. `version: u8`, always `1`
2. `local_tag: u8`, the datacenter tag of the container's own cluster
3. `history_percent: u8`, 1 through 100: the most of a store's storage that writes waiting for another cluster may hold
4. `count: u8`, n
5. `roster_generation: u64`, never `0`
6. `retired_tags`: 32 bytes, one bit for each tag whose cluster left the fleet for good; tag `t` is bit `t % 8`, counted from the lowest, of byte `t / 8`
7. n clusters, ascending by tag, 4 bytes each:
   - `tag: u8`
   - `state: u8`: `1` joining, `2` serving, `3` draining
   - `reachable: u8`, `0` or `1`: whether the container's own cluster can reach it now
   - `replicates: u8`, `0` or `1`: whether this store exchanges writes with its cousins there

The container's own cluster is in the list and never replicates. Once that cluster was removed from the fleet, one last notice says so: `local_tag` is retired and missing from the list, and no cluster replicates.

Decode is strict. A reader rejects the whole frame, with no event and no state change, when:

- the payload is not exactly 44 + 4n bytes, or `version` is not `1`
- `local_tag`, `history_percent` or `roster_generation` is `0`, or `history_percent` is above `100`
- tag `0` is retired or listed, tags are not strictly ascending, or a listed tag is retired
- a `state` is outside `1`-`3`, or `reachable` or `replicates` is above `1`
- the own cluster replicates, or is missing without being retired
- the own cluster is retired and any cluster replicates

Fixtures: `payload.fleet_clusters.three.bin`, `frame.fleet_clusters.three.bin`, `payload.fleet_clusters.removed.bin` and `frame.fleet_clusters.removed.bin`.

#### `cousinProgress`

Topic value: `47`. Container -> Neuron only. How far one stream of writes between this container's shard group and its cousins in another cluster has got. Send it only on a connection that has carried a `fleetClusters`. An older Neuron never sends that notice and closes the stream on this topic.

Payload, packed, exactly 20 bytes:

1. `version: u8`, always `1`
2. `from_tag: u8`, the cluster that the writes come from
3. `to_tag: u8`, the cluster that they go to; one of the two is the container's own
4. `state: u8`: `1` waiting (no cousin of that cluster is connected), `2` copying (taking or giving a full copy), `3` streaming (following writes), `4` behind (past its history, so the cousin must take a fresh copy)
5. `bytes_behind: u64`, what the other side has not confirmed; only the sending side knows it, a receiver writes `0`
6. `oldest_waiting_ms: u64`, how long the oldest of those writes has waited; the same

Both tags are nonzero and different. The container reports each stream at most once a second while it changes, and every 30 seconds while it does not.

Fixtures: `payload.cousin_progress.sending.bin` and `frame.cousin_progress.sending.bin`.

#### `clientHandover`

Topic value: `48`. Before a planned stop, a copy moves its clients to the other copies a few at a time, instead of losing all of them at the stop. Taking part is optional; a container that does not declare it gets `stop` as described above. Only Prodigy's own C++ hub (`prodigy/neuron.hub.h`) offers it so far.

The container declares that it takes part with an empty payload, once per Neuron connection, and only after a `pong` on that connection carried 8 bytes with bit 3 set. An older Neuron closes the stream on this topic.

The Neuron sends the request only to a container that declared, and only once every router has stopped sending new flows to it. Payload, packed, exactly 8 bytes:

1. `per_second: u32`, about how many clients to move each second, at most 2000
2. `remaining_ms: u32`, the time that is left, at most 600000

The container then closes connections that are idle, about `per_second` of them a second, so that these clients connect again and reach another copy. It serves the others as before. The request comes again, with the time that is left, when the pace changes and on every new connection after the declaration. With `remaining_ms` `0` the container stays after all: it closes no more connections and gets new ones again.

The container reports how many clients are left, about once a second. Payload, exactly 4 bytes:

1. `remaining: u32`

`stop` follows after a report of `0`, or when the time has passed. The clients that are left then get the same bounded time as in any other stop.

## Validation Requirements

These checks should be enforced even in high-performance implementations.

- bootstrap decode must consume the full input blob
- credential decode must consume the full input blob
- control frame decode must reject invalid `topic`, `header_size`, `padding`, or `size`
- frames above 256 MiB and collection counts above 16384 (or above what the remaining bytes can
  encode) must be rejected before buffering or allocating
- `datacenterUniqueTag` payload length must be exactly 1 byte
- `advertisementPairing` and `subscriptionPairing` payloads must be exactly 47 + n bytes with
  `version == 2`, `activate` of `0` or `1`, a `role` of `1`-`5`, `reserved == 0`, and a name of
  1-96 bytes of `[A-Za-z0-9_.-]`, the first not a digit; startup pairing tails follow the same rules
- `ContainerParameters` must start with `PRDPAR04`, carry at most 64 isolated child cgroup FDs of at
  least 3, a `background_child_cgroup` of `-1` or at least 3, a valid `application_name`, `own_roles` with bits 0, 6 and 7 clear, own service roles of
  `1`-`5`, and end exactly after `task_attempt_number`
- `singleHolder` payload length must be exactly 16 bytes, with `version == 2`, a `role` of `1`-`5`, `is_holder` of `0` or `1`, `reserved == 0`, and a nonzero `generation`
- `resourceDelta` payloads must have `version == 2`, a phase of at most `3`, a non-zero `delta_id`, a `cpu_mode` of `0` or `1`, a `reason_code` of at most `2`, at most 256 reason bytes, no reason code or reason outside rejected and deferred, `low_cpu == high_cpu == 0` when shared and `low_cpu <= high_cpu` when dedicated, and no trailing bytes
- Outbound `runtimeReady` payloads must be empty
- Outbound `healthy` payloads must be exactly 4 bytes with `version == 1`, `acknowledges_resize` of `0` or `1`, and a timeout of `1` through `600` when it is `1`
- topic `11` is rejected
- `statefulMemberRetired` notices must be exactly 77 bytes with `version == 2`, `sequence` neither `0`
  nor `2^64 - 1`, non-zero `container_uuid`, `replacement_container_uuid != container_uuid`, and a zero
  `replacement_address` whenever `replacement_container_uuid` is zero; any other notice is a
  protocol error
- `statefulMemberRetired` acknowledgements are exactly 25 bytes; builders reject a `sequence` of `0`
  or `2^64 - 1` and a zero `container_uuid`
- `credentialFailing` payloads must be exactly 14 + name + reason bytes with `version == 1`, a `kind` of
  `1`-`3`, a non-zero `generation`, a name of 1-256 bytes and a reason of at most 128 bytes
- `pairingHandover` notices must be exactly 36 bytes with two different non-zero secrets and a `deadline_ms`
  of `1`-`600000`; confirmations are exactly 16 bytes, and builders reject a zero secret
- `fleetClusters` notices must be exactly 44 + 4n bytes and follow every rule listed under
  [`fleetClusters`](#fleetclusters)
- `cousinProgress` payloads are exactly 20 bytes; builders reject a zero tag, two equal tags and a `state`
  outside `1`-`4`
- `clientHandover` requests must be exactly 8 bytes; a container sends either nothing or exactly 4 bytes
- `statistics` payload length must be a multiple of 16 bytes
- `credentialsRefresh` payload is either:
  - from neuron to container: a full `PRDDEL01` blob
  - from container to neuron: empty success ACK or `PRDCAC01` credential apply ACK

## Performance Notes

The wire format is designed so high-performance SDKs can stay simple:

- fixed 8-byte outer header
- 16-byte frame alignment
- packed payloads with no C++ layout dependencies
- count-prefixed collections for single-pass decode
- no alternate control-plane serialization

Recommended implementation tactics:

- parse directly from a reusable byte buffer
- expose builder helpers for common outbound frames instead of rebuilding them by hand in every example
- avoid per-field heap allocation where the language provides slices, views, or borrowed strings
- keep a borrowed-transport integration path available even if the SDK also offers owned convenience loops

## Compatibility Notes

Compatibility behavior may exist in older SDKs, but it is not part of the latest wire contract:

- historical startup readers may have accepted `public6`, `requires_public4`, and `requires_public6`
- older out-of-tree integrations may still use `public6` startup paths
- new SDKs should target the current packed startup shape and reject removed bootstrap/control payload variants

## Supporting Documents

- [`INTERFACES.md`](./INTERFACES.md): semantic contract, lifecycle rules, and Aegis session rules
- [`CONTRACT.md`](./CONTRACT.md): callback mapping and handler behavior summary
- [`VERSIONING.md`](./VERSIONING.md): bump rules for wire bytes and fixture corpus changes
