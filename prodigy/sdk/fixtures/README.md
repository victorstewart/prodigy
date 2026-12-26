# Prodigy SDK Fixtures

This directory holds the shared binary fixture corpus for the native SDK runtimes.

## Format

- `manifest.json` is the versioned index.
- `.bin` files are raw wire bytes.
- `../versioning.json` is the source of truth for fixture and wire version metadata.
- The manifest records `manifestVersion`, `wireSeries`, `wireProtocolVersion`, `fixtureCorpusVersion`, the startup object magic tags, the declared bump policy, the per-fixture kind/topic/size/`sha256` entries, and a `malformed` list of decoder/file/name/reason/size/`sha256` entries.

## Scope

The corpus currently includes:

- startup objects
- standalone credential objects
- control-topic payloads
- full outer frames with deterministic zero-filled padding
- deterministic Aegis vectors for paired-service SDK layers
- `malformed/*.bin`: invalid pairing payloads, `PRDPAR04` startup records (including credential-bundle defects: a DNS SAN whose length overruns the record after its array count was read, and `key_pem` or API `material` bytes that are not UTF-8), single-holder notices, stateful-member-retired notices, pairing handover notices and fleet notices, each derived from a valid fixture with one defect; every SDK's tests iterate the manifest's `malformed` list and assert the named decoder (`pairingPayload`, `containerParameters`, `singleHolderNotice`, `statefulMemberRetiredNotice`, `pairingHandoverNotice` or `fleetClustersNotice`) rejects each file

## Canonical Values

Every SDK checks these values for the wire protocol version in [the fixture manifest](manifest.json).

- pairings (`payload.*_pairing.activate.bin`, `frame.*_pairing.activate.bin`): `version = 2`, `activate = 1`, role `clients` (`1`), `service_shard_group = 2`, port `3210`, `secret` bytes `0x00..0x0f`, `address` bytes `0x20..0x2f`
  - subscription: `peer_shard_group = 2`, peer `"Inventory"` (56-byte payload)
  - advertisement: `peer_shard_group = 0xFFFFFFFF`, peer `"Gateway"` (54-byte payload)
- `payload.single_holder.holder.bin` (16 bytes): `version = 2`, role `clients`, `is_holder = 1`, `shard_group = 2`, `generation = 7`
- `payload.stateful_member_retired.notice.bin` (77 bytes): `version = 2`, `sequence = 9`, `container_uuid` bytes `0x40..0x4f`, `address` bytes `0x50..0x5f`, `shard_group = 2`, `replacement_container_uuid` bytes `0x60..0x6f`, `replacement_address` bytes `0x70..0x7f`; the 25-byte ack fixture echoes `sequence = 9` and `container_uuid`
- `payload.credential_failing.api.bin` (35 bytes): `version = 1`, kind API (`1`), `generation = 7`, name `"telnyx_bearer"`, reason `"HTTP 401"`; `frame.pong.capabilities.bin` carries the 8 bytes `01 00 00 00 00 00 00 00`
- `payload.pairing_handover.notice.bin` (36 bytes): `retiring` bytes `0x01..0x10`, `replacement` bytes `0x11..0x20`, `deadline_ms = 30000`; `payload.pairing_handover.confirm.bin` is the same 16 `retiring` bytes; `frame.pairing_handover.declare.bin` is the empty frame a container sends first; `frame.pong.capabilities_handover.bin` carries the 8 bytes `07 00 00 00 00 00 00 00`
- `payload.fleet_clusters.three.bin` (56 bytes): `version = 1`, `local_tag = 23`, `history_percent = 40`, `roster_generation = 0x0102030405060708`, retired tags 1, 130 and 255, then cluster 7 (draining, unreachable, replicates), 23 (serving, reachable) and 200 (joining, reachable, replicates)
- `payload.fleet_clusters.removed.bin` (48 bytes): the last notice of a removed cluster: `roster_generation = 0x0102030405060709`, tag 23 retired as well, and only cluster 7 (serving, reachable, does not replicate)
- `payload.cousin_progress.sending.bin` (20 bytes): `version = 1`, from 23 to 7, streaming, `bytes_behind = 0x1112131415161718`, `oldest_waiting_ms = 1500`
- `startup.container_parameters.full.bin` (`PRDPAR04`): `uuid` bytes `0x80..0x8f`, `memory_mb = 512`, `storage_mb = 1024`, `logical_cores = 2`, `isolated_child_cgroups = [7]`, `background_child_cgroup = 8`, `neuron_fd = 3`, `low_cpu = 4`, `high_cpu = 5`, `application_name = "Inventory"`, `own_roles = 0x16`, `shard_group = 2`, `shard_groups = 4`, `own_services = [{clients, 2, 3210}, {siblings, 2, 3211}]`, one subscription pairing and one advertisement pairing equal to the two pairing fixtures (tail form, `activate` implied), `private6 = fd42::/64`, `just_crashed = 0`, `datacenter_unique_tag = 23`, `flags = [44, 55, 66]`, the credential bundle of `startup.credential_bundle.full.bin`, `deployment_id = 0x0005000000000009`, `task_attempt_number = 1`

The pairing bodies match the C++ reference encoder in [`../../pairing.wire.h`](../../pairing.wire.h) byte for byte.

## Regeneration

Run the control-plane fixture generator:

```bash
node --experimental-strip-types prodigy/sdk/fixtures/generate.ts
```

The generator rewrites `manifest.json`, validates the emitted control-plane bytes with the TypeScript runtime, and refreshes the checked-in startup/control `.bin` files.

The Aegis fixtures are deterministic vectors validated by the Rust SDK tests:

- `aegis.hash.demo.bin`
- `aegis.tfo.demo.bin`
- `aegis.frame.demo.bin`

Those vectors are specified in [`../AEGIS.md`](../AEGIS.md).

If fixture bytes, manifest shape, or startup magic tags change, bump the appropriate field in [`../versioning.json`](../versioning.json) first. The policy is documented in [`../VERSIONING.md`](../VERSIONING.md).

After regenerating fixtures, re-run the shared compatibility matrix from the Prodigy repo root:

```bash
prodigy/sdk/compatibility_matrix.sh
```

That command is the canonical local conformance pass for the checked-in SDK implementations. It also reruns `fixtures/generate.ts` and fails closed if regeneration would change the checked-in corpus.

## Intended Consumers

Each runtime test layer should read these files directly instead of re-embedding its own demo blobs.

- C: standalone self-test or future unit harness
- Rust: unit tests
- Go: package tests
- Python: self-test or pytest
- TypeScript: Node self-test or future test runner
