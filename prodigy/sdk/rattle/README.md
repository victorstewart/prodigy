# Prodigy SDK for Rattle

A container's side of the Prodigy control protocol, and paired-service AEGIS-128L frames, in [Rattle](https://github.com/anthropics/rattle).

- SDK version: `2.0.0`
- Wire series: `WIRE_V3`
- Wire protocol version: `9`

**Experimental.** Rattle is a research preview that its own README says not to use in production. It runs on x86-64 Linux with AVX2 alone, and this SDK is not published anywhere.

## Crates

| Crate | Contents | Foreign code |
|---|---|---|
| `//wire:prodigy_wire` | Every payload, `PRDPAR04`, and the frame decoder. It does no IO. | none |
| `//sdk:prodigy_sdk` | `NeuronHub`, `Dispatch`, re-attaching, the listener, `PairingBook`. It re-exports `prodigy_wire`. | none |
| `//aegis:prodigy_aegis` | `AegisSession` and `AegisStream` | libaegis 0.10.1, and [a C file](aegis/native/prodigy_aegis.c) with gxhash64 and the nonces |
| `//cpu:prodigy_cpu` | `container_current_cpu_range`, `pin_this_thread_to_container_cpu_index` | [libc's affinity calls](cpu/native/prodigy_cpu.c) |

Rattle has no AES instructions yet, so the cipher is C. A program that needs neither AEGIS nor pinning can leave those two crates out, and then it calls no C.

## Build

Rattle's compiler has to be [built from source](https://github.com/anthropics/rattle#building-from-source), which takes hours. This was written against commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Then, from this folder, with Bazelisk installed as `bazel`:

```bash
echo "common --override_module=rattle=/path/to/rattle" > user.bazelrc
bazel build //...
bazel run //conformance -- "$PWD/../fixtures"
bazel run //examples/aegis_roundtrip
```

Your own module needs the same `local_path_override` for `rattle`, one for `prodigy_sdk_rattle`, and the Rust toolchain that [`MODULE.bazel`](MODULE.bazel) chooses. A binary that uses `prodigy_aegis` or `prodigy_cpu` needs `cc_deps = []`, and `axioms` that names the crate if it is proved.

`../compatibility_matrix.sh` runs all of this if `RATTLE_HOME` names the built checkout, and skips it otherwise.

## What is proved

`bazel build` checks these, and fails if a proof does.

- **All four crates are safe:** they have no undefined behavior, if their C functions keep what [`aegis/src/ffi.rt`](aegis/src/ffi.rt) and [`cpu/src/affinity.rt`](cpu/src/affinity.rt) say.
- **`prodigy_wire` is total:** no input makes a decoder panic or loop. That leaves out running out of stack or heap.
- **Sizes are checked first:** an array has at most 16,384 items, and no more than the bytes that are left could hold. A frame has at most 256 MiB.
- **A decoder doesn't misread:** what it returns has exactly the bytes that it read as its encoding, and the encoder writes those bytes. [`wire/specs/Lib.antt`](wire/specs/Lib.antt) gives the encodings. This covers frames, also as `FrameDecoder` cuts them from a stream (a frame's padding bytes may hold anything), pairings, resizes, retirements, single-holder notices, pairing handovers, TLS identities and resumption snapshots, and what credential failures, cousin progress and statistics are written as.

These are only tested, by the shared fixtures and `//conformance`:

- The encodings of `ApiCredential`, whose metadata is an unordered map, and so of `CredentialBundle`, `CredentialDelta` and `ContainerParameters`. Reading them is still total.
- What a fleet notice decodes to. Reading it is still total.
- That a decoder accepts every valid encoding.
- What the hub does, and everything that the C code computes, the cipher included.

`examples/mesh_pingpong` has Rattle's verdict as a whole program. `examples/aegis_roundtrip` has one that takes the C functions' contracts as axioms, and the build prints those. `//conformance` is a test, and has none.

## Use

```rust
#![dialect(Rust)]

use prodigy_sdk::{Dispatch, NeuronHub, Pairing};

struct App;

impl Dispatch for App
{
   fn begin_shutdown(&mut self, _hub: &mut NeuronHub<App>) {}

   fn subscription_pairing(&mut self, _hub: &mut NeuronHub<App>, pairing: Pairing) { /* dial pairing.address */ }
}

fn main() -> std::io::Result<()>
{
   let mut hub = NeuronHub::from_process(App)?;
   hub.acknowledges_credentials = true;
   hub.signal_runtime_ready()?;
   // Bind listeners, and dial `hub.parameters.subscription_pairings`.
   hub.signal_ready()?;
   hub.run_forever()
}
```

- `run_forever` returns once it has handled `stop`. If the Neuron goes away first, it waits for the restarted one on `PRODIGY_NEURON_LISTENER_FD` and replays readiness.
- A callback answers with the hub's `queue_` methods. The other sending methods write at once.
- The hub is blocking and has no reactor. To drive your own, use `NeuronHub::without_transport`, `handle_bytes` and `drain_outbound_bytes`, and write `reattach_frames` first on each new connection. `handle_bytes` copies an unfinished frame at every call, so pass it large pieces.
- Addresses, secrets and UUIDs are `[u8; 16]`, in wire order.
- An application can take part in [pairing handovers](../INTERFACES.md#pairing-handover), which let Prodigy move it to another advertiser without cutting off requests in flight. Call `declare_pairing_handover()` once. When `Dispatch::pairing_handover(hub, handover)` is called, send new work on the replacement, finish what is in flight on the retiring pairing, close that connection, then call `confirm_pairing_handover(&handover.retiring)`. Inside a callback, use `queue_pairing_handover_declaration()` and `queue_pairing_handover_confirmation(&retiring)`. `PairingBook::apply_pairing_handover(&retiring, &replacement)` records the notice, and `PairingBook::is_retiring(&secret)` is then true until either pairing is revoked. This is optional.
- An application whose plan has a `fleet` section learns the clusters it runs in from the [fleet notice](../INTERFACES.md#fleet-clusters). `Dispatch::fleet_clusters(hub, notice)` reports every change, and `NeuronHub::fleet_clusters()` returns the latest one, or `None` before the first. A store reports how far each stream to or from another cluster has got with `report_cousin_progress(&progress)`; inside a callback, use `queue_cousin_progress(&progress)`. Nothing is sent until the connection has carried a notice.

[`examples/mesh_pingpong`](examples/mesh_pingpong/src/main.rt) is the runtime-integrated example, and needs a deployment. [`examples/aegis_roundtrip`](examples/aegis_roundtrip/src/main.rt) runs alone.

Licensed under Apache-2.0.
