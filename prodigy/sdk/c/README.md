# C SDK

Rebuild the application and library together for C ABI 13. Pairing bodies use version 2. The eight-byte Aegis pairing hash covers only the 16-byte secret. The startup record always includes the background child descriptor, with `-1` when absent.

`prodigy_neuron_hub.h` is the full C SDK surface. It covers:

- transport-neutral startup decode (`PRDPAR04`) and control-frame handling
- pairings by name and role: each `prodigy_pairing` names the peer application
  (`peer_application_name`), the paired service's role
  (`prodigy_service_role`: clients, siblings, cousins, seeding, sharding) and
  its shard groups, then the port, secret and address; key pairing tables by
  `secret`, which identifies one pairing; `(peer_application_name, role,
  service_shard_group)` selects the pairings to one peer service (several
  members of a shard group share it), with `prodigy_pairing_peer_is` for the
  common check
- the container's own identity at startup: `application_name`, `own_roles`,
  `shard_group`, `shard_groups` and `own_services`
- outbound ACK, runtimeReady (`prodigy_neuron_hub_signal_runtime_ready`: the Brain pairs the container only after it), ready (with the resize adoption declaration), resize answer (`prodigy_neuron_hub_adopt_resource_delta`, `_reject_`, `_defer_`), and statistics helpers
- re-attach after a Neuron restart: the hub reads the listening socket named by `PRODIGY_NEURON_LISTENER_FD` (creation fails if it is set to anything else); `prodigy_neuron_hub_run_forever` and the io_uring reactor accept the restarted Neuron's connection and replay the latched ready (with the latest resize answer) and runtimeReady frames, as the native hub does; a caller driving `prodigy_neuron_hub_run_once` itself calls `prodigy_neuron_hub_reattach`. `stop` calls `begin_shutdown` and ends `run_forever` with `PRODIGY_RESULT_OK`; nothing is re-attached after `stop`. The io_uring reactor reports `stop` as `PRODIGY_IO_URING_NEURON_EVENT_SHUTDOWN`, the stream's last event: it reads nothing behind it and does not report the stream's end, but later calls to `prodigy_io_uring_reactor_next` still send what was queued before it. The hub's own calls (statistics, resize answers, acknowledgements) may be used on the reactor's thread: they write at once when nothing is queued, and otherwise wait behind the queued frames. A frame queued while the reactor waits for a restarted Neuron is sent after the ready and runtimeReady replay; at most `PRODIGY_HELD_FRAME_BYTES_MAX` (16 MiB) of such frames are held, and one that would pass that is refused with `PRODIGY_RESULT_IO` (`ENOBUFS`). Without a listener only a clean end of the stream is `PRODIGY_IO_URING_NEURON_EVENT_CLOSED`; a reset or failed send is `PRODIGY_RESULT_IO`
- optional [pairing handovers](../INTERFACES.md#pairing-handover), which let Prodigy move the application to another advertiser without cutting off requests in flight: call `prodigy_neuron_hub_declare_pairing_handover` once (`prodigy_io_uring_neuron_declare_pairing_handover` under the reactor); when the `pairing_handover` callback names a retiring and a replacement pairing, send new work on the replacement, finish what is in flight on the retiring one, close that connection, then call `prodigy_neuron_hub_confirm_pairing_handover` (`prodigy_io_uring_neuron_confirm_pairing_handover`)
- strict decoding: wire strings that are not UTF-8 are `PRODIGY_RESULT_PROTOCOL`; payload bytes on none/ping/pong/stop are ignored; an empty `credentialsRefresh` is an ACK echo and never reaches the `credentials_refresh` callback
- portable paired-service Aegis helpers for pairing hash, TFO bytes, and frame encrypt/decrypt

Start here:

1. [`examples/aegis_roundtrip.c`](./examples/aegis_roundtrip.c)
   Small standalone paired-service example using `prodigy_aegis_session`, deterministic TFO bytes, and one encrypt/decrypt cycle.
2. [`examples/mesh_pingpong.c`](./examples/mesh_pingpong.c)
   Current control-plane reference example on `prodigy_io_uring_reactor.h` that loads startup state, sends runtimeReady (the advertiser after it starts listening, the subscriber before it waits for a pairing), reacts to live pairings (dialling only the advertiser's `clients` service, matched by name and role), counts `resourceDelta` requests (it declares no resize adoption, so the Neuron applies each grant itself), ACKs `credentialsRefresh`, and only signals ready after the IPv6 mesh exchange succeeds. This example expects Prodigy runtime startup state or a deployment-plan-driven bring-up.

Installed-package boundary:

- `find_package(ProdigySDKC REQUIRED CONFIG)`
- link `Prodigy::SdkC`
- the installed package bootstraps its Aegis and gxhash dependencies through the SDK's shipped depofile inventory

Supporting files:

- [`examples/README.md`](./examples/README.md)
- [`../INTERFACES.md`](../INTERFACES.md)
- [`../WIRE.md`](../WIRE.md)
- [`../AEGIS.md`](../AEGIS.md)
