# Network packet budgets

Prodigy's packet path is designed to keep same-machine routing at zero additional L3 bytes and bound common cross-machine paths to small, explicit overheads.

| Path | Same machine | Cross machine |
|---|---:|---:|
| Public ingress to container | +0 L3 bytes | +52 L3 bytes |
| Private container-to-container over IPv6 | +0 L3 bytes | +40 L3 bytes |
| Private container-to-container over IPv4 | +0 L3 bytes | +20 L3 bytes |
| Container egress to internet | +0 L3 bytes | Provider path dependent |

These budgets exclude VLAN tags, Ethernet FCS, and provider-specific encapsulation. If the provider path adds encapsulation, account for that below the Prodigy packet budget.

The packet-budget constants are pinned by:

- `switchboard/common/structs.h`
- `prodigy/dev/tests/prodigy_switchboard_overlay_route_unit.cpp`

If a switchboard path changes header growth, update the shared helper constants, this document, and the focused regression together.

## TCP Fast Open

Hosts that run Prodigy must have TCP Fast Open enabled:

```bash
sudo sysctl -w net.ipv4.tcp_fastopen=3
```

Persist it with:

```text
net.ipv4.tcp_fastopen = 3
```

Kernel support is necessary but not sufficient for every path; the runtime and listener path must also use TFO-capable socket behavior where required.

## Interpretation

Same-machine paths are expected to avoid extra L3 overhead because traffic does not need a cross-machine tunnel. Cross-machine paths account for the Prodigy overlay/routing overhead visible above the provider network path.

Provider networks can add their own encapsulation or MTU constraints. Those provider-specific costs should be measured separately so Prodigy packet-budget claims remain attributable.

## Tuning formulas

- Cross-machine public ingress over Prodigy's IPv6 underlay requires `external_packet_l3_bytes + 52`.
- Private container traffic over the IPv6 overlay requires `inner_container_l3_bytes + 40`.
- Private container traffic over the IPv4 overlay requires `inner_container_l3_bytes + 20`.
- If sizing at Ethernet-frame level instead of L3 MTU, add `14` bytes for the Linux-visible Ethernet header, then add VLAN and FCS bytes separately.

Worked examples:

- A non-wormhole `interContainerMTU = 9000` with IPv6 overlay requires at least `9040` bytes of underlay L3 MTU, or `9054` Ethernet-frame bytes before VLAN/FCS.
- A public wormhole on a standard `1500`-byte underlay supports up to `1448` bytes of external L3 traffic when delivery crosses machines: Prodigy adds the `52`-byte IPv6 plus provenance header, producing an exact `1500`-byte outer L3 packet. Admission rejects a smaller underlay, and the balancer enforces the paired `1448`-byte external L3 contract before remote encapsulation.

`interContainerMTU` owns the private container-overlay budget only. It uses the
IPv6 overlay calculation (`underlay - 40`) even for a container that has a
Wormhole, so a `9040`-byte underlay may carry `9000`-byte private traffic. The
Wormhole's public contract is enforced only after its route is authenticated:
the ingress portal bounds remote delivery to `1448` L3 bytes, and the exact
authenticated reply route applies the same bound before it leaves the
container. This prevents a public path from inheriting a private jumbo budget
without shrinking unrelated private traffic. A reply addressed to a cluster
container (a private client that dialed the routable address) travels the
private overlay instead, so it keeps the `interContainerMTU` budget that the
container's mesh route presents to its kernel.

A container with a Wormhole also installs an `RTAX_MTU=1448` metric on its
IPv4 and IPv6 default routes. The more-specific private container `/88` route
continues to select the jumbo private-overlay MTU. This is the smallest safe
kernel PMTU split: unmatched external destinations use the public budget,
while mesh and any other more-specific destination retain their own route
metrics. The default metric is installed with route replacement so retained
container network namespaces cannot preserve the former jumbo default route.

A machine can receive public traffic on one interface and reach its siblings
over another. An envelope leaves on the interface that holds its outer source
address, and that interface's MTU sets the budget: a private network with a
1450-byte MTU carries 1410 bytes of private container traffic and 1398 bytes of
public ingress per packet. Larger public packets are answered with Packet Too
Big. XDP can only transmit on the link a packet arrived on, so public ingress
that leaves on another interface is encapsulated by host TC instead.

The control-plane `TCP_MAXSEG` value is derived from `interContainerMTU` and
therefore applies only to Prodigy's private control-plane sockets. It is not a
public-Wormhole MSS clamp. The Wormhole default-route metric presents the
`1448`-byte L3 contract to public application TCP and UDP/QUIC, while IPv6 Path
MTU discovery must retain valid ICMPv6 Packet Too Big handling rather than
assuming the private jumbo budget applies to an external path.

## Source paths

- Public ingress local-vs-remote split:
  - `switchboard/kernel/balancer.ebpf.c`
  - `switchboard/kernel/encap.h`
  - `switchboard/kernel/host.ingress.router.ebpf.c`
  - `switchboard/kernel/overlay.egress.device.h`
- Cross-machine private overlay encapsulation:
  - `switchboard/kernel/egress.routing.h`
- Container public egress rewrite:
  - `switchboard/kernel/container.egress.router.ebpf.c`
  - `switchboard/kernel/egress.routing.h`
