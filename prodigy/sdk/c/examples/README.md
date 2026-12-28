# C Examples

- `aegis_roundtrip.c`: minimal paired-service Aegis roundtrip example using `prodigy_aegis_session`, deterministic TFO bytes, and one encrypt/decrypt cycle.
- `mesh_pingpong.c`: one binary that runs as either advertiser or subscriber from startup state, signals runtimeReady (the advertiser once it listens, the subscriber before it waits for a pairing) so the Brain pairs it, reacts to mesh pairings, exchanges a few IPv6 ping/pong rounds, and signals ready (the advertiser once it listens, the subscriber on success). Its reactor re-attaches to a restarted Neuron by itself. The example exits on stop or when the stream ends for good. The subscriber waits for its first matching pairing without a deadline. It exits with an error if no exchange succeeds within 45 seconds of that pairing.
- `mesh_pingpong.advertiser.deployment.plan.v1.json`: advertiser plan named by its top-level `name`, using a symbolic service reference for the advertiser's `clients` service.
- `mesh_pingpong.subscriber.deployment.plan.v1.json`: subscriber plan named by its top-level `name`, using a symbolic service reference for the advertiser's `clients` service.

Each plan names its own application with a top-level `"name": "ExampleName"`.
A service is named by application and role, one of `clients`, `siblings`,
`cousins`, `seeding` or `sharding`, with an optional `.groupN`:

- service: `${service:ExampleName/clients}`

Mothership reserves a referenced application name that has no deployment yet
and prints a warning for it, so deploy order does not matter. Prodigy then
delivers each pairing to the container as the peer's application name, the
role and its shard groups; the subscriber example dials only the peer
`("CMeshPingPongAdvertiser", clients)`.
