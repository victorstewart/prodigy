# Workload lifecycle

Mothership deploys a Discombobulator-built artifact with a deployment plan. Prodigy places and starts the container, then supplies packed startup parameters through `PRODIGY_PARAMS_FD` or `argv[1]`. Every deployed workload must seed local state from initial pairings before consuming the shared control stream.

During its life, the workload receives pairing, resource, and credential updates. It must acknowledge updates as required by the contract and report healthy only after it can safely serve. A stop event begins shutdown. This required protocol is Prodigy's workload integration boundary; the SDK choice is optional.

## Which instance a client is paired with

A subscriber with an `any` subscription is paired with one instance of the service, or with one instance of each shard group. It stays there while that instance serves, with two exceptions:

- **An instance is about to be updated in place.** Prodigy first moves its clients to the other instances, and only then stops the old binary. An update waits at most 35 seconds for this. It does not wait when there is no other instance to move to.
- **An instance has joined the service**, for example the last one of a rolling update, a new one after a scale-out, or a replacement. Once no rollout is running and every instance has been healthy for 10 seconds, Prodigy moves clients from the instance with the least remaining subscriber capacity to the one with the most. It moves about a tenth of them at a time and stops when another move would not narrow the difference.

Each move overlaps: the client gets its new pairing first and loses the old one last. A client that takes part in [pairing handover](../../sdk/INTERFACES.md#pairing-handover) has 30 seconds to finish its work on the old pairing. Any other client keeps both pairings for 5 seconds, so a longer request on the old connection can still be cut off.

Subscriptions that pair with every instance never move, and neither do a store's streams with its own members. When only one instance may serve clients (`writerMode: localSingleWriter`), there is nothing to balance.

## How an instance with public ports is stopped

A rolling update, a scale-in or a drained machine stops an instance that people are connected to. Prodigy does this in order:

1. Every router stops sending new connections to the instance. The ones it has go on.
2. An application that declared [client handover](../../sdk/WIRE.md#clienthandover) moves its clients to the other instances, some each second. This lasts until none is left, at most 10 minutes. Each instance that stays gets about 200 of them a second, also when several instances leave at once.
3. The instance gets its stop event and has 15 seconds to finish and exit.

Without the declaration the second step does not exist.

While instances hand their clients over:

- No more of them do so at once than there are instances to move to. The others wait for their turn.
- Instances that Prodigy adds start without waiting for them.
- A rolling update with `moveConstructively` goes on with the next instance. Without it the next instance can need the room of the one that leaves, so it waits.
- A rolling update is complete, and the next version can begin, only once every replaced instance has gone.
- If no other instance serves for 10 seconds, the ones that are leaving get new connections again and keep their clients.
- A change of master or a restart of a Neuron does not start the 10 minutes again and cuts no connection.

## References

Read [SDK quickstart](../../sdk/README.md) for examples, [INTERFACES](../../sdk/INTERFACES.md) for semantics, [CONTRACT](../../sdk/CONTRACT.md) for callbacks, and [WIRE](../../sdk/WIRE.md) for encodings.
