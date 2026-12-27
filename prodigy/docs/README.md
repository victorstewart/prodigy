# Prodigy documentation

Use this index to choose a task. The root [README](../../README.md) is the product entry point; this page is the canonical map of detailed documentation.

## Start

- [Install an evaluation bundle](start/install.md), [run your first service](start/first-service.md), and [check current status](start/status.md).
- [Test-cluster manual flow](../dev/tests/manual/test/README.md): the underlying Mothership-managed boundary.

## Build applications

- [Build a first application](build-applications/first-application.md): artifact, plan, and deploy handoff.
- [Discombobulator](discombobulator.md) and [SDK quickstart](../sdk/README.md): canonical artifact and workload-protocol guides.
- [Connect two services](../sdk/README.md#use-an-sdk-in-an-application): follow the selected language's mesh example after the first application.

## Run clusters

- [Private machines](run-clusters/private-machines.md), [cloud](run-clusters/cloud.md), [a fleet of clusters](run-clusters/fleet.md), [applications in several clusters](run-clusters/fleet-applications.md), [inspect and update](run-clusters/inspect-and-update.md), [release compatibility and live relocation](run-clusters/upgrade-and-relocation.md), and [remove a cluster](run-clusters/remove-cluster.md).
- [Client addresses of a fleet](run-clusters/client-addresses.md): one address that every cluster answers, and when each one announces it.
- [Runtime and operations](runtime.md), [cloud runbooks](runbooks/), and [security](security.md): canonical operating constraints.
- [DNS and TLS](dns-providers.md): configure names, certificate issuance, and provider credentials.

## Understand

- [Architecture](understand/architecture.md), [workload lifecycle](understand/workload-lifecycle.md), and [comparison](understand/comparison.md).
- [Packet budgets](network-packet-budgets.md): the networking model and its limits.

## Reference

- [CLI](reference/cli.md) and [configuration](reference/configuration.md).
- [IaaS adapters](iaas-adapters.md): provider-specific configuration and capabilities.
- [SDK semantic interfaces](../sdk/INTERFACES.md), [wire format](../sdk/WIRE.md), and [lifecycle contract](../sdk/CONTRACT.md).
- [SDK versioning](../sdk/VERSIONING.md), [publishing](../sdk/PUBLISHING.md), and [fixtures](../sdk/fixtures/README.md).
