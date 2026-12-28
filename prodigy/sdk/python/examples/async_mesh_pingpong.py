# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import ipaddress
import socket
import sys
from enum import Enum, auto

from pyaegis import DecryptionError

from prodigy_sdk import (
   AegisSession,
   AdvertisementPairing,
   AsyncioNeuron,
   AsyncioReactor,
   ContainerParameters,
   CredentialDelta,
   DefaultDispatch,
   MetricPair,
   NeuronHub,
   NeuronEvent,
   Pairing,
   ReactorEvent,
   ResourceDelta,
   ServiceRole,
   SubscriptionPairing,
   TlsIdentity,
)

PING_COUNT = 3
PING_TIMEOUT_SECONDS = 5.0
CONNECT_TIMEOUT_SECONDS = 2.0
SUBSCRIBER_TIMEOUT_SECONDS = 45.0
STAT_PAIRINGS = 1
STAT_ACTIVE_PAIRINGS = 2
STAT_RESOURCE_DELTAS = 3
STAT_CREDENTIAL_REFRESHES = 4
STAT_DATACENTER_TAG = 5
# The subscriber dials the advertiser application's `clients` service.
ADVERTISER_APPLICATION = "PythonMeshPingPongAdvertiser"


class Role(Enum):
   ADVERTISER = auto()
   SUBSCRIBER = auto()


# The secret is unique to one pairing, so it keys the pairing tables.
def advertisement_key(pairing: AdvertisementPairing) -> bytes:
   return pairing.secret.bytes


def subscription_key(pairing: SubscriptionPairing) -> bytes:
   return pairing.secret.bytes


# A peer that moved has its old address revoked under the same secret.
def drop_revoked(held: dict[bytes, Pairing], revoke: Pairing) -> None:
   current = held.get(revoke.secret.bytes)
   if current is not None and current.address.bytes == revoke.address.bytes:
      del held[revoke.secret.bytes]


class MeshDispatch(DefaultDispatch):
   def __init__(self) -> None:
      self.subscriptions_changed = asyncio.Event()
      self.subscriber_deadline: float | None = None
      self.dial: tuple[SubscriptionPairing, asyncio.Timeout] | None = None
      self.pairing_events = 0
      self.resource_delta_events = 0
      self.credentials_refresh_events = 0
      self._active_advertisements: dict[bytes, AdvertisementPairing] = {}
      self.subscriptions: dict[bytes, SubscriptionPairing] = {}
      self._tls_identities: dict[str, TlsIdentity] = {}

   def seed(self, parameters: ContainerParameters) -> None:
      if parameters.credential_bundle is not None:
         self._tls_identities = {identity.name: identity for identity in parameters.credential_bundle.tls_identities}
      for pairing in parameters.advertisement_pairings:
         self._track_advertisement(pairing)
      for pairing in parameters.subscription_pairings:
         self._track_subscription(pairing)

   def publish_stats(self, hub: NeuronHub) -> None:
      hub.publish_statistics([
         MetricPair(STAT_PAIRINGS, self.pairing_events),
         MetricPair(STAT_ACTIVE_PAIRINGS, len(self._active_advertisements) + len(self.subscriptions)),
         MetricPair(STAT_RESOURCE_DELTAS, self.resource_delta_events),
         MetricPair(STAT_CREDENTIAL_REFRESHES, self.credentials_refresh_events),
         MetricPair(STAT_DATACENTER_TAG, hub.parameters.datacenter_unique_tag),
      ])

   def advertisement_pairing(self, hub: NeuronHub, pairing: AdvertisementPairing) -> None:
      self._track_advertisement(pairing)
      self.publish_stats(hub)

   def subscription_pairing(self, hub: NeuronHub, pairing: SubscriptionPairing) -> None:
      self._track_subscription(pairing)
      self.publish_stats(hub)

   def resource_delta(self, hub: NeuronHub, delta: ResourceDelta) -> None:
      del delta
      # This example declares no resize adoption: the Neuron's own step has
      # already applied the grant.
      self.resource_delta_events += 1
      self.publish_stats(hub)

   def credentials_refresh(self, hub: NeuronHub, delta: CredentialDelta) -> None:
      for name in delta.removed_tls_names:
         self._tls_identities.pop(name, None)
      for identity in delta.updated_tls:
         self._tls_identities[identity.name] = identity
      self.credentials_refresh_events += 1
      hub.acknowledge_credentials_refresh()
      self.publish_stats(hub)

   def advertisement_for_peer(self, peer_address: str | None) -> AdvertisementPairing | None:
      if peer_address is not None:
         try:
            address = ipaddress.IPv6Address(peer_address.split("%", 1)[0]).packed
         except ValueError:
            address = b""
         if address:
            for pairing in self._active_advertisements.values():
               if pairing.address.bytes == address:
                  return pairing
      return next(iter(self._active_advertisements.values()), None)

   def _track_advertisement(self, pairing: AdvertisementPairing) -> None:
      self.pairing_events += 1
      if pairing.activate:
         self._active_advertisements[advertisement_key(pairing)] = pairing
      else:
         drop_revoked(self._active_advertisements, pairing)

   def _track_subscription(self, pairing: SubscriptionPairing) -> None:
      self.pairing_events += 1
      key = subscription_key(pairing)
      if pairing.activate:
         self.subscriptions[key] = pairing
         if self.subscriber_deadline is None and is_advertiser_clients(pairing):
            self.subscriber_deadline = asyncio.get_running_loop().time() + SUBSCRIBER_TIMEOUT_SECONDS
      else:
         drop_revoked(self.subscriptions, pairing)
      if self.dial is not None:
         current, timeout = self.dial
         if self.subscriptions.get(subscription_key(current)) != current:
            self.dial = None
            if not timeout.expired():
               timeout.reschedule(0)
      self.subscriptions_changed.set()


def is_advertiser_clients(pairing: Pairing) -> bool:
   return pairing.peer_application_name == ADVERTISER_APPLICATION and pairing.role == ServiceRole.CLIENTS


# Serves every subscriber for as long as the process runs: a rolling update
# brings new ones. The future completes with the first exchange.
async def start_advertiser_server(
   port: int,
   dispatch: MeshDispatch,
) -> tuple[asyncio.AbstractServer, asyncio.Future[Role]]:
   loop = asyncio.get_running_loop()
   completed: asyncio.Future[Role] = loop.create_future()

   async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
      try:
         peer = writer.get_extra_info("peername")
         peer_address = peer[0] if isinstance(peer, tuple) and peer else None
         pairing = dispatch.advertisement_for_peer(peer_address)
         if pairing is None:
            return
         session = AegisSession.from_advertisement(pairing)
         for index in range(PING_COUNT):
            frame = await asyncio.wait_for(read_aegis_frame(reader), timeout=PING_TIMEOUT_SECONDS)
            plaintext, _ = session.decrypt(frame)
            if plaintext != f"ping {index}\n".encode():
               raise RuntimeError(f"unexpected ping payload {plaintext!r}")
            writer.write(session.encrypt(f"pong {index}\n".encode()))
            await writer.drain()
         if not completed.done():
            completed.set_result(Role.ADVERTISER)
      except Exception as error:
         # One broken subscriber does not end the advertiser.
         print(f"mesh subscriber failed: {error!r}", file=sys.stderr)
      finally:
         writer.close()

   server = await asyncio.start_server(handle, host="::", port=port, family=socket.AF_INET6)
   return server, completed


async def exchange(pairing: SubscriptionPairing) -> None:
   session = AegisSession.from_subscription(pairing)
   reader, writer = await asyncio.open_connection(str(pairing.ipv6_addr()), pairing.port, family=socket.AF_INET6)
   try:
      for index in range(PING_COUNT):
         writer.write(session.encrypt(f"ping {index}\n".encode()))
         await writer.drain()
         plaintext, _ = session.decrypt(await read_aegis_frame(reader))
         if plaintext != f"pong {index}\n".encode():
            raise RuntimeError(f"unexpected pong payload {plaintext!r}")
   finally:
      writer.close()


async def run_subscriber(dispatch: MeshDispatch) -> Role:
   tried: set[SubscriptionPairing] = set()
   async with asyncio.timeout(None) as deadline:
      while True:
         if deadline.when() is None and dispatch.subscriber_deadline is not None:
            deadline.reschedule(dispatch.subscriber_deadline)
         pairing = next((p for p in dispatch.subscriptions.values()
                         if is_advertiser_clients(p) and p not in tried), None)
         if pairing is None:
            dispatch.subscriptions_changed.clear()
            try:
               await asyncio.wait_for(dispatch.subscriptions_changed.wait(), 0.25 if tried else None)
            except TimeoutError:
               tried.clear()
            continue

         tried.add(pairing)
         try:
            # Bound the exchange too: an advertiser can accept but never reply.
            async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS) as timeout:
               dispatch.dial = (pairing, timeout)
               await exchange(pairing)
               if dispatch.dial is not None:
                  return Role.SUBSCRIBER
         except (asyncio.IncompleteReadError, OSError, RuntimeError, DecryptionError):
            pass
         finally:
            dispatch.dial = None


async def main() -> None:
   dispatch = MeshDispatch()
   reactor = AsyncioReactor()
   async_neuron = AsyncioNeuron.from_env_or_argv(dispatch)
   neuron = reactor.attach_neuron(async_neuron)
   parameters = neuron.parameters()
   dispatch.seed(parameters)
   dispatch.publish_stats(async_neuron.hub)
   role = Role.ADVERTISER if parameters.own_services else Role.SUBSCRIBER

   server: asyncio.AbstractServer | None = None

   if role is Role.ADVERTISER:
      server, completed = await start_advertiser_server(
         parameters.own_services[0].port,
         dispatch,
      )
      # The listener is bound: the Brain may now pair subscribers with us.
      await neuron.runtime_ready()
      await neuron.ready()
      reactor.source(completed)
   else:
      # The Brain sends no pairing until this container is runtime-ready.
      await neuron.runtime_ready()
      reactor.source(run_subscriber(dispatch))

   while True:
      event = await reactor.next()
      match event:
         case ReactorEvent(app=Role.SUBSCRIBER):
            await neuron.ready()
         # A Neuron restart is not CLOSED: the reactor accepts the new
         # Neuron on PRODIGY_NEURON_LISTENER_FD and re-sends runtimeReady and
         # ready itself. CLOSED means the stream ended for good (no listener).
         case ReactorEvent(neuron=NeuronEvent.SHUTDOWN | NeuronEvent.CLOSED):
            if server is not None:
               server.close()
            return


async def read_aegis_frame(reader: asyncio.StreamReader) -> bytes:
   prefix = await reader.readexactly(4)
   size = int.from_bytes(prefix, "little")
   if size < 48 or size > (2 * 1024 * 1024) or (size % 16) != 0:
      raise RuntimeError(f"invalid Aegis frame size {size}")
   return prefix + await reader.readexactly(size - 4)

if __name__ == "__main__":
   asyncio.run(main())
