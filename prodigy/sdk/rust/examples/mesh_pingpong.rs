// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use prodigy_sdk::tokio_support::{
   NeuronEvent,
   ReactorEvent,
   ReactorSink,
   TokioNeuron,
   TokioReactor,
};
use prodigy_sdk::{
   AdvertisementPairing,
   ContainerParameters,
   CredentialDelta,
   Dispatch,
   MetricPair,
   NeuronHub,
   PairingBook,
   PairingKey,
   ResourceDelta,
   ServiceRole,
   SubscriptionPairing,
   TlsIdentity,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};

// The advertiser's application name, as its deployment plan declares it. The
// subscriber recognizes its pairing by this name and the `clients` role.
const ADVERTISER_APPLICATION: &str = "RustMeshPingPongAdvertiser";
const PINGPONG_ROUNDS: u32 = 3;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const PAIRING_TIMEOUT: Duration = Duration::from_secs(45);
const STAT_DATACENTER_TAG: u64 = 0x6d65_7368_0001;
const STAT_STARTUP_PAIRINGS: u64 = 0x6d65_7368_0002;
const STAT_ADVERTISEMENT_PAIRING: u64 = 0x6d65_7368_0010;
const STAT_SUBSCRIPTION_PAIRING: u64 = 0x6d65_7368_0011;
const STAT_RESOURCE_LOGICAL_CORES: u64 = 0x6d65_7368_0020;
const STAT_RESOURCE_MEMORY_MB: u64 = 0x6d65_7368_0021;
const STAT_RESOURCE_STORAGE_MB: u64 = 0x6d65_7368_0022;
const STAT_RESOURCE_DOWNSCALE: u64 = 0x6d65_7368_0023;
const STAT_RESOURCE_GRACE_SECONDS: u64 = 0x6d65_7368_0024;
const STAT_CREDENTIAL_GENERATION: u64 = 0x6d65_7368_0030;
const STAT_CREDENTIAL_TLS_UPDATES: u64 = 0x6d65_7368_0031;
const STAT_CREDENTIAL_API_UPDATES: u64 = 0x6d65_7368_0032;
const STAT_CREDENTIAL_REMOVALS: u64 = 0x6d65_7368_0033;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role
{
   Advertiser { port: u16 },
   Subscriber,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Event
{
   SubscriptionPairing(SubscriptionPairing),
   MeshComplete,
}

#[derive(Clone)]
struct MeshDispatch
{
   sink: ReactorSink<Event>,
   tls_identities: Vec<TlsIdentity>,
}

impl Dispatch for MeshDispatch
{
   fn end_of_dynamic_args(&mut self, hub: &mut NeuronHub<Self>)
   {
      queue_stats(
         hub,
         &[
            metric(STAT_DATACENTER_TAG, u64::from(hub.parameters.datacenter_unique_tag)),
            metric(
               STAT_STARTUP_PAIRINGS,
               (hub.parameters.advertisement_pairings.len() + hub.parameters.subscription_pairings.len()) as u64,
            ),
         ],
      );
   }

   fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>)
   {
   }

   fn advertisement_pairing(
      &mut self,
      hub: &mut NeuronHub<Self>,
      pairing: AdvertisementPairing)
   {
      queue_stats(
         hub,
         &[
            metric(STAT_DATACENTER_TAG, u64::from(hub.parameters.datacenter_unique_tag)),
            metric(STAT_ADVERTISEMENT_PAIRING, u64::from(pairing.activate)),
         ],
      );
   }

   fn subscription_pairing(
      &mut self,
      hub: &mut NeuronHub<Self>,
      pairing: SubscriptionPairing)
   {
      queue_stats(
         hub,
         &[
            metric(STAT_DATACENTER_TAG, u64::from(hub.parameters.datacenter_unique_tag)),
            metric(STAT_SUBSCRIPTION_PAIRING, u64::from(pairing.activate)),
         ],
      );
      let _ = self.sink.app(Event::SubscriptionPairing(pairing));
   }

   fn resource_delta(&mut self, hub: &mut NeuronHub<Self>, delta: ResourceDelta)
   {
      // This example declares no resize adoption: the Neuron's own step has
      // already applied the grant.
      queue_stats(
         hub,
         &[
            metric(STAT_DATACENTER_TAG, u64::from(hub.parameters.datacenter_unique_tag)),
            metric(STAT_RESOURCE_LOGICAL_CORES, u64::from(delta.logical_cores)),
            metric(STAT_RESOURCE_MEMORY_MB, u64::from(delta.memory_mb)),
            metric(STAT_RESOURCE_STORAGE_MB, u64::from(delta.storage_mb)),
            metric(STAT_RESOURCE_DOWNSCALE, if delta.is_downscale { 1 } else { 0 }),
            metric(STAT_RESOURCE_GRACE_SECONDS, u64::from(delta.grace_seconds)),
         ],
      );
   }

   fn credentials_refresh(
      &mut self,
      hub: &mut NeuronHub<Self>,
      delta: CredentialDelta)
   {
      for name in &delta.removed_tls_names
      {
         self.tls_identities.retain(|identity| identity.name != *name);
      }
      for identity in &delta.updated_tls
      {
         self.tls_identities.retain(|current| current.name != identity.name);
         self.tls_identities.push(identity.clone());
      }
      hub.queue_credentials_refresh_ack();
      queue_stats(
         hub,
         &[
            metric(STAT_DATACENTER_TAG, u64::from(hub.parameters.datacenter_unique_tag)),
            metric(STAT_CREDENTIAL_GENERATION, delta.bundle_generation),
            metric(STAT_CREDENTIAL_TLS_UPDATES, delta.updated_tls.len() as u64),
            metric(STAT_CREDENTIAL_API_UPDATES, delta.updated_api.len() as u64),
            metric(
               STAT_CREDENTIAL_REMOVALS,
               (delta.removed_tls_names.len() + delta.removed_api_names.len()) as u64,
            ),
         ],
      );
   }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()>
{
   let mut reactor = TokioReactor::new();
   let parameters = ContainerParameters::from_process()?;
   // A later delta changes the identities that the startup bundle delivered.
   let dispatch = MeshDispatch {
      sink: reactor.sink(),
      tls_identities: parameters
         .credential_bundle
         .as_ref()
         .map(|bundle| bundle.tls_identities.clone())
         .unwrap_or_default(),
   };
   let mut neuron = reactor.attach_neuron(TokioNeuron::new(parameters.clone(), dispatch)?);
   let role = role_from_parameters(&parameters)?;
   let private6 = private6_addr(&parameters)?;

   let bootstrap_sink = reactor.sink();
   for pairing in parameters.subscription_pairings.iter().cloned()
   {
      let _ = bootstrap_sink.app(Event::SubscriptionPairing(pairing));
   }

   if let Role::Advertiser { port } = role
   {
      let listener = TcpListener::bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)).await?;
      neuron.runtime_ready().await?;
      neuron.ready().await?;
      reactor.once(Event::MeshComplete, run_advertiser(listener));
   }
   else
   {
      // A subscriber is ready for pairing delivery before its advertised
      // dependency becomes available. Health remains gated on the exchange.
      neuron.runtime_ready().await?;
      if !run_subscriber(private6, &mut reactor).await?
      {
         return Ok(());
      }
      neuron.ready().await?;
   }

   while let Some(event) = reactor.next().await
   {
      if let ReactorEvent::Neuron(NeuronEvent::Shutdown | NeuronEvent::Closed) = event?
      {
         break;
      }
   }

   Ok(())
}

fn role_from_parameters(parameters: &ContainerParameters) -> io::Result<Role>
{
   if let Some(service) = parameters.own_services.iter().find(|service| service.role == ServiceRole::Clients)
   {
      return Ok(Role::Advertiser { port: service.port });
   }

   Ok(Role::Subscriber)
}

fn private6_addr(parameters: &ContainerParameters) -> io::Result<Ipv6Addr>
{
   if parameters.private6.address.is_ipv6 == false
   {
      return Err(io::Error::new(
         io::ErrorKind::InvalidInput,
         "container did not receive an IPv6 private address",
      ));
   }

   let address = Ipv6Addr::from(parameters.private6.address.bytes);
   if address.is_unspecified()
   {
      return Err(io::Error::new(
         io::ErrorKind::InvalidInput,
         "container private6 address is unspecified",
      ));
   }

   Ok(address)
}

// Serves every subscriber for as long as the process runs: a rolling update
// brings new ones, and one that breaks off does not end the advertiser.
async fn run_advertiser(listener: TcpListener) -> io::Result<()>
{
   loop
   {
      let (stream, _) = listener.accept().await?;
      tokio::spawn(async move
      {
         if let Err(error) = serve_pingpong(stream).await
         {
            eprintln!("mesh subscriber failed: {error}");
         }
      });
   }
}

async fn run_subscriber(source: Ipv6Addr, reactor: &mut TokioReactor<Event>) -> io::Result<bool>
{
   let mut book = PairingBook::default();
   let mut pending = VecDeque::new();
   let mut deadline = None;

   loop
   {
      let current = pending.pop_front();
      let peer = current.and_then(|key| book.subscriptions().get(&key).cloned());
      let attempt = async move {
         if let Some(pairing) = peer
         {
            return matches!(timeout(Duration::from_secs(2), ping_peer(source, pairing)).await, Ok(Ok(())));
         }
         sleep(Duration::from_millis(250)).await;
         false
      };
      tokio::pin!(attempt);

      loop
      {
         tokio::select! {
            biased;
            _ = async {
               match deadline
               {
                  Some(at) => tokio::time::sleep_until(at).await,
                  None => std::future::pending().await,
               }
            } => return Err(io::Error::new(io::ErrorKind::TimedOut, "mesh pairing timeout")),
            event = reactor.next() => match event.transpose()?
            {
               None | Some(ReactorEvent::Neuron(NeuronEvent::Shutdown | NeuronEvent::Closed)) =>
                  return Ok(false),
               Some(ReactorEvent::App(Event::SubscriptionPairing(pairing)))
                  if pairing.role == ServiceRole::Clients && pairing.peer_application_name == ADVERTISER_APPLICATION =>
               {
                  let key = PairingKey::from_subscription(&pairing);
                  let activate = pairing.activate;
                  if book.apply_subscription_pairing(pairing).is_none()
                  {
                     continue;
                  }
                  pending.retain(|other| *other != key);
                  if activate
                  {
                     deadline.get_or_insert_with(|| tokio::time::Instant::now() + PAIRING_TIMEOUT);
                     pending.push_back(key);
                  }
                  // Dropping the future closes a revoked or replaced socket.
                  if current == Some(key) || current.is_none()
                  {
                     break;
                  }
               }
               _ => {}
            },
            success = &mut attempt =>
            {
               if success
               {
                  return Ok(true);
               }
               if current.is_none()
               {
                  pending.extend(book.subscriptions().keys().copied());
               }
               break;
            }
         }
      }
   }
}

async fn ping_peer(source: Ipv6Addr, pairing: SubscriptionPairing) -> io::Result<()>
{
   let target = SocketAddr::new(Ipv6Addr::from(pairing.address.bytes).into(), pairing.port);
   let socket = TcpSocket::new_v6()?;
   socket.bind(SocketAddr::new(source.into(), 0))?;
   client_pingpong(socket.connect(target).await?).await
}

async fn serve_pingpong(stream: TcpStream) -> io::Result<()>
{
   let mut stream = BufReader::new(stream);

   for round in 0..PINGPONG_ROUNDS
   {
      let line = read_line(&mut stream).await?;
      if line.trim_end() != format!("ping {round}")
      {
         return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected ping line: {line:?}"),
         ));
      }

      timeout(
         IO_TIMEOUT,
         stream
            .get_mut()
            .write_all(format!("pong {round}\n").as_bytes()),
      )
      .await
      .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mesh send timeout"))??;
   }

   Ok(())
}

async fn client_pingpong(stream: TcpStream) -> io::Result<()>
{
   let mut stream = BufReader::new(stream);

   for round in 0..PINGPONG_ROUNDS
   {
      timeout(
         IO_TIMEOUT,
         stream
            .get_mut()
            .write_all(format!("ping {round}\n").as_bytes()),
      )
      .await
      .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mesh send timeout"))??;

      let line = read_line(&mut stream).await?;
      if line.trim_end() != format!("pong {round}")
      {
         return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected pong line: {line:?}"),
         ));
      }
   }

   Ok(())
}

async fn read_line(stream: &mut BufReader<TcpStream>) -> io::Result<String>
{
   let mut line = String::new();
   let bytes = timeout(IO_TIMEOUT, stream.read_line(&mut line))
      .await
      .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mesh receive timeout"))??;

   if bytes == 0
   {
      return Err(io::Error::new(
         io::ErrorKind::UnexpectedEof,
         "mesh peer closed connection",
      ));
   }

   Ok(line)
}

fn metric(key: u64, value: u64) -> MetricPair
{
   MetricPair { key, value }
}

fn queue_stats<D: Dispatch>(hub: &mut NeuronHub<D>, metrics: &[MetricPair])
{
   hub.queue_statistics(metrics);
}

#[cfg(test)]
mod tests
{
   use super::*;
   use tokio::io::AsyncReadExt;

   #[tokio::test]
   async fn subscriber_moves_on_after_timeout_or_revoke() -> io::Result<()>
   {
      for revoke in [false, true]
      {
         let silent = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
         let healthy = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
         let mut first = SubscriptionPairing {
            activate: true,
            role: ServiceRole::Clients,
            peer_application_name: ADVERTISER_APPLICATION.into(),
            port: silent.local_addr()?.port(),
            ..Default::default()
         };
         first.address.bytes = Ipv6Addr::LOCALHOST.octets();
         let mut second = first.clone();
         second.port = healthy.local_addr()?.port();
         second.secret.bytes[0] = 1;

         let mut reactor = TokioReactor::new();
         let sink = reactor.sink();
         sink.app(Event::SubscriptionPairing(first.clone()))?;
         let servers = async {
            let (mut stream, _) = silent.accept().await?;
            let mut ping = [0; 7];
            stream.read_exact(&mut ping).await?;
            assert_eq!(&ping, b"ping 0\n");
            sink.app(Event::SubscriptionPairing(second))?;
            if revoke
            {
               first.activate = false;
               sink.app(Event::SubscriptionPairing(first))?;
               assert_eq!(timeout(Duration::from_secs(1), stream.read(&mut ping)).await??, 0);
            }
            serve_pingpong(healthy.accept().await?.0).await
         };
         timeout(Duration::from_secs(4), async {
            let (ready, ()) = tokio::try_join!(run_subscriber(Ipv6Addr::LOCALHOST, &mut reactor), servers)?;
            assert!(ready);
            Ok::<_, io::Error>(())
         }).await??;
      }
      Ok(())
   }
}
