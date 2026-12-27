// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

use std::future::Future;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};

use crate::{
   build_cousin_progress_payload,
   build_credential_failing_payload,
   build_pairing_handover_confirm_payload,
   encode_message_frames,
   neuron_connection_lost,
   neuron_listener_from_environment,
   ContainerParameters,
   ContainerTopic,
   ControlPolicy,
   CousinProgress,
   CredentialKind,
   Dispatch,
   FrameDecoder,
   MessageFrame,
   NeuronHub,
   MAX_HELD_FRAME_BYTES,
   ResourceDeltaReasonCode,
   U128,
};

const READ_BUFFER_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeuronEvent
{
   /// The Neuron sent `stop`; the reactor stops reading.
   Shutdown,
   /// The Neuron stream ended and there is no listener to re-attach through.
   Closed,
   /// The Neuron stream was lost and a restarted Neuron connected to the
   /// listener; the ready frames and runtimeReady already signalled were
   /// replayed to it. Pairings the new Neuron replays arrive as usual.
   Reattached,
}

#[derive(Debug)]
pub enum ReactorEvent<E>
{
   Neuron(NeuronEvent),
   App(E),
}

pub struct ReactorSink<E>
{
   tx: mpsc::UnboundedSender<io::Result<ReactorEvent<E>>>,
}

impl<E> Clone for ReactorSink<E>
{
   fn clone(&self) -> Self
   {
      Self {
         tx: self.tx.clone(),
      }
   }
}

pub struct TokioReactor<E>
{
   tx: mpsc::UnboundedSender<io::Result<ReactorEvent<E>>>,
   rx: mpsc::UnboundedReceiver<io::Result<ReactorEvent<E>>>,
}

enum Command
{
   Ready,
   RuntimeReady,
   CredentialFailing(CredentialKind, String, u64, String),
   DeclarePairingHandover,
   ConfirmPairingHandover(U128),
   ReportCousinProgress(CousinProgress),
   Resize(ResizeAnswer, oneshot::Sender<io::Result<ContainerParameters>>),
}

enum ResizeAnswer
{
   Adopt(u64, u16, u32, u32, u32),
   Defer(u64, String, ResourceDeltaReasonCode),
   Reject(u64, String, ResourceDeltaReasonCode),
}

pub struct TokioNeuron<D: Dispatch>
{
   hub: NeuronHub<D>,
   reader: tokio::net::unix::OwnedReadHalf,
   writer: tokio::net::unix::OwnedWriteHalf,
   listener: Option<StdUnixListener>,
}

type BoxedReader = Box<dyn AsyncRead + Unpin + Send>;
type BoxedWriter = Box<dyn AsyncWrite + Unpin + Send>;
type Completion = oneshot::Sender<io::Result<ContainerParameters>>;

pub struct TokioNeuronHandle
{
   parameters: ContainerParameters,
   command_tx: mpsc::Sender<Command>,
   ready_sent: bool,
   runtime_ready_sent: bool,
}

impl<E> ReactorSink<E>
{
   pub fn app(&self, event: E) -> io::Result<()>
   {
      self.send(Ok(ReactorEvent::App(event)))
   }

   fn neuron(&self, event: NeuronEvent) -> io::Result<()>
   {
      self.send(Ok(ReactorEvent::Neuron(event)))
   }

   fn error(&self, error: io::Error) -> io::Result<()>
   {
      self.send(Err(error))
   }

   fn send(&self, event: io::Result<ReactorEvent<E>>) -> io::Result<()>
   {
      self.tx
         .send(event)
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "reactor closed"))
   }
}

impl<E> TokioReactor<E>
{
   pub fn new() -> Self
   {
      let (tx, rx) = mpsc::unbounded_channel();
      Self { tx, rx }
   }

   pub fn sink(&self) -> ReactorSink<E>
   {
      ReactorSink {
         tx: self.tx.clone(),
      }
   }

   pub async fn next(&mut self) -> Option<io::Result<ReactorEvent<E>>>
   {
      self.rx.recv().await
   }
}

impl<E> Default for TokioReactor<E>
{
   fn default() -> Self
   {
      Self::new()
   }
}

impl<E> TokioReactor<E>
where
   E: Send + 'static,
{
   pub fn once<F, T>(&self, event: E, future: F)
   where
      F: Future<Output = io::Result<T>> + Send + 'static,
      T: Send + 'static,
   {
      let sink = self.sink();
      tokio::spawn(async move {
         match future.await
         {
            Ok(_) =>
            {
               let _ = sink.app(event);
            }
            Err(error) =>
            {
               let _ = sink.error(error);
            }
         }
      });
   }

   pub fn attach_neuron<D>(&self, neuron: TokioNeuron<D>) -> TokioNeuronHandle
   where
      D: Dispatch + Send + 'static,
   {
      neuron.attach(self.sink())
   }
}

impl<D: Dispatch> TokioNeuron<D>
{
   /// Takes the Neuron stream from `parameters.neuron_fd` and the listener
   /// a restarted Neuron connects to from `PRODIGY_NEURON_LISTENER_FD`.
   pub fn new(parameters: ContainerParameters, dispatch: D) -> io::Result<Self>
   {
      let listener = neuron_listener_from_environment()?;
      let std_neuron = unsafe { StdUnixStream::from_raw_fd(parameters.neuron_fd) };
      std_neuron.set_nonblocking(true)?;
      let (reader, writer) = UnixStream::from_std(std_neuron)?.into_split();
      Ok(Self {
         hub: NeuronHub::new_borrowed_transport(parameters, dispatch)?,
         reader,
         writer,
         listener,
      })
   }

   /// Use `listener` instead of the one `PRODIGY_NEURON_LISTENER_FD` names
   /// (or none).
   pub fn with_neuron_listener(mut self, listener: Option<StdUnixListener>) -> Self
   {
      self.listener = listener;
      self
   }

   pub fn from_process(dispatch: D) -> io::Result<Self>
   {
      Self::new(ContainerParameters::from_process()?, dispatch)
   }

   pub fn with_control_policy(mut self, control_policy: ControlPolicy) -> Self
   {
      self.hub = self.hub.with_control_policy(control_policy);
      self
   }

   /// Declare resize adoption on the hub; see `NeuronHub::declare_resize_adoption`.
   pub fn with_resize_adoption(mut self, timeout_seconds: u16) -> io::Result<Self>
   {
      self.hub.declare_resize_adoption(timeout_seconds)?;
      Ok(self)
   }

   pub fn with_credentials_refresh_ack(mut self) -> Self
   {
      self.hub = self.hub.with_credentials_refresh_ack();
      self
   }

   pub fn with_auto_acks(self) -> Self
   {
      self.with_credentials_refresh_ack()
   }

   pub fn parameters(&self) -> &ContainerParameters
   {
      &self.hub.parameters
   }
}

impl<D> TokioNeuron<D>
where
   D: Dispatch + Send + 'static,
{
   fn attach<E>(self, sink: ReactorSink<E>) -> TokioNeuronHandle
   where
      E: Send + 'static,
   {
      Self::attach_io(self.hub, self.reader, self.writer, self.listener, sink)
   }

   fn attach_io<E>(
      hub: NeuronHub<D>,
      reader: impl AsyncRead + Unpin + Send + 'static,
      writer: impl AsyncWrite + Unpin + Send + 'static,
      listener: Option<StdUnixListener>,
      sink: ReactorSink<E>,
   ) -> TokioNeuronHandle
   where
      E: Send + 'static,
   {
      let parameters = hub.parameters.clone();
      let (command_tx, command_rx) = mpsc::channel(4);
      let reader: BoxedReader = Box::new(reader);
      let writer: BoxedWriter = Box::new(writer);
      tokio::spawn(async move {
         if let Err(error) = Self::run(hub, reader, writer, listener, command_rx, sink.clone()).await
         {
            let _ = sink.error(error);
         }
      });
      TokioNeuronHandle {
         parameters,
         command_tx,
         ready_sent: false,
         runtime_ready_sent: false,
      }
   }

   // Applies one command to the hub. Frames it produces stay queued for the
   // caller to write; a resize answer returns its completion, which the
   // caller sends once the answer is written.
   fn apply_command(hub: &mut NeuronHub<D>, command: Command) -> io::Result<Option<Completion>>
   {
      match command
      {
         Command::Ready =>
         {
            hub.queue_ready()?;
            Ok(None)
         }
         Command::RuntimeReady =>
         {
            hub.queue_runtime_ready();
            Ok(None)
         }
         Command::CredentialFailing(kind, name, generation, reason) =>
         {
            // A full list refuses one report; the connection goes on.
            if let Err(error) = hub.queue_credential_failing(kind, &name, generation, &reason)
            {
               hub.log_refused_credential_failure(&error);
            }
            Ok(None)
         }
         Command::DeclarePairingHandover =>
         {
            hub.queue_pairing_handover_declaration();
            Ok(None)
         }
         Command::ConfirmPairingHandover(retiring) =>
         {
            hub.queue_pairing_handover_confirmation(retiring)?;
            Ok(None)
         }
         Command::ReportCousinProgress(progress) =>
         {
            hub.queue_cousin_progress(&progress)?;
            Ok(None)
         }
         Command::Resize(answer, done) =>
         {
            let result = match answer
            {
               ResizeAnswer::Adopt(id, cores, millis, memory, storage) =>
                  hub.adopt_resource_delta(id, cores, millis, memory, storage),
               ResizeAnswer::Defer(id, reason, code) => hub.defer_resource_delta(id, &reason, code),
               ResizeAnswer::Reject(id, reason, code) => hub.reject_resource_delta(id, &reason, code),
            };
            // A stale delta ID concerns this caller only.
            if let Err(error) = result
            {
               let _ = done.send(Err(error));
               return Ok(None);
            }
            Ok(Some(done))
         }
      }
   }

   async fn run<E>(
      mut hub: NeuronHub<D>,
      mut reader: BoxedReader,
      mut writer: BoxedWriter,
      listener: Option<StdUnixListener>,
      mut command_rx: mpsc::Receiver<Command>,
      sink: ReactorSink<E>,
   ) -> io::Result<()>
   where
      E: Send + 'static,
   {
      let listener = match listener
      {
         Some(listener) =>
         {
            listener.set_nonblocking(true)?;
            Some(UnixListener::from_std(listener)?)
         }
         None => None,
      };
      let mut decoder = FrameDecoder::default();
      let mut read_buffer = [0; READ_BUFFER_BYTES];
      let mut commands_open = true;
      // Resize completions whose answers were lost with the Neuron; they
      // complete once the replay to the next Neuron is written.
      let mut held: Vec<Completion> = Vec::new();
      // Frames produced while disconnected, for the next Neuron, and their
      // encoded size (bounded by MAX_HELD_FRAME_BYTES).
      let mut held_frames: Vec<MessageFrame> = Vec::new();
      let mut held_bytes = 0usize;
      loop
      {
         let lost = loop
         {
            tokio::select!
            {
               maybe_command = command_rx.recv(), if commands_open =>
               {
                  let Some(command) = maybe_command else {
                     commands_open = false;
                     continue;
                  };
                  let completion = Self::apply_command(&mut hub, command)?;
                  if let Err(error) = write_frames(&mut writer, hub.drain_outbound_bytes()?).await
                  {
                     held.extend(completion);
                     break Some(error);
                  }
                  if let Some(done) = completion
                  {
                     let _ = done.send(Ok(hub.parameters.clone()));
                  }
               }
               // Select only on the cancellation-safe read. Once a frame has
               // been consumed, a command must not interrupt a partial write.
               read = reader.read(&mut read_buffer) =>
               {
                  let count = match read
                  {
                     Ok(0) => break None,
                     Ok(count) => count,
                     Err(error) => break Some(error),
                  };

                  let frames = hub.handle_bytes(&mut decoder, &read_buffer[..count])?;
                  if let Err(error) = write_frames(&mut writer, frames).await
                  {
                     break Some(error);
                  }
                  if hub.shutdown_requested()
                  {
                     let _ = sink.neuron(NeuronEvent::Shutdown);
                     return Ok(());
                  }
               }
            }
         };

         // A Neuron that closed the stream can have sent frames before: a
         // failed write must not lose them.
         if lost.as_ref().is_some_and(neuron_connection_lost)
         {
            while !hub.shutdown_requested()
            {
               match reader.read(&mut read_buffer).await
               {
                  Ok(0) | Err(_) => break,
                  Ok(count) => drop(hub.handle_bytes(&mut decoder, &read_buffer[..count])?),
               }
            }
         }

         // A reply to the frames read with stop can fail on a stream the
         // Neuron has already closed: stop still ends the reactor, without
         // re-attaching.
         if hub.shutdown_requested() && lost.as_ref().map_or(true, neuron_connection_lost)
         {
            let _ = sink.neuron(NeuronEvent::Shutdown);
            return Ok(());
         }

         // The stream is gone. Without a listener that is the end; an error
         // other than a lost connection is the reactor's.
         let listener = match (&listener, lost)
         {
            (_, Some(error)) if !neuron_connection_lost(&error) => return Err(error),
            (Some(listener), _) => listener,
            (None, Some(error)) => return Err(error),
            (None, None) =>
            {
               let _ = sink.neuron(NeuronEvent::Closed);
               return Ok(());
            }
         };

         // Re-attach: drop the lost stream and its partial frame, keep
         // serving commands, and wait for the restarted Neuron.
         drop(reader);
         drop(writer);
         decoder = FrameDecoder::default();
         let stream = loop
         {
            tokio::select!
            {
               maybe_command = command_rx.recv(), if commands_open =>
               {
                  match maybe_command
                  {
                     Some(command) =>
                     {
                        let completion = Self::apply_command(&mut hub, command)?;
                        // The replay carries ready and runtimeReady; cousin
                        // progress was for the connection that is gone.
                        let frames: Vec<MessageFrame> = hub
                           .drain_outbound()
                           .into_iter()
                           .filter(|frame| {
                              !matches!(
                                 frame.topic,
                                 ContainerTopic::Healthy | ContainerTopic::RuntimeReady | ContainerTopic::CousinProgress
                              )
                           })
                           .collect();
                        match hold_frames(&mut held_frames, &mut held_bytes, frames)
                        {
                           Ok(()) => held.extend(completion),
                           Err(error) =>
                           {
                              if let Some(done) = completion
                              {
                                 let _ = done.send(Err(error));
                              }
                           }
                        }
                     }
                     None => commands_open = false,
                  }
               }
               accepted = listener.accept() =>
               {
                  match accepted
                  {
                     Ok((stream, _)) => break stream,
                     Err(error)
                        if matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted) => {}
                     Err(error) => return Err(error),
                  }
               }
            }
         };
         let (new_reader, new_writer) = stream.into_split();
         reader = Box::new(new_reader);
         writer = Box::new(new_writer);

         // The replay carries the latest ready frames, resize answer and
         // runtimeReady; frames queued while disconnected follow it, minus
         // the ones the replay already holds. Credential failures and the
         // pairing handover declaration wait for the new Neuron's pong; a
         // handover confirmation and cousin progress were for the lost one.
         let mut frames = hub.reattach_frames()?;
         let ready_replayed = frames.iter().any(|frame| frame.topic == ContainerTopic::Healthy);
         held_bytes = 0;
         frames.extend(held_frames.drain(..).chain(hub.drain_outbound()).filter(|frame| {
            !matches!(
               frame.topic,
               ContainerTopic::Healthy
                  | ContainerTopic::RuntimeReady
                  | ContainerTopic::CredentialFailing
                  | ContainerTopic::PairingHandover
                  | ContainerTopic::CousinProgress
            )
               && !(ready_replayed && frame.topic == ContainerTopic::ResourceDelta)
         }));
         if let Err(error) = write_frames(&mut writer, encode_message_frames(&frames)?).await
         {
            if !neuron_connection_lost(&error)
            {
               return Err(error);
            }
            // The new Neuron went away too: the read sees it and re-attaches.
            continue;
         }
         for done in held.drain(..)
         {
            let _ = done.send(Ok(hub.parameters.clone()));
         }
         let _ = sink.neuron(NeuronEvent::Reattached);
      }
   }
}

impl TokioNeuronHandle
{
   pub fn parameters(&self) -> &ContainerParameters
   {
      &self.parameters
   }

   async fn resize(&mut self, answer: ResizeAnswer) -> io::Result<()>
   {
      let closed = || io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed");
      let (done, result) = oneshot::channel();
      self.command_tx.send(Command::Resize(answer, done)).await.map_err(|_| closed())?;
      self.parameters = result.await.map_err(|_| closed())??;
      Ok(())
   }

   /// Complete a resize after dispatch returns. Success means the reactor
   /// has written the answer, even when the Neuron sends no further frames.
   pub async fn adopt_resource_delta(
      &mut self, delta_id: u64, logical_cores: u16, cpu_millis: u32, memory_mb: u32, storage_mb: u32,
   ) -> io::Result<()>
   {
      self.resize(ResizeAnswer::Adopt(delta_id, logical_cores, cpu_millis, memory_mb, storage_mb)).await
   }

   pub async fn defer_resource_delta(
      &mut self, delta_id: u64, reason: &str, code: ResourceDeltaReasonCode,
   ) -> io::Result<()>
   {
      self.resize(ResizeAnswer::Defer(delta_id, reason.to_owned(), code)).await
   }

   pub async fn reject_resource_delta(
      &mut self, delta_id: u64, reason: &str, code: ResourceDeltaReasonCode,
   ) -> io::Result<()>
   {
      self.resize(ResizeAnswer::Reject(delta_id, reason.to_owned(), code)).await
   }

   pub async fn ready(&mut self) -> io::Result<()>
   {
      if self.ready_sent
      {
         return Ok(());
      }

      self.command_tx
         .send(Command::Ready)
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))?;
      self.ready_sent = true;
      Ok(())
   }

   pub async fn runtime_ready(&mut self) -> io::Result<()>
   {
      if self.runtime_ready_sent
      {
         return Ok(());
      }

      self.command_tx
         .send(Command::RuntimeReady)
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))?;
      self.runtime_ready_sent = true;
      Ok(())
   }

   /// See `NeuronHub::report_credential_failing`.
   pub async fn report_credential_failing(
      &mut self, kind: CredentialKind, name: &str, generation: u64, reason: &str,
   ) -> io::Result<()>
   {
      // A malformed report fails here, not in the reactor.
      build_credential_failing_payload(kind, name, generation, reason)?;
      self.command_tx
         .send(Command::CredentialFailing(kind, name.to_owned(), generation, reason.to_owned()))
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))
   }

   /// See `NeuronHub::declare_pairing_handover`. The notices reach the hub's
   /// `Dispatch`, like every other frame.
   pub async fn declare_pairing_handover(&mut self) -> io::Result<()>
   {
      self.command_tx
         .send(Command::DeclarePairingHandover)
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))
   }

   /// See `NeuronHub::confirm_pairing_handover`.
   pub async fn confirm_pairing_handover(&mut self, retiring: U128) -> io::Result<()>
   {
      // A zero secret fails here, not in the reactor.
      build_pairing_handover_confirm_payload(retiring)?;
      self.command_tx
         .send(Command::ConfirmPairingHandover(retiring))
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))
   }

   /// See `NeuronHub::report_cousin_progress`. The fleet notices reach the
   /// hub's `Dispatch`, like every other frame.
   pub async fn report_cousin_progress(&mut self, progress: CousinProgress) -> io::Result<()>
   {
      // A malformed report fails here, not in the reactor.
      build_cousin_progress_payload(&progress)?;
      self.command_tx
         .send(Command::ReportCousinProgress(progress))
         .await
         .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "neuron reactor closed"))
   }
}

// Holds `frames` for the next Neuron unless that would pass
// MAX_HELD_FRAME_BYTES; then the send fails and none of them is held.
fn hold_frames(held: &mut Vec<MessageFrame>, held_bytes: &mut usize, frames: Vec<MessageFrame>) -> io::Result<()>
{
   let bytes: usize = encode_message_frames(&frames)?.iter().map(Vec::len).sum();
   if bytes > MAX_HELD_FRAME_BYTES - *held_bytes
   {
      return Err(io::Error::new(
         io::ErrorKind::OutOfMemory,
         "frames held for the next Neuron would exceed MAX_HELD_FRAME_BYTES",
      ));
   }
   *held_bytes += bytes;
   held.extend(frames);
   Ok(())
}

async fn write_frames(
   writer: &mut (impl AsyncWrite + Unpin),
   frames: Vec<Vec<u8>>,
) -> io::Result<()>
{
   for frame in frames
   {
      writer.write_all(&frame).await?;
   }

   Ok(())
}

#[cfg(test)]
mod tests
{
   use std::os::fd::IntoRawFd;
   use std::os::unix::net::UnixStream as StdUnixStream;

   use crate::{build_message_frame, build_ready_frame, build_runtime_ready_frame, DefaultDispatch, ResizeAdoptionDeclaration};

   use super::*;

   #[derive(Clone, Copy, Debug, Eq, PartialEq)]
   enum AppEvent
   {
      ProbeReady,
   }

   #[tokio::test(flavor = "current_thread")]
   async fn late_resize_answers_flush_without_more_neuron_traffic()
   {
      use crate::{ResourceDelta, ResourceDeltaReasonCode};
      use tokio::time::{timeout, Duration};

      struct Defer;
      impl Dispatch for Defer
      {
         fn begin_shutdown(&mut self, _: &mut NeuronHub<Self>) {}
         fn resource_delta(&mut self, hub: &mut NeuronHub<Self>, delta: ResourceDelta)
         {
            hub.defer_resource_delta(delta.delta_id, "workers quiescing", ResourceDeltaReasonCode::Unspecified).unwrap();
         }
      }

      let request = include_bytes!("../../fixtures/frame.resource_delta.request_dedicated.bin");
      let deferred = include_bytes!("../../fixtures/frame.resource_delta.deferred.bin");
      let adopted = include_bytes!("../../fixtures/frame.resource_delta.adopted.bin");
      let rejected = include_bytes!("../../fixtures/frame.resource_delta.rejected_below_allocated.bin");
      let hub = NeuronHub::new_without_transport(ContainerParameters::default(), Defer).unwrap()
         .with_resize_adoption(45).unwrap();
      let (transport, mut peer) = tokio::io::duplex(rejected.len());
      let (reader, writer) = tokio::io::split(transport);
      let reactor = TokioReactor::<()>::new();
      let mut handle = TokioNeuron::attach_io(hub, reader, writer, None, reactor.sink());

      timeout(Duration::from_secs(2), async {
         peer.write_all(request).await.unwrap();
         // The two replies exceed the buffer. Sending a readiness command
         // while the second write is blocked must preserve both frames.
         peer.write_all(request).await.unwrap();
         tokio::task::yield_now().await;
         handle.runtime_ready().await.unwrap();
         tokio::task::yield_now().await;
         let mut bytes = vec![0; deferred.len()];
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, deferred);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, deferred);

         let ready = build_runtime_ready_frame().unwrap();
         bytes.resize(ready.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, ready);

         // A stale completion must not terminate the reactor or emit a frame.
         assert_eq!(handle.adopt_resource_delta(40, 5, 5000, 2048, 8192).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData);
         handle.adopt_resource_delta(41, 5, 5000, 2048, 8192).await.unwrap();
         assert_eq!(handle.parameters().logical_cores, 5);
         bytes.resize(adopted.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, adopted);

         // A retry gets the latest answer, without dispatching again.
         peer.write_all(request).await.unwrap();
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, adopted);
         handle.defer_resource_delta(41, "workers quiescing", ResourceDeltaReasonCode::Unspecified).await.unwrap();
         bytes.resize(deferred.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, deferred);
         handle.reject_resource_delta(41, "storage below allocated", ResourceDeltaReasonCode::BelowAllocated).await.unwrap();
         bytes.resize(rejected.len(), 0);
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, rejected);
      }).await.expect("late resize answer was not flushed");
   }

   // The reports go through the reactor, which must outlive a full list.
   #[tokio::test(flavor = "current_thread")]
   async fn full_credential_failure_list_does_not_stop_the_reactor()
   {
      use tokio::time::{timeout, Duration};

      let hub = NeuronHub::new_without_transport(ContainerParameters::default(), DefaultDispatch).unwrap();
      let (transport, mut peer) = tokio::io::duplex(1024);
      let (reader, writer) = tokio::io::split(transport);
      let reactor = TokioReactor::<()>::new();
      let mut handle = TokioNeuron::attach_io(hub, reader, writer, None, reactor.sink());

      timeout(Duration::from_secs(5), async {
         for index in 0..crate::CREDENTIAL_FAILURE_MAX_REPORTS + 2
         {
            handle.report_credential_failing(CredentialKind::Api, &format!("token-{index}"), 1, "HTTP 401").await.unwrap();
         }
         handle.runtime_ready().await.unwrap();
         let expected = [
            build_message_frame(crate::ContainerTopic::Ping, &[]).unwrap(),
            build_runtime_ready_frame().unwrap(),
         ]
         .concat();
         let mut bytes = vec![0u8; expected.len()];
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, expected);
      }).await.expect("the reactor stopped at the refused report");
   }

   #[tokio::test(flavor = "current_thread")]
   async fn pairing_handover_goes_through_the_reactor_and_is_declared_again_after_reattach()
   {
      use tokio::time::{timeout, Duration};

      struct Handover(mpsc::UnboundedSender<U128>);
      impl Dispatch for Handover
      {
         fn begin_shutdown(&mut self, _: &mut NeuronHub<Self>) {}
         fn pairing_handover(&mut self, _: &mut NeuronHub<Self>, retiring: U128, _: U128, _: u32)
         {
            self.0.send(retiring).unwrap();
         }
      }
      async fn expect_bytes(peer: &mut (impl AsyncRead + Unpin), expected: &[u8])
      {
         let mut bytes = vec![0u8; expected.len()];
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, expected);
      }

      let ping = build_message_frame(crate::ContainerTopic::Ping, &[]).unwrap();
      let capable = include_bytes!("../../fixtures/frame.pong.capabilities_handover.bin");
      let declare = include_bytes!("../../fixtures/frame.pairing_handover.declare.bin");
      let notice = include_bytes!("../../fixtures/frame.pairing_handover.notice.bin");
      let confirm = include_bytes!("../../fixtures/frame.pairing_handover.confirm.bin");

      let nanos = std::time::SystemTime::now()
         .duration_since(std::time::UNIX_EPOCH)
         .unwrap()
         .as_nanos();
      let path = std::env::temp_dir().join(format!("prodigy-sdk-handover-{}-{nanos}.sock", std::process::id()));
      let listener = StdUnixListener::bind(&path).unwrap();
      let (notices, mut noticed) = mpsc::unbounded_channel();
      let hub = NeuronHub::new_without_transport(ContainerParameters::default(), Handover(notices)).unwrap();
      let (transport, mut peer) = tokio::io::duplex(1024);
      let (reader, writer) = tokio::io::split(transport);
      let mut reactor = TokioReactor::<()>::new();
      let mut handle = TokioNeuron::attach_io(hub, reader, writer, Some(listener), reactor.sink());

      timeout(Duration::from_secs(5), async {
         assert!(handle.confirm_pairing_handover(U128::default()).await.is_err());
         handle.declare_pairing_handover().await.unwrap();
         expect_bytes(&mut peer, &ping).await;
         peer.write_all(capable).await.unwrap();
         expect_bytes(&mut peer, declare).await;
         peer.write_all(notice).await.unwrap();
         let retiring = noticed.recv().await.unwrap();
         handle.confirm_pairing_handover(retiring).await.unwrap();
         expect_bytes(&mut peer, confirm).await;

         // A confirmation given while no Neuron is connected is dropped.
         drop(peer);
         tokio::task::yield_now().await;
         handle.confirm_pairing_handover(retiring).await.unwrap();
         tokio::time::sleep(Duration::from_millis(20)).await;
         let mut restarted = UnixStream::connect(&path).await.unwrap();
         expect_bytes(&mut restarted, &ping).await;
         restarted.write_all(capable).await.unwrap();
         expect_bytes(&mut restarted, declare).await;
         assert!(matches!(
            reactor.next().await.unwrap().unwrap(),
            ReactorEvent::Neuron(NeuronEvent::Reattached)
         ));
      }).await.expect("the handover did not go through the reactor");
      std::fs::remove_file(&path).unwrap();
   }

   #[tokio::test(flavor = "current_thread")]
   async fn cousin_progress_goes_through_the_reactor_only_after_this_connections_fleet_notice()
   {
      use crate::{CousinStreamState, FleetClusters};
      use tokio::time::{timeout, Duration};

      struct Fleet(mpsc::UnboundedSender<FleetClusters>);
      impl Dispatch for Fleet
      {
         fn begin_shutdown(&mut self, _: &mut NeuronHub<Self>) {}
         fn fleet_clusters(&mut self, _: &mut NeuronHub<Self>, notice: FleetClusters)
         {
            self.0.send(notice).unwrap();
         }
      }

      let notice = include_bytes!("../../fixtures/frame.fleet_clusters.three.bin");
      let sending = include_bytes!("../../fixtures/frame.cousin_progress.sending.bin");
      let progress = CousinProgress {
         from_tag: 23,
         to_tag: 7,
         state: CousinStreamState::Streaming,
         bytes_behind: 0x1112_1314_1516_1718,
         oldest_waiting_ms: 1500,
      };
      // Sent only if a report slips through where none may.
      let stray = CousinProgress { state: CousinStreamState::Waiting, ..progress };

      let nanos = std::time::SystemTime::now()
         .duration_since(std::time::UNIX_EPOCH)
         .unwrap()
         .as_nanos();
      let path = std::env::temp_dir().join(format!("prodigy-sdk-fleet-{}-{nanos}.sock", std::process::id()));
      let listener = StdUnixListener::bind(&path).unwrap();
      let (notices, mut noticed) = mpsc::unbounded_channel();
      let hub = NeuronHub::new_without_transport(ContainerParameters::default(), Fleet(notices)).unwrap();
      let (transport, mut peer) = tokio::io::duplex(1024);
      let (reader, writer) = tokio::io::split(transport);
      let mut reactor = TokioReactor::<()>::new();
      let mut handle = TokioNeuron::attach_io(hub, reader, writer, Some(listener), reactor.sink());

      timeout(Duration::from_secs(5), async {
         assert!(handle.report_cousin_progress(CousinProgress { to_tag: 23, ..progress }).await.is_err());
         handle.report_cousin_progress(stray).await.unwrap();
         tokio::time::sleep(Duration::from_millis(20)).await;
         let mut bytes = vec![0u8; sending.len()];
         peer.write_all(notice).await.unwrap();
         assert_eq!(noticed.recv().await.unwrap().local_tag, 23);
         handle.report_cousin_progress(progress).await.unwrap();
         peer.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, sending);

         // A report given while no Neuron is connected is dropped, and so is
         // one before the new connection's notice.
         drop(peer);
         tokio::time::sleep(Duration::from_millis(20)).await;
         handle.report_cousin_progress(stray).await.unwrap();
         tokio::time::sleep(Duration::from_millis(20)).await;
         let mut restarted = UnixStream::connect(&path).await.unwrap();
         assert!(matches!(
            reactor.next().await.unwrap().unwrap(),
            ReactorEvent::Neuron(NeuronEvent::Reattached)
         ));
         handle.report_cousin_progress(stray).await.unwrap();
         tokio::time::sleep(Duration::from_millis(20)).await;
         restarted.write_all(notice).await.unwrap();
         noticed.recv().await.unwrap();
         handle.report_cousin_progress(progress).await.unwrap();
         restarted.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, sending);
      }).await.expect("cousin progress did not go through the reactor");
      std::fs::remove_file(&path).unwrap();
   }

   #[tokio::test(flavor = "current_thread")]
   async fn reactor_reattaches_through_the_listener_and_replays_readiness()
   {
      use tokio::time::{timeout, Duration};

      let nanos = std::time::SystemTime::now()
         .duration_since(std::time::UNIX_EPOCH)
         .unwrap()
         .as_nanos();
      let path = std::env::temp_dir().join(format!("prodigy-sdk-tokio-{}-{nanos}.sock", std::process::id()));
      let listener = StdUnixListener::bind(&path).unwrap();
      let (container_end, neuron_end) = StdUnixStream::pair().unwrap();
      neuron_end.set_nonblocking(true).unwrap();
      let parameters = ContainerParameters {
         neuron_fd: container_end.into_raw_fd(),
         ..ContainerParameters::default()
      };

      let mut reactor = TokioReactor::<()>::new();
      let mut neuron = reactor.attach_neuron(
         TokioNeuron::new(parameters, DefaultDispatch).unwrap().with_neuron_listener(Some(listener)),
      );
      let mut neuron_stream = UnixStream::from_std(neuron_end).unwrap();
      let replay = [
         build_ready_frame(&ResizeAdoptionDeclaration::default()).unwrap(),
         build_runtime_ready_frame().unwrap(),
      ]
      .concat();
      let ping = build_message_frame(crate::ContainerTopic::Ping, &[]).unwrap();

      timeout(Duration::from_secs(5), async {
         neuron.ready().await.unwrap();
         neuron.runtime_ready().await.unwrap();
         let mut bytes = vec![0u8; replay.len()];
         neuron_stream.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, replay);

         // The Neuron dies three bytes into a frame and restarts.
         neuron_stream.write_all(&ping[..3]).await.unwrap();
         drop(neuron_stream);
         let mut restarted = UnixStream::connect(&path).await.unwrap();
         restarted.read_exact(&mut bytes).await.unwrap();
         assert_eq!(bytes, replay);
         match reactor.next().await.unwrap().unwrap()
         {
            ReactorEvent::Neuron(NeuronEvent::Reattached) => {}
            event => panic!("unexpected reactor event: {event:?}"),
         }

         // The new stream starts at a frame boundary and is served.
         restarted.write_all(&ping).await.unwrap();
         let mut echoed = vec![0u8; ping.len()];
         restarted.read_exact(&mut echoed).await.unwrap();
         assert_eq!(echoed, ping);

         restarted
            .write_all(&build_message_frame(crate::ContainerTopic::Stop, &[]).unwrap())
            .await
            .unwrap();
         match reactor.next().await.unwrap().unwrap()
         {
            ReactorEvent::Neuron(NeuronEvent::Shutdown) => {}
            event => panic!("unexpected reactor event: {event:?}"),
         }
      })
      .await
      .expect("the reactor did not re-attach");
      std::fs::remove_file(&path).unwrap();
   }

   #[tokio::test(flavor = "current_thread")]
   async fn reactor_does_not_reattach_when_the_stop_batch_reply_hits_a_lost_stream()
   {
      use tokio::time::{timeout, Duration};

      let nanos = std::time::SystemTime::now()
         .duration_since(std::time::UNIX_EPOCH)
         .unwrap()
         .as_nanos();
      let path = std::env::temp_dir().join(format!("prodigy-sdk-tokio-stop-{}-{nanos}.sock", std::process::id()));
      let listener = StdUnixListener::bind(&path).unwrap();
      let (container_end, neuron_end) = StdUnixStream::pair().unwrap();
      neuron_end.set_nonblocking(true).unwrap();
      let parameters = ContainerParameters {
         neuron_fd: container_end.into_raw_fd(),
         ..ContainerParameters::default()
      };

      let mut reactor = TokioReactor::<()>::new();
      let _neuron = reactor.attach_neuron(
         TokioNeuron::new(parameters, DefaultDispatch).unwrap().with_neuron_listener(Some(listener)),
      );
      let mut neuron_stream = UnixStream::from_std(neuron_end).unwrap();

      // A ping and stop arrive together and the Neuron is gone before the
      // ping's reply is written: the failed write follows stop, so it is the
      // end, not a reason to wait for a restarted Neuron.
      let mut frames = build_message_frame(crate::ContainerTopic::Ping, &[]).unwrap();
      frames.extend(build_message_frame(crate::ContainerTopic::Stop, &[]).unwrap());
      neuron_stream.write_all(&frames).await.unwrap();
      drop(neuron_stream);
      let event = timeout(Duration::from_secs(5), reactor.next())
         .await
         .expect("the reactor waited to re-attach after stop");
      match event.unwrap().unwrap()
      {
         ReactorEvent::Neuron(NeuronEvent::Shutdown) => {}
         event => panic!("unexpected reactor event: {event:?}"),
      }
      std::fs::remove_file(&path).unwrap();
   }

   #[tokio::test(flavor = "current_thread")]
   async fn reactor_reads_what_the_neuron_sent_before_it_closed()
   {
      use tokio::time::{timeout, Duration};

      let (container_end, neuron_end) = StdUnixStream::pair().unwrap();
      neuron_end.set_nonblocking(true).unwrap();
      let parameters = ContainerParameters {
         neuron_fd: container_end.into_raw_fd(),
         ..ContainerParameters::default()
      };
      let mut neuron_stream = UnixStream::from_std(neuron_end).unwrap();

      // More than one read, so the answer to the ping fails before stop is
      // read.
      let mut frames = build_message_frame(crate::ContainerTopic::Ping, &[]).unwrap();
      frames.extend(build_message_frame(crate::ContainerTopic::Message, &[0; READ_BUFFER_BYTES + 100]).unwrap());
      frames.extend(build_message_frame(crate::ContainerTopic::Stop, &[]).unwrap());
      neuron_stream.write_all(&frames).await.unwrap();
      drop(neuron_stream);

      let mut reactor = TokioReactor::<()>::new();
      let _neuron = reactor.attach_neuron(TokioNeuron::new(parameters, DefaultDispatch).unwrap());
      let event = timeout(Duration::from_secs(5), reactor.next()).await.expect("no event at the end of the stream");
      match event.unwrap().unwrap()
      {
         ReactorEvent::Neuron(NeuronEvent::Shutdown) => {}
         event => panic!("unexpected reactor event: {event:?}"),
      }
   }

   #[test]
   fn frames_held_while_disconnected_are_bounded()
   {
      let frame = |bytes: usize| MessageFrame {
         topic: crate::ContainerTopic::Statistics,
         payload: vec![0; bytes],
      };
      let encoded = |frame: &MessageFrame| build_message_frame(frame.topic, &frame.payload).unwrap().len();
      let mut held = Vec::new();
      let mut held_bytes = 0;
      let big = frame(MAX_HELD_FRAME_BYTES / 2);
      let big_bytes = encoded(&big);
      hold_frames(&mut held, &mut held_bytes, vec![big]).unwrap();
      assert_eq!(held_bytes, big_bytes);

      // Exactly to the bound is held; one more byte fails and holds nothing.
      let fill = MAX_HELD_FRAME_BYTES - big_bytes;
      let mut rest = frame(fill);
      while encoded(&rest) > fill
      {
         rest.payload.pop();
      }
      let over = frame(rest.payload.len() + 16);
      let error = hold_frames(&mut held, &mut held_bytes, vec![over]).unwrap_err();
      assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
      assert_eq!((held.len(), held_bytes), (1, big_bytes));
      let rest_bytes = encoded(&rest);
      hold_frames(&mut held, &mut held_bytes, vec![rest]).unwrap();
      assert_eq!(held_bytes, big_bytes + rest_bytes);
      assert!(held_bytes <= MAX_HELD_FRAME_BYTES);
      assert_eq!(hold_frames(&mut held, &mut held_bytes, vec![frame(64)]).unwrap_err().kind(), io::ErrorKind::OutOfMemory);
      assert_eq!(held.len(), 2);
   }

   #[tokio::test(flavor = "current_thread")]
   async fn reactor_without_a_listener_reports_closed()
   {
      let (container_end, neuron_end) = StdUnixStream::pair().unwrap();
      let parameters = ContainerParameters {
         neuron_fd: container_end.into_raw_fd(),
         ..ContainerParameters::default()
      };
      let mut reactor = TokioReactor::<()>::new();
      let _neuron = reactor.attach_neuron(TokioNeuron::new(parameters, DefaultDispatch).unwrap());
      drop(neuron_end);
      match reactor.next().await.unwrap().unwrap()
      {
         ReactorEvent::Neuron(NeuronEvent::Closed) => {}
         event => panic!("unexpected reactor event: {event:?}"),
      }
   }

   #[tokio::test(flavor = "current_thread")]
   async fn reactor_receives_app_and_neuron_events()
   {
      let (container_end, neuron_end) = StdUnixStream::pair().unwrap();
      neuron_end.set_nonblocking(true).unwrap();

      let parameters = ContainerParameters {
         neuron_fd: container_end.into_raw_fd(),
         ..ContainerParameters::default()
      };

      let mut reactor = TokioReactor::new();
      let mut neuron = reactor.attach_neuron(TokioNeuron::new(parameters, DefaultDispatch).unwrap());
      let mut neuron_stream = UnixStream::from_std(neuron_end).unwrap();

      reactor.once(AppEvent::ProbeReady, async { Ok::<_, io::Error>(()) });

      match reactor.next().await.unwrap().unwrap()
      {
         ReactorEvent::App(AppEvent::ProbeReady) =>
         {
            neuron.ready().await.unwrap();
         }
         event => panic!("unexpected reactor event: {event:?}"),
      }

      let ready = build_ready_frame(&ResizeAdoptionDeclaration::default()).unwrap();
      let mut bytes = vec![0u8; ready.len()];
      neuron_stream.read_exact(&mut bytes).await.unwrap();
      assert_eq!(bytes, ready);

      neuron.runtime_ready().await.unwrap();
      neuron.runtime_ready().await.unwrap();
      let runtime_ready = build_runtime_ready_frame().unwrap();
      let mut bytes = vec![0u8; runtime_ready.len()];
      neuron_stream.read_exact(&mut bytes).await.unwrap();
      assert_eq!(bytes, runtime_ready);

      neuron_stream
         .write_all(&build_message_frame(crate::ContainerTopic::Stop, &[]).unwrap())
         .await
         .unwrap();

      match reactor.next().await.unwrap().unwrap()
      {
         ReactorEvent::Neuron(NeuronEvent::Shutdown) =>
         {
         }
         event => panic!("unexpected reactor event: {event:?}"),
      }
   }
}
