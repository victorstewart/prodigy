// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::OnceLock;
use std::time::Instant;

use crate::aegis::{
   decode_frame_header,
   AegisSession,
   AEGIS_MAX_FRAME_BYTES,
   AEGIS_MIN_FRAME_BYTES,
};
use crate::{AdvertisementPairing, ContainerParameters, SubscriptionPairing, U128};

const INBOUND_COMPACT_THRESHOLD: usize = 4096;

/// One specific pairing. Prodigy draws a fresh secret for every pairing, so
/// the secret alone identifies it. While the pairing lives its endpoint can
/// move: the Brain then revokes the old address and activates the new one
/// under the same secret, and `PairingBook` ignores a revoke for an address
/// it no longer holds.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PairingKey
{
   pub secret: U128,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActivationAction
{
   RegisterAdvertiser(AdvertisementPairing),
   ConnectSubscriber(SubscriptionPairing),
   DeactivateAdvertiser(PairingKey),
   DeactivateSubscriber(PairingKey),
}

#[derive(Clone, Debug, Default)]
pub struct PairingBook
{
   advertisements: HashMap<PairingKey, AdvertisementPairing>,
   subscriptions: HashMap<PairingKey, SubscriptionPairing>,
   // Retiring subscription -> its replacement, while the book holds both.
   handovers: HashMap<PairingKey, PairingKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundMessage
{
   pub queued_at_ns: i64,
   pub plaintext: Vec<u8>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AegisStream
{
   pub session: AegisSession,
   pending_buffer: Vec<u8>,
   inbound_buffer: Vec<u8>,
   inbound_head: usize,
   inbound_queued_at_ns: VecDeque<i64>,
}

impl PairingKey
{
   pub fn from_advertisement(pairing: &AdvertisementPairing) -> Self
   {
      Self {
         secret: pairing.secret,
      }
   }

   pub fn from_subscription(pairing: &SubscriptionPairing) -> Self
   {
      Self {
         secret: pairing.secret,
      }
   }
}

impl PairingBook
{
   pub fn advertisements(&self) -> &HashMap<PairingKey, AdvertisementPairing>
   {
      &self.advertisements
   }

   pub fn subscriptions(&self) -> &HashMap<PairingKey, SubscriptionPairing>
   {
      &self.subscriptions
   }

   pub fn seed_from_parameters(&mut self, parameters: &ContainerParameters) -> Vec<ActivationAction>
   {
      let mut actions = Vec::with_capacity(
         parameters.advertisement_pairings.len() + parameters.subscription_pairings.len(),
      );

      for pairing in &parameters.advertisement_pairings
      {
         if let Some(action) = self.apply_advertisement_pairing(pairing.clone())
         {
            actions.push(action);
         }
      }

      for pairing in &parameters.subscription_pairings
      {
         if let Some(action) = self.apply_subscription_pairing(pairing.clone())
         {
            actions.push(action);
         }
      }

      actions
   }

   pub fn apply_advertisement_pairing(
      &mut self,
      pairing: AdvertisementPairing,
   ) -> Option<ActivationAction>
   {
      let key = PairingKey::from_advertisement(&pairing);
      if pairing.activate
      {
         // The Neuron replays held pairings after it (re)connects; only a new
         // or changed pairing is an action.
         if self.advertisements.get(&key) == Some(&pairing)
         {
            return None;
         }
         self.advertisements.insert(key, pairing.clone());
         return Some(ActivationAction::RegisterAdvertiser(pairing));
      }

      // A revoke names the endpoint it withdraws. One for an address this
      // book no longer holds is stale: the Brain withdraws a moved peer's
      // old address under the same secret and activates the new one.
      if self.advertisements.get(&key)?.address != pairing.address
      {
         return None;
      }
      self.advertisements.remove(&key);
      Some(ActivationAction::DeactivateAdvertiser(key))
   }

   pub fn apply_subscription_pairing(
      &mut self,
      pairing: SubscriptionPairing,
   ) -> Option<ActivationAction>
   {
      let key = PairingKey::from_subscription(&pairing);
      if pairing.activate
      {
         if self.subscriptions.get(&key) == Some(&pairing)
         {
            return None;
         }
         self.subscriptions.insert(key, pairing.clone());
         return Some(ActivationAction::ConnectSubscriber(pairing));
      }

      if self.subscriptions.get(&key)?.address != pairing.address
      {
         return None;
      }
      self.subscriptions.remove(&key);
      self.handovers.retain(|retiring, replacement| *retiring != key && *replacement != key);
      Some(ActivationAction::DeactivateSubscriber(key))
   }

   /// Records a `Dispatch::pairing_handover` notice. Returns false, and records
   /// nothing, if the book does not hold both subscriptions.
   pub fn apply_pairing_handover(&mut self, retiring: U128, replacement: U128) -> bool
   {
      let retiring = PairingKey { secret: retiring };
      let replacement = PairingKey {
         secret: replacement,
      };
      if !self.subscriptions.contains_key(&retiring) || !self.subscriptions.contains_key(&replacement)
      {
         return false;
      }
      self.handovers.insert(retiring, replacement);
      true
   }

   /// Whether new work belongs on another pairing: true from the handover
   /// notice until either side is revoked.
   pub fn is_retiring(&self, key: &PairingKey) -> bool
   {
      self.handovers.contains_key(key)
   }
}

impl AegisStream
{
   pub fn with_session(session: AegisSession) -> Self
   {
      Self {
         session,
         pending_buffer: Vec::new(),
         inbound_buffer: Vec::new(),
         inbound_head: 0,
         inbound_queued_at_ns: VecDeque::new(),
      }
   }

   pub fn from_advertisement(pairing: &AdvertisementPairing) -> Self
   {
      Self::with_session(AegisSession::from_advertisement(pairing))
   }

   pub fn from_subscription(pairing: &SubscriptionPairing) -> Self
   {
      Self::with_session(AegisSession::from_subscription(pairing))
   }

   pub fn pending_buffer(&self) -> &[u8]
   {
      &self.pending_buffer
   }

   pub fn take_pending_buffer(&mut self) -> Vec<u8>
   {
      std::mem::take(&mut self.pending_buffer)
   }

   pub fn pending_inbound_queued_timestamps(&self) -> usize
   {
      self.inbound_queued_at_ns.len()
   }

   pub fn pop_inbound_queued_timestamp(&mut self) -> Option<i64>
   {
      self.inbound_queued_at_ns.pop_front()
   }

   pub fn reset(&mut self)
   {
      self.session = AegisSession::default();
      self.pending_buffer.clear();
      self.inbound_buffer.clear();
      self.inbound_head = 0;
      self.inbound_queued_at_ns.clear();
   }

   pub fn queue_encrypted(&mut self, plaintext: &[u8]) -> io::Result<()>
   {
      let mut frame = Vec::new();
      self.session.encrypt_into(plaintext, &mut frame)?;
      self.pending_buffer.extend_from_slice(&frame);
      Ok(())
   }

   pub fn build_tfo_data(&self, aux: &[u8]) -> Vec<u8>
   {
      self.session.build_tfo_data(aux)
   }

   pub fn pairing_hash(&self) -> u64
   {
      self.session.pairing_hash()
   }

   pub fn push_inbound(&mut self, bytes: &[u8]) -> io::Result<()>
   {
      if self.inbound_head == self.inbound_buffer.len()
      {
         self.inbound_buffer.clear();
         self.inbound_head = 0;
      }

      self.inbound_buffer.extend_from_slice(bytes);
      self.stamp_queued_inbound_messages()
   }

   pub fn next_inbound_message(&mut self) -> io::Result<Option<InboundMessage>>
   {
      let complete_size = match self.peek_complete_frame_size()?
      {
         Some(size) => size,
         None => return Ok(None),
      };

      let frame = &self.inbound_buffer[self.inbound_head..(self.inbound_head + complete_size)];
      let plaintext = self.session.decrypt(frame)?;
      self.inbound_head += complete_size;
      let queued_at_ns = self
         .pop_inbound_queued_timestamp()
         .unwrap_or_else(monotonic_now_ns);
      self.compact_inbound_if_needed();

      Ok(Some(InboundMessage {
         queued_at_ns,
         plaintext,
      }))
   }

   pub fn stamp_queued_inbound_messages(&mut self) -> io::Result<()>
   {
      let complete_messages = self.count_complete_frames()?;
      while self.inbound_queued_at_ns.len() > complete_messages
      {
         self.inbound_queued_at_ns.pop_front();
      }

      if complete_messages > self.inbound_queued_at_ns.len()
      {
         let queued_at_ns = monotonic_now_ns();
         for _ in self.inbound_queued_at_ns.len()..complete_messages
         {
            self.inbound_queued_at_ns.push_back(queued_at_ns);
         }
      }

      Ok(())
   }

   fn peek_complete_frame_size(&self) -> io::Result<Option<usize>>
   {
      let available = &self.inbound_buffer[self.inbound_head..];
      if available.len() < std::mem::size_of::<u32>()
      {
         return Ok(None);
      }

      let size = u32::from_le_bytes(
         available[..4]
            .try_into()
            .map_err(|_| protocol_error("Aegis inbound frame size is truncated"))?,
      );
      let size = usize::try_from(size)
         .map_err(|_| protocol_error("Aegis inbound frame size exceeds usize"))?;
      if size < AEGIS_MIN_FRAME_BYTES || size > AEGIS_MAX_FRAME_BYTES
      {
         return Err(protocol_error("Aegis inbound frame size is outside the supported range"));
      }

      if available.len() < size
      {
         return Ok(None);
      }

      decode_frame_header(&available[..size])?;
      Ok(Some(size))
   }

   fn count_complete_frames(&self) -> io::Result<usize>
   {
      let mut count = 0usize;
      let available = &self.inbound_buffer[self.inbound_head..];
      let mut offset = 0usize;

      while (available.len() - offset) >= std::mem::size_of::<u32>()
      {
         let size = u32::from_le_bytes(
            available[offset..(offset + 4)]
               .try_into()
               .map_err(|_| protocol_error("Aegis inbound frame size is truncated"))?,
         );
         let size = usize::try_from(size)
            .map_err(|_| protocol_error("Aegis inbound frame size exceeds usize"))?;
         if size < AEGIS_MIN_FRAME_BYTES || size > AEGIS_MAX_FRAME_BYTES
         {
            return Err(protocol_error("Aegis inbound frame size is outside the supported range"));
         }

         if (available.len() - offset) < size
         {
            break;
         }

         decode_frame_header(&available[offset..(offset + size)])?;
         offset += size;
         count += 1;
      }

      Ok(count)
   }

   fn compact_inbound_if_needed(&mut self)
   {
      if self.inbound_head == 0
      {
         return;
      }

      if self.inbound_head == self.inbound_buffer.len()
      {
         self.inbound_buffer.clear();
         self.inbound_head = 0;
         return;
      }

      if self.inbound_head < INBOUND_COMPACT_THRESHOLD &&
         (self.inbound_head * 2) < self.inbound_buffer.len()
      {
         return;
      }

      self.inbound_buffer.copy_within(self.inbound_head.., 0);
      self.inbound_buffer.truncate(self.inbound_buffer.len() - self.inbound_head);
      self.inbound_head = 0;
   }
}

fn monotonic_now_ns() -> i64
{
   static START: OnceLock<Instant> = OnceLock::new();
   let start = START.get_or_init(Instant::now);
   let elapsed_ns = start.elapsed().as_nanos();
   elapsed_ns.min(i64::MAX as u128) as i64
}

fn protocol_error(message: impl Into<String>) -> io::Error
{
   io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests
{
   use super::*;
   use crate::aegis::{AegisRole, AegisSession};
   use crate::{ServiceRole, NO_SHARD_GROUP};

   fn advertisement_pairing() -> AdvertisementPairing
   {
      AdvertisementPairing {
         activate: true,
         role: ServiceRole::Clients,
         service_shard_group: 2,
         peer_shard_group: NO_SHARD_GROUP,
         port: 3210,
         secret: U128 { bytes: [0x31; 16] },
         address: U128 { bytes: [0x41; 16] },
         peer_application_name: "Gateway".into(),
      }
   }

   fn subscription_pairing() -> SubscriptionPairing
   {
      SubscriptionPairing {
         activate: true,
         role: ServiceRole::Clients,
         service_shard_group: 2,
         peer_shard_group: 2,
         port: 8123,
         secret: U128 { bytes: [0x51; 16] },
         address: U128 { bytes: [0x61; 16] },
         peer_application_name: "Inventory".into(),
      }
   }

   #[test]
   fn pairing_book_emits_activation_actions()
   {
      let mut book = PairingBook::default();
      let advertisement = advertisement_pairing();
      let subscription = subscription_pairing();

      assert_eq!(
         book.apply_advertisement_pairing(advertisement.clone()),
         Some(ActivationAction::RegisterAdvertiser(advertisement.clone())),
      );
      assert_eq!(
         book.apply_subscription_pairing(subscription.clone()),
         Some(ActivationAction::ConnectSubscriber(subscription.clone())),
      );

      let mut removed_advertisement = advertisement.clone();
      removed_advertisement.activate = false;
      let mut removed_subscription = subscription.clone();
      removed_subscription.activate = false;

      assert_eq!(
         book.apply_advertisement_pairing(removed_advertisement),
         Some(ActivationAction::DeactivateAdvertiser(PairingKey::from_advertisement(&advertisement))),
      );
      assert_eq!(
         book.apply_subscription_pairing(removed_subscription),
         Some(ActivationAction::DeactivateSubscriber(PairingKey::from_subscription(&subscription))),
      );
   }

   #[test]
   fn pairing_book_ignores_a_replayed_activation()
   {
      // The Neuron replays every startup pairing as a live frame after it
      // connects, and again after it restarts: one peer, one action.
      let advertisement = advertisement_pairing();
      let subscription = subscription_pairing();
      let parameters = ContainerParameters {
         advertisement_pairings: vec![advertisement.clone()],
         subscription_pairings: vec![subscription.clone()],
         ..ContainerParameters::default()
      };
      let mut book = PairingBook::default();
      assert_eq!(book.seed_from_parameters(&parameters).len(), 2);
      assert_eq!(book.apply_advertisement_pairing(advertisement.clone()), None);
      assert_eq!(book.apply_subscription_pairing(subscription.clone()), None);

      // A changed endpoint under the same secret replaces the entry.
      let mut moved = subscription.clone();
      moved.address = U128 { bytes: [0x62; 16] };
      assert_eq!(
         book.apply_subscription_pairing(moved.clone()),
         Some(ActivationAction::ConnectSubscriber(moved.clone())),
      );
      assert_eq!(book.subscriptions()[&PairingKey::from_subscription(&moved)], moved);
      let mut moved_port = advertisement.clone();
      moved_port.port = 3211;
      assert_eq!(
         book.apply_advertisement_pairing(moved_port.clone()),
         Some(ActivationAction::RegisterAdvertiser(moved_port)),
      );
   }

   #[test]
   fn pairing_book_ignores_a_revoke_for_an_old_endpoint()
   {
      // The Brain withdraws a re-attested container's old address with the
      // same secret, then activates the new one. A peer that already holds
      // the new endpoint (from its readiness replay) keeps it.
      let mut book = PairingBook::default();
      let subscription = subscription_pairing();
      let mut moved = subscription.clone();
      moved.address = U128 { bytes: [0x62; 16] };
      book.apply_subscription_pairing(moved.clone());
      let mut stale = subscription.clone();
      stale.activate = false;
      assert_eq!(book.apply_subscription_pairing(stale), None);
      assert_eq!(book.apply_subscription_pairing(moved.clone()), None);
      assert_eq!(book.subscriptions().len(), 1);

      let advertisement = advertisement_pairing();
      let mut moved_advertisement = advertisement.clone();
      moved_advertisement.address = U128 { bytes: [0x42; 16] };
      book.apply_advertisement_pairing(moved_advertisement.clone());
      let mut stale_advertisement = advertisement.clone();
      stale_advertisement.activate = false;
      assert_eq!(book.apply_advertisement_pairing(stale_advertisement), None);
      assert_eq!(book.advertisements().len(), 1);

      // The revoke for the held endpoint still removes it.
      moved.activate = false;
      assert_eq!(
         book.apply_subscription_pairing(moved.clone()),
         Some(ActivationAction::DeactivateSubscriber(PairingKey::from_subscription(&moved))),
      );
      assert!(book.subscriptions().is_empty());
   }

   #[test]
   fn pairing_book_records_a_handover_until_either_side_is_revoked()
   {
      let retiring = subscription_pairing();
      let mut replacement = subscription_pairing();
      replacement.secret = U128 { bytes: [0x52; 16] };
      replacement.address = U128 { bytes: [0x63; 16] };
      let revoke = |pairing: &SubscriptionPairing| SubscriptionPairing {
         activate: false,
         ..pairing.clone()
      };
      let retiring_key = PairingKey::from_subscription(&retiring);
      let replacement_key = PairingKey::from_subscription(&replacement);

      let mut book = PairingBook::default();
      assert!(!book.apply_pairing_handover(retiring.secret, replacement.secret));
      book.apply_subscription_pairing(retiring.clone());
      assert!(!book.apply_pairing_handover(retiring.secret, replacement.secret));
      assert!(!book.is_retiring(&retiring_key));
      book.apply_subscription_pairing(replacement.clone());
      assert!(book.apply_pairing_handover(retiring.secret, replacement.secret));
      assert!(book.apply_pairing_handover(retiring.secret, replacement.secret));
      assert!(book.is_retiring(&retiring_key));
      assert!(!book.is_retiring(&replacement_key));

      // Neither a replayed activate nor a revoke for an old address ends it.
      assert_eq!(book.apply_subscription_pairing(retiring.clone()), None);
      let mut stale = revoke(&replacement);
      stale.address = U128 { bytes: [0x64; 16] };
      assert_eq!(book.apply_subscription_pairing(stale), None);
      assert!(book.is_retiring(&retiring_key));

      // Without the replacement the retiring pairing is in normal use again,
      // also after the replacement returns.
      book.apply_subscription_pairing(revoke(&replacement));
      assert!(!book.is_retiring(&retiring_key));
      book.apply_subscription_pairing(replacement.clone());
      assert!(!book.is_retiring(&retiring_key));

      assert!(book.apply_pairing_handover(retiring.secret, replacement.secret));
      book.apply_subscription_pairing(revoke(&retiring));
      book.apply_subscription_pairing(retiring);
      assert!(!book.is_retiring(&retiring_key));
   }

   #[test]
   fn opinionated_stream_roundtrips_and_tracks_timestamps()
   {
      let session = AegisSession {
         secret: U128 { bytes: [0x71; 16] },
         role: AegisRole::Subscriber,
      };
      let mut advertiser = AegisStream::with_session(session);
      let mut subscriber = AegisStream::with_session(session);

      advertiser.queue_encrypted(b"frame-one").unwrap();
      advertiser.queue_encrypted(b"frame-two").unwrap();
      let outbound = advertiser.take_pending_buffer();

      subscriber.push_inbound(&outbound[..32]).unwrap();
      assert_eq!(subscriber.pending_inbound_queued_timestamps(), 0);
      subscriber.push_inbound(&outbound[32..]).unwrap();
      assert_eq!(subscriber.pending_inbound_queued_timestamps(), 2);

      let first = subscriber.next_inbound_message().unwrap().unwrap();
      let second = subscriber.next_inbound_message().unwrap().unwrap();
      assert_eq!(first.plaintext, b"frame-one");
      assert_eq!(second.plaintext, b"frame-two");
      assert!(second.queued_at_ns >= first.queued_at_ns);
      assert!(subscriber.next_inbound_message().unwrap().is_none());
   }

   #[test]
   fn seed_from_parameters_drives_activation_flow()
   {
      let advertisement = advertisement_pairing();
      let subscription = subscription_pairing();
      let parameters = ContainerParameters {
         advertisement_pairings: vec![advertisement.clone()],
         subscription_pairings: vec![subscription.clone()],
         ..ContainerParameters::default()
      };

      let mut book = PairingBook::default();
      let actions = book.seed_from_parameters(&parameters);
      assert_eq!(
         actions,
         vec![
            ActivationAction::RegisterAdvertiser(advertisement),
            ActivationAction::ConnectSubscriber(subscription),
         ],
      );
   }
}
