// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "../neuron_hub.h"

#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <string_view>
#include <vector>

namespace ProdigySDK::Opinionated {
// One pairing is identified by its secret, which Prodigy draws fresh for each
// (advertiser, subscriber, service) edge and never shares between live
// pairings. To find the pairings to a peer service, match
// (peerApplicationName, role, serviceShardGroup) instead; that tuple is not
// unique per peer (every member of a shard group shares it).
//
// The Brain may move one edge to a new endpoint address under the same
// secret: it revokes the old address and activates the new one. The book
// therefore treats an activate for a held secret as a replacement, and a
// revoke as applying only to the address it names, so the two frames agree
// in either order. An activate identical to the held pairing (startup seeding
// followed by the Neuron's live replay, or a replay after a Neuron restart)
// yields no action.
struct PairingKey {
  U128 secret {};

  auto operator<=>(const PairingKey&) const = default;

  static PairingKey fromPairing(const Pairing& pairing)
  {
    return PairingKey {
        .secret = pairing.secret,
    };
  }

  static PairingKey fromAdvertisement(const AdvertisementPairing& pairing)
  {
    return fromPairing(pairing);
  }

  static PairingKey fromSubscription(const SubscriptionPairing& pairing)
  {
    return fromPairing(pairing);
  }
};

enum class ActivationActionKind : std::uint8_t {
  registerAdvertiser = 1,
  connectSubscriber = 2,
  deactivateAdvertiser = 3,
  deactivateSubscriber = 4,
};

struct ActivationAction {
  ActivationActionKind kind = ActivationActionKind::registerAdvertiser;
  std::optional<AdvertisementPairing> advertisement;
  std::optional<SubscriptionPairing> subscription;
  std::optional<PairingKey> pairingKey;

  static ActivationAction registerAdvertiser(const AdvertisementPairing& pairing)
  {
    ActivationAction action;
    action.kind = ActivationActionKind::registerAdvertiser;
    action.advertisement = pairing;
    return action;
  }

  static ActivationAction connectSubscriber(const SubscriptionPairing& pairing)
  {
    ActivationAction action;
    action.kind = ActivationActionKind::connectSubscriber;
    action.subscription = pairing;
    return action;
  }

  static ActivationAction deactivateAdvertiser(const PairingKey& key)
  {
    ActivationAction action;
    action.kind = ActivationActionKind::deactivateAdvertiser;
    action.pairingKey = key;
    return action;
  }

  static ActivationAction deactivateSubscriber(const PairingKey& key)
  {
    ActivationAction action;
    action.kind = ActivationActionKind::deactivateSubscriber;
    action.pairingKey = key;
    return action;
  }
};

class PairingBook {
public:

  const std::map<PairingKey, AdvertisementPairing>& advertisements(void) const
  {
    return advertisements_;
  }

  const std::map<PairingKey, SubscriptionPairing>& subscriptions(void) const
  {
    return subscriptions_;
  }

  // The active subscription pairings to one peer service, e.g.
  // ("DNS", ServiceRole::clients, NoShardGroup) for the resolver. A retiring
  // pairing is left out: new work goes to its replacement.
  std::vector<SubscriptionPairing> subscriptionsTo(
      std::string_view peerApplicationName,
      ServiceRole role,
      std::uint32_t serviceShardGroup) const
  {
    std::vector<SubscriptionPairing> matches;
    for (const auto& [key, pairing] : subscriptions_)
    {
      if (pairing.peerIs(peerApplicationName, role) && pairing.serviceShardGroup == serviceShardGroup && isRetiring(key) == false)
      {
        matches.push_back(pairing);
      }
    }

    return matches;
  }

  std::vector<ActivationAction> seedFromParameters(const ContainerParameters& parameters)
  {
    std::vector<ActivationAction> actions;
    actions.reserve(
        parameters.advertisementPairings.size() + parameters.subscriptionPairings.size());

    for (const AdvertisementPairing& pairing : parameters.advertisementPairings)
    {
      if (std::optional<ActivationAction> action = applyAdvertisementPairing(pairing))
      {
        actions.push_back(*action);
      }
    }

    for (const SubscriptionPairing& pairing : parameters.subscriptionPairings)
    {
      if (std::optional<ActivationAction> action = applySubscriptionPairing(pairing))
      {
        actions.push_back(*action);
      }
    }

    return actions;
  }

  std::optional<ActivationAction> applyAdvertisementPairing(const AdvertisementPairing& pairing)
  {
    const PairingKey key = PairingKey::fromAdvertisement(pairing);
    if (pairing.activate)
    {
      if (storeActivation(advertisements_, key, pairing) == false)
      {
        return std::nullopt;
      }

      return ActivationAction::registerAdvertiser(pairing);
    }

    if (eraseRevocation(advertisements_, key, pairing) == false)
    {
      return std::nullopt;
    }

    return ActivationAction::deactivateAdvertiser(key);
  }

  std::optional<ActivationAction> applySubscriptionPairing(const SubscriptionPairing& pairing)
  {
    const PairingKey key = PairingKey::fromSubscription(pairing);
    if (pairing.activate)
    {
      if (storeActivation(subscriptions_, key, pairing) == false)
      {
        return std::nullopt;
      }

      return ActivationAction::connectSubscriber(pairing);
    }

    if (eraseRevocation(subscriptions_, key, pairing) == false)
    {
      return std::nullopt;
    }

    std::erase_if(handovers_, [&](const auto& handover) {
      return handover.first == key || handover.second == key;
    });
    return ActivationAction::deactivateSubscriber(key);
  }

  // Records a Dispatch::pairingHandover notice. Returns false, and records
  // nothing, if the book does not hold both subscriptions.
  bool applyPairingHandover(const U128& retiring, const U128& replacement)
  {
    const PairingKey retiringKey {.secret = retiring};
    const PairingKey replacementKey {.secret = replacement};
    if (subscriptions_.contains(retiringKey) == false || subscriptions_.contains(replacementKey) == false)
    {
      return false;
    }

    handovers_.insert_or_assign(retiringKey, replacementKey);
    return true;
  }

  // Whether new work belongs on another pairing: true from the handover notice
  // until either side is revoked.
  bool isRetiring(const PairingKey& key) const
  {
    return handovers_.contains(key);
  }

private:

  // False when the book already holds exactly this pairing.
  static bool storeActivation(std::map<PairingKey, Pairing>& pairings, const PairingKey& key, const Pairing& pairing)
  {
    auto [it, inserted] = pairings.try_emplace(key, pairing);
    if (inserted)
    {
      return true;
    }

    if (it->second == pairing)
    {
      return false;
    }

    it->second = pairing;
    return true;
  }

  // A revoke names the endpoint it withdraws; one for an address the book no
  // longer holds was superseded by a later activate and changes nothing.
  static bool eraseRevocation(std::map<PairingKey, Pairing>& pairings, const PairingKey& key, const Pairing& pairing)
  {
    auto it = pairings.find(key);
    if (it == pairings.end() || it->second.address != pairing.address)
    {
      return false;
    }

    pairings.erase(it);
    return true;
  }

  std::map<PairingKey, AdvertisementPairing> advertisements_;
  std::map<PairingKey, SubscriptionPairing> subscriptions_;
  // Retiring subscription -> its replacement, while the book holds both.
  std::map<PairingKey, PairingKey> handovers_;
};
} // namespace ProdigySDK::Opinionated
