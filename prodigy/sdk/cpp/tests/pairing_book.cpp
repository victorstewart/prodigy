// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// PairingBook turns startup pairings and live pairing frames into activation
// actions. A pairing it already holds must not produce a second action, and
// an endpoint move (revoke the old address, activate the new one under the
// same secret) must leave the new endpoint held in either order.

#include "../opinionated/pairings.h"

#include <cstdint>
#include <iostream>
#include <string>

namespace {
using ProdigySDK::Opinionated::ActivationActionKind;
using ProdigySDK::Opinionated::PairingBook;

int failures = 0;

void expect(bool condition, const std::string& label)
{
  if (condition == false)
  {
    std::cerr << "FAIL: " << label << "\n";
    failures += 1;
  }
}

ProdigySDK::Pairing makePairing(std::uint8_t secretSeed, std::uint8_t addressSeed, bool activate = true)
{
  ProdigySDK::Pairing pairing;
  pairing.activate = activate;
  pairing.role = ProdigySDK::ServiceRole::clients;
  pairing.serviceShardGroup = 2;
  pairing.peerShardGroup = 2;
  pairing.port = 3210;
  pairing.peerApplicationName = "Inventory";
  for (std::size_t index = 0; index < pairing.secret.size(); ++index)
  {
    pairing.secret[index] = static_cast<std::uint8_t>(secretSeed + index);
    pairing.address[index] = static_cast<std::uint8_t>(addressSeed + index);
  }
  return pairing;
}

ProdigySDK::Pairing revoked(ProdigySDK::Pairing pairing)
{
  pairing.activate = false;
  return pairing;
}
} // namespace

int main(void)
{
  {
    // Startup seeding, then the Neuron's live replay of the same pairings.
    ProdigySDK::ContainerParameters parameters;
    parameters.subscriptionPairings.push_back(makePairing(0x00, 0x20));
    parameters.advertisementPairings.push_back(makePairing(0x40, 0x60));
    PairingBook book;
    expect(book.seedFromParameters(parameters).size() == 2, "seeding yields one action per pairing");
    expect(book.applySubscriptionPairing(makePairing(0x00, 0x20)).has_value() == false,
           "a replayed subscription the book holds yields no connect");
    expect(book.applyAdvertisementPairing(makePairing(0x40, 0x60)).has_value() == false,
           "a replayed advertisement the book holds yields no register");
    expect(book.seedFromParameters(parameters).empty(), "seeding twice yields nothing");

    ProdigySDK::Pairing moved = makePairing(0x00, 0x20);
    moved.port = 3211;
    const auto portMove = book.applySubscriptionPairing(moved);
    expect(portMove.has_value() && portMove->kind == ActivationActionKind::connectSubscriber &&
               portMove->subscription.has_value() && portMove->subscription->port == 3211,
           "a changed port replaces the pairing and connects again");
    expect(book.subscriptions().size() == 1 && book.subscriptions().begin()->second.port == 3211,
           "the replacement is held under the same secret");
  }

  {
    // Endpoint move in the Brain's order: revoke old, activate new.
    PairingBook book;
    (void)book.applySubscriptionPairing(makePairing(0x00, 0x20));
    const auto revoke = book.applySubscriptionPairing(revoked(makePairing(0x00, 0x20)));
    expect(revoke.has_value() && revoke->kind == ActivationActionKind::deactivateSubscriber,
           "revoking the held address deactivates");
    const auto activate = book.applySubscriptionPairing(makePairing(0x00, 0x30));
    expect(activate.has_value() && activate->kind == ActivationActionKind::connectSubscriber,
           "activating the new address connects");
    expect(book.subscriptions().size() == 1 && book.subscriptions().begin()->second.address[0] == 0x30,
           "the new address is held after revoke then activate");
  }

  {
    // The same move with the frames reversed: the stale revoke must not
    // remove the new endpoint.
    PairingBook book;
    (void)book.applyAdvertisementPairing(makePairing(0x00, 0x20));
    const auto activate = book.applyAdvertisementPairing(makePairing(0x00, 0x30));
    expect(activate.has_value() && activate->kind == ActivationActionKind::registerAdvertiser,
           "activating a new address for a held secret registers it");
    expect(book.applyAdvertisementPairing(revoked(makePairing(0x00, 0x20))).has_value() == false,
           "a revoke for the superseded address changes nothing");
    expect(book.advertisements().size() == 1 && book.advertisements().begin()->second.address[0] == 0x30,
           "the new address is held after activate then stale revoke");
    const auto revoke = book.applyAdvertisementPairing(revoked(makePairing(0x00, 0x30)));
    expect(revoke.has_value() && revoke->kind == ActivationActionKind::deactivateAdvertiser && book.advertisements().empty(),
           "revoking the held address deactivates it");
    expect(book.applyAdvertisementPairing(revoked(makePairing(0x00, 0x30))).has_value() == false,
           "a second revoke changes nothing");
  }

  if (failures != 0)
  {
    return 1;
  }

  std::cout << "cpp pairing book test passed\n";
  return 0;
}
