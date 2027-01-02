#pragma once

#include <algorithm>

#include <prodigy/fleet.client.h>
#include <prodigy/types.h>

static inline const DistributableExternalSubnet *findRegisteredRoutablePrefix(const Vector<DistributableExternalSubnet>& prefixes, uint128_t uuid)
{
  // Only the entry derived from the cluster's slice can name these
  // addresses. All indexes in a plan refer to that one entry.
  if (prodigyFleetOwnPrefixUUID(uuid))
  {
    for (const DistributableExternalSubnet& prefix : prefixes)
      if (prefix.usage == ExternalSubnetUsage::fleetOwn) return &prefix;
    return nullptr;
  }

  for (const DistributableExternalSubnet& prefix : prefixes)
  {
    if (uuid != 0 && prefix.uuid == uuid)
    {
      return &prefix;
    }
  }

  // A shared client prefix has one name in every cluster of a fleet, also
  // where the prefix was registered before the fleet and keeps its own UUID.
  if (prodigyFleetSharedPrefixUUID(uuid))
  {
    for (const DistributableExternalSubnet& prefix : prefixes)
    {
      if (prefix.usage == ExternalSubnetUsage::fleetShared && prefix.subnet.network.is6 == prodigyFleetSharedPrefixUUIDIs6(uuid))
      {
        return &prefix;
      }
    }
  }

  return nullptr;
}

static inline bool makeHostedIngressPrefixForAddress(const IPAddress& address, IPPrefix& prefix)
{
  if (address.isNull())
  {
    prefix = {};
    return false;
  }

  prefix = {};
  prefix.network = address;
  prefix.cidr = address.is6 ? 128 : 32;
  prefix.canonicalize();
  return true;
}

static inline RoutableResourceLeaseOwner deploymentRoutableResourceLeaseOwner(const DeploymentPlan& plan)
{
  RoutableResourceLeaseOwner owner = {};
  owner.applicationID = plan.config.applicationID;
  owner.deploymentID = plan.config.deploymentID();
  owner.lineageID = plan.config.applicationID;
  return owner;
}

static inline bool routablePrefixAddressAtOffset(const IPPrefix& source, uint64_t offset, IPAddress& address)
{
  IPPrefix prefix = source.canonicalized();
  uint8_t maxCidr = prefix.network.is6 ? 128 : 32;
  if (prefix.cidr > maxCidr || (prefix.cidr == maxCidr && offset != 0))
  {
    return false;
  }

  address = prefix.network;
  if (address.is6 == false)
  {
    uint64_t value = uint64_t(ntohl(address.v4)) + offset;
    if (value > UINT32_MAX)
    {
      return false;
    }
    address.v4 = htonl(uint32_t(value));
  }
  else
  {
    for (int index = 15; offset != 0 && index >= 0; --index)
    {
      uint64_t value = uint64_t(address.v6[index]) + (offset & 0xffu);
      address.v6[index] = uint8_t(value);
      offset = (offset >> 8u) + (value >> 8u);
    }
    if (offset != 0)
    {
      return false;
    }
  }

  return prefix.containsAddress(address);
}

// The address of an application in a shared client prefix, the same in every
// cluster because it depends on nothing but the application's ID and the index
// of the address. Where the prefix has room, as the IPv6 slice always has, each
// index has 65536 addresses of its own, one for each application. Two
// applications can only meet in a small IPv4 prefix, where the indexes are
// spread evenly; the second one is then refused, in every cluster alike, until
// its plan names a free address. The addresses of one application always differ.
static inline bool prodigyFleetSharedAddress(const IPPrefix& shared, uint16_t applicationID, IPAddress& address, uint32_t index = 0)
{
  const uint8_t hostBits = shared.hostBits();
  if (applicationID == 0 || hostBits < 2)
  {
    return false;
  }
  // Neither the network's own address nor its broadcast address.
  const uint64_t usable = hostBits >= 32 ? UINT32_MAX : (uint64_t(1) << hostBits) - 2;
  if (index >= prodigyFleetSharedAddressCount || index >= usable)
  {
    return false;
  }
  constexpr uint64_t applicationIDs = uint64_t(UINT16_MAX) + 1;
  const uint64_t step = usable >= applicationIDs * prodigyFleetSharedAddressCount ? applicationIDs : std::max<uint64_t>(1, usable / prodigyFleetSharedAddressCount);
  return routablePrefixAddressAtOffset(shared, 1 + (uint64_t(applicationID) - 1 + index * step) % usable, address);
}

static inline bool wormholeAddressLeaseConflicts(const Vector<RoutableResourceLease> *leases, const RoutableResourceLeaseOwner *owner, uint128_t prefixUUID, const IPAddress& address)
{
  if (leases == nullptr || owner == nullptr)
  {
    return false;
  }

  RoutableResourceLease lease = {};
  lease.kind = RoutableResourceLeaseKind::wormholeAddress;
  lease.owner = *owner;
  lease.registeredPrefixUUID = prefixUUID;
  lease.address = address;
  for (const RoutableResourceLease& existing : *leases)
  {
    if (routableResourceLeasesConflict(existing, lease))
    {
      return true;
    }
  }
  return false;
}

static inline bool resolveWormholeDeliveryAddress(const DistributableExternalSubnet& prefix, Wormhole& wormhole, String *failure)
{
  wormhole.deliveryAddress = {};
  if (prefix.deliverySubnet.network.isNull())
  {
    return true;
  }

  IPPrefix delivery = prefix.deliverySubnet.canonicalized();
  if (distributableExternalSubnetIsHostPrefix(prefix) && delivery.cidr == prefix.subnet.cidr && delivery.network.is6 == wormhole.externalAddress.is6)
  {
    wormhole.deliveryAddress = delivery.network;
    return true;
  }

  if (failure)
  {
    failure->assign("registered routable prefix deliverySubnet must match a host prefix"_ctv);
  }
  return false;
}

// Whether an address lies in a subnet that is kept back; one with cidr 0 keeps
// back nothing.
static inline bool routableAddressReserved(const IPPrefix *reserved, const IPAddress& address)
{
  return reserved != nullptr && reserved->cidr != 0 && reserved->network.is6 == address.is6 && reserved->containsAddress(address);
}

// New claims pass the current reservation, even if empty. Only the
// cluster entry may use it. A retained lease can still refresh after exit.
static inline bool resolveWormholeRegisteredRoutablePrefix(const Vector<DistributableExternalSubnet>& prefixes,
                                                           Wormhole& wormhole,
                                                           String *failure = nullptr,
                                                           const Vector<RoutableResourceLease> *leases = nullptr,
                                                           const RoutableResourceLeaseOwner *owner = nullptr,
                                                           const IPPrefix *reserved = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (wormhole.source != ExternalAddressSource::registeredRoutablePrefix)
  {
    if (failure)
    {
      failure->assign("wormhole source is not registeredRoutablePrefix"_ctv);
    }

    return false;
  }

  if (wormhole.routablePrefixUUID == 0)
  {
    if (failure)
    {
      failure->assign("wormhole source=registeredRoutablePrefix requires routablePrefixUUID"_ctv);
    }

    return false;
  }

  const bool own = prodigyFleetOwnPrefixUUID(wormhole.routablePrefixUUID);
  const DistributableExternalSubnet *prefix = findRegisteredRoutablePrefix(prefixes, wormhole.routablePrefixUUID);
  if (prefix == nullptr || (own && reserved && !routableAddressReserved(reserved, prefix->subnet.network)))
  {
    if (failure)
    {
      if (own) failure->assign("a wormhole with fleetAddress \"cluster\" needs a cluster in a fleet"_ctv);
      else failure->assign("wormhole routablePrefixUUID is not a registered prefix"_ctv);
    }

    return false;
  }
  const uint32_t index = (own || prodigyFleetSharedPrefixUUID(wormhole.routablePrefixUUID))
      ? prodigyFleetSharedAddressIndex(wormhole.routablePrefixUUID) : 0;
  wormhole.routablePrefixUUID = prefix->uuid;

  if (distributableExternalSubnetAllowsWormholes(*prefix) == false)
  {
    if (failure)
    {
      failure->assign("registered routable prefix is not usable for wormholes"_ctv);
    }

    return false;
  }

  IPPrefix registered = prefix->subnet.canonicalized();
  if (wormhole.externalAddress.isNull() == false)
  {
    if (!own && routableAddressReserved(reserved, wormhole.externalAddress))
    {
      if (failure)
      {
        failure->assign("wormhole externalAddress is in the subnet reserved for the fleet's gateway and link"_ctv);
      }
      return false;
    }
    if (registered.containsAddress(wormhole.externalAddress))
    {
      return resolveWormholeDeliveryAddress(*prefix, wormhole, failure);
    }

    if (failure)
    {
      failure->assign("wormhole externalAddress is outside registered routable prefix"_ctv);
    }

    return false;
  }

  if (own || prefix->usage == ExternalSubnetUsage::fleetShared)
  {
    IPAddress candidate = {};
    if (owner == nullptr || prodigyFleetSharedAddress(registered, owner->applicationID, candidate, index) == false)
    {
      if (failure)
      {
        if (own)
          failure->assign("a wormhole at a cluster fleet address requires an application ID"_ctv);
        else if (index != 0 && owner != nullptr && prodigyFleetSharedAddress(registered, owner->applicationID, candidate))
          failure->assign("the shared prefix has no address for this wormhole.fleetAddressIndex; use a lower one"_ctv);
        else
          failure->assign("a wormhole at a shared fleet address requires an application ID"_ctv);
      }
      return false;
    }
    if (wormholeAddressLeaseConflicts(leases, owner, prefix->uuid, candidate))
    {
      if (failure)
      {
        if (own) failure->assign("the application's cluster fleet address is taken by another application"_ctv);
        else failure->assign("the application's shared fleet address is taken by another application; set wormhole.externalAddress to a free address of the shared prefix"_ctv);
      }
      return false;
    }
    wormhole.externalAddress = candidate;
    return resolveWormholeDeliveryAddress(*prefix, wormhole, failure);
  }

  uint64_t firstOffset = distributableExternalSubnetIsHostPrefix(*prefix) ? 0 : 1;
  for (uint64_t offset = firstOffset; offset < firstOffset + 65'536u; ++offset)
  {
    IPAddress candidate = {};
    if (routablePrefixAddressAtOffset(registered, offset, candidate) == false)
    {
      break;
    }
    if (candidate.isNull() == false && routableAddressReserved(reserved, candidate) == false &&
        wormholeAddressLeaseConflicts(leases, owner, prefix->uuid, candidate) == false)
    {
      wormhole.externalAddress = candidate;
      return resolveWormholeDeliveryAddress(*prefix, wormhole, failure);
    }
  }

  if (failure)
  {
    failure->assign("no free address in registered routable prefix"_ctv);
  }

  return false;
}
