#pragma once

#include <algorithm>

#include <ebpf/common/structs.h>
#include <prodigy/machine.hardware.types.h>
#include <prodigy/peer.address.helpers.h>
#include <prodigy/types.h>

// A machine can lose an address while it stays a member: its lease ends, or
// its router is replaced. These helpers follow it by what its own interfaces
// report, never by guessing.

// A private or unique local address of a machine itself, not of a container.
static inline bool prodigyAddressIsPrivateUnderlay(const IPAddress& address)
{
  if (address.isNull() || prodigyAddressIsLinkLocal6(address) ||
      (address.is6 && std::memcmp(address.v6, container_network_subnet6.value, sizeof(container_network_subnet6.value)) == 0)) return false;
  ClusterMachinePeerAddress candidate = {};
  return ClusterMachine::renderIPAddressLiteral(address, candidate.address) && prodigyClusterMachinePeerAddressIsPrivate(candidate);
}

static inline bool prodigyAddressIsGlobal6(const IPAddress& address)
{
  return address.is6 && (address.v6[0] & 0xe0) == 0x20;
}

static inline const MachineNicSubnetHardwareProfile *prodigyFindNicAddress(const MachineNicHardwareProfile& nic, const IPAddress& address)
{
  for (const MachineNicSubnetHardwareProfile& entry : nic.subnets) if (entry.address.equals(address)) return &entry;
  return nullptr;
}

// The NIC in `nics` that `before`, one of `former`, was. A VLAN, a bridge or a
// bond has the MAC of a NIC below it, so the name decides between those. A
// renamed NIC is the only one with its MAC, or the only one of those with a
// private address. One that holds a private address of another former NIC is
// that NIC.
static inline const MachineNicHardwareProfile *prodigyFindSameNic(const Vector<MachineNicHardwareProfile>& nics, const Vector<MachineNicHardwareProfile>& former, const MachineNicHardwareProfile& before, bool is6)
{
  const MachineNicHardwareProfile *any = nullptr, *holder = nullptr;
  uint32_t matches = 0, holders = 0;
  for (const MachineNicHardwareProfile& nic : nics)
  {
    const bool sameName = nic.name.equals(before.name);
    if (before.mac.size() > 0 ? nic.mac.equals(before.mac) == false : sameName == false) continue;
    if (sameName) return &nic;
    if (std::any_of(nic.subnets.begin(), nic.subnets.end(), [&](const auto& entry) {
          return prodigyAddressIsPrivateUnderlay(entry.address) &&
                 std::any_of(former.begin(), former.end(), [&](const auto& other) { return &other != &before && prodigyFindNicAddress(other, entry.address) != nullptr; });
        })) continue;
    matches += 1;
    any = &nic;
    if (std::none_of(nic.subnets.begin(), nic.subnets.end(), [&](const auto& entry) { return entry.address.is6 == is6 && prodigyAddressIsPrivateUnderlay(entry.address); })) continue;
    holders += 1;
    holder = &nic;
  }
  return matches == 1 ? any : holders == 1 ? holder : nullptr;
}

// Brings the addresses in a machine's inventory up to date with its
// interfaces. True if a listed address is gone, or a private or link-local one
// is new. A lease can be away for a moment, so a NIC that holds no address now
// keeps its last ones, one without IPv4 its last private IPv4 ones, and one
// without global IPv6 its last global ones. A private IPv4 address that reaches
// the Internet stays until its successor comes, also beside another one. Sets
// `newPrefix6` if a NIC has an IPv6 prefix that the captured routes can't show.
static inline bool prodigyRefreshInventoryAddresses(MachineHardwareProfile& hardware, const Vector<ProdigyInterfaceAddress>& held, bool *newPrefix6 = nullptr)
{
  bool refreshed = false;
  for (MachineNicHardwareProfile& nic : hardware.network.nics)
  {
    const auto holds = [&](auto&& accept) {
      return std::any_of(held.begin(), held.end(), [&](const ProdigyInterfaceAddress& address) { return address.interface.equals(nic.name) && accept(address.address); });
    };
    if (holds([](const IPAddress&) { return true; }) == false) continue;
    Vector<MachineNicSubnetHardwareProfile> current = {}, gone = {};
    for (const MachineNicSubnetHardwareProfile& entry : nic.subnets)
    {
      const bool kept = std::any_of(held.begin(), held.end(), [&](const ProdigyInterfaceAddress& address) {
        return address.interface.equals(nic.name) && address.address.equals(entry.address) && address.prefix == entry.subnet.cidr;
      });
      (kept ? current : gone).push_back(entry);
    }
    const bool holds4 = holds([](const IPAddress& address) { return address.is6 == false; }), holdsGlobal6 = holds(prodigyAddressIsGlobal6);
    const auto comesBack = [&](const MachineNicSubnetHardwareProfile& entry) {
      if (entry.address.is6) return holdsGlobal6 == false && prodigyAddressIsGlobal6(entry.address);
      if (prodigyAddressIsPrivateUnderlay(entry.address) == false) return false;
      return holds4 == false || (entry.internetReachable && holds([&](const IPAddress& address) {
               return address.is6 == false && (prodigyFindNicAddress(nic, address) == nullptr || entry.subnet.canonicalized().containsAddress(address));
             }) == false);
    };
    const auto lost = std::stable_partition(gone.begin(), gone.end(), [&](const auto& entry) { return comesBack(entry) == false; });
    current.insert(current.end(), lost, gone.end());
    gone.erase(lost, gone.end());
    bool changed = gone.empty() == false;
    const uint32_t firstAdded = uint32_t(current.size());
    for (const ProdigyInterfaceAddress& address : held)
    {
      if (address.interface.equals(nic.name) == false || std::any_of(current.begin(), current.end(), [&](const auto& entry) {
            return entry.address.equals(address.address);
          })) continue;
      MachineNicSubnetHardwareProfile added = {};
      added.address = address.address;
      added.subnet.network = address.address;
      added.subnet.cidr = address.prefix;
      added.subnet = added.subnet.canonicalized();
      for (const MachineNicSubnetHardwareProfile& previous : gone) if (previous.subnet.equals(added.subnet)) added.gateway = previous.gateway;
      if (newPrefix6 != nullptr && added.address.is6 && prodigyAddressIsLinkLocal6(added.address) == false &&
          std::none_of(nic.subnets.begin(), nic.subnets.end(), [&](const auto& entry) { return entry.subnet.equals(added.subnet); })) *newPrefix6 = true;
      changed = changed || prodigyAddressIsLinkLocal6(address.address) || prodigyAddressIsPrivateUnderlay(address.address);
      current.push_back(added);
    }
    // The NIC still leads where it led, from one address for each that is gone.
    for (const MachineNicSubnetHardwareProfile& previous : gone)
    {
      if (previous.internetReachable == false) continue;
      MachineNicSubnetHardwareProfile *successor = nullptr;
      uint32_t best = 0;
      for (uint32_t index = firstAdded; index < current.size(); ++index)
      {
        MachineNicSubnetHardwareProfile& added = current[index];
        if (added.internetReachable || added.address.is6 != previous.address.is6 || prodigyAddressIsLinkLocal6(added.address)) continue;
        const uint32_t rank = 1 + 2 * uint32_t(added.subnet.equals(previous.subnet)) +
            uint32_t(prodigyAddressIsPrivateUnderlay(added.address) == prodigyAddressIsPrivateUnderlay(previous.address));
        if (rank <= best) continue;
        best = rank;
        successor = &added;
      }
      if (successor != nullptr) successor->internetReachable = true;
    }
    if (changed == false) continue;
    nic.subnets = std::move(current);
    refreshed = true;
  }
  if (refreshed == false) return false;

  // The measured Internet source may be one of the addresses that are gone.
  IPAddress& source = hardware.network.internet.sourceAddress;
  const auto holds = [&](const IPAddress& address) {
    return std::any_of(hardware.network.nics.begin(), hardware.network.nics.end(), [&](const auto& nic) { return prodigyFindNicAddress(nic, address) != nullptr; });
  };
  if (source.isNull() == false && holds(source) == false)
  {
    const bool is6 = source.is6;
    source = {};
    for (const MachineNicHardwareProfile& nic : hardware.network.nics)
      for (const MachineNicSubnetHardwareProfile& entry : nic.subnets)
        if (source.isNull() && entry.internetReachable && entry.address.is6 == is6 && prodigyAddressIsLinkLocal6(entry.address) == false) source = entry.address;
  }
  return true;
}

// Replaces each private address that the topology records for the machine, that
// its last inventory (still in `machine`) saw on a NIC, and that this NIC lost
// by now. The successor is the NIC's new address, in the same subnet if there
// is one. Without a new one it is an address that the NIC held beside the old
// one, unless one of the `members` has it on record. For IPv4 that has to be
// in the same subnet: one in another subnet serves something else, and the
// lease can come back. An address that no
// inventory ever saw, as behind a NAT, stays, but for one case: a single NIC
// holds a single other address in its subnet. Appends each "old to new" to
// `report`. The same goes for a NIC that is left without a private address, as
// one that became a port of a bridge.
static inline bool prodigyFollowMovedMachineAddresses(ClusterMachine& machine, const MachineHardwareProfile& live, String& report, const Vector<ClusterMachine> *members = nullptr)
{
  if (live.inventoryComplete == false) return false;
  Vector<String> recorded = {};
  for (const ClusterMachinePeerAddress& candidate : machine.peerAddresses) recorded.push_back(candidate.address);
  for (const ClusterMachineAddress& candidate : machine.addresses.privateAddresses)
    if (std::none_of(recorded.begin(), recorded.end(), [&](const String& known) { return known.equals(candidate.address); })) recorded.push_back(candidate.address);

  bool moved = false;
  const Vector<String> former = recorded;
  for (const String& text : former)
  {
    IPAddress address = {};
    if (ClusterMachine::parseIPAddressLiteral(text, address) == false || prodigyAddressIsPrivateUnderlay(address) == false ||
        std::any_of(live.network.nics.begin(), live.network.nics.end(), [&](const auto& nic) { return prodigyFindNicAddress(nic, address) != nullptr; })) continue;

    const MachineNicHardwareProfile *before = nullptr, *now = nullptr;
    for (const MachineNicHardwareProfile& nic : machine.hardware.network.nics) if (prodigyFindNicAddress(nic, address) != nullptr) before = &nic;

    // An address of the machine itself that the topology doesn't have yet.
    const auto available = [&](const MachineNicSubnetHardwareProfile& entry, bool anyMember) {
      String entryText = {};
      if (entry.address.is6 != address.is6 || prodigyAddressIsPrivateUnderlay(entry.address) == false || ClusterMachine::renderIPAddressLiteral(entry.address, entryText) == false) return false;
      const auto lists = [&](const auto& candidates) { return std::any_of(candidates.begin(), candidates.end(), [&](const auto& known) { return known.address.equals(entryText); }); };
      return std::none_of(recorded.begin(), recorded.end(), [&](const String& known) { return known.equals(entryText); }) &&
             (anyMember == false || members == nullptr || std::none_of(members->begin(), members->end(), [&](const ClusterMachine& member) {
               return &member != &machine && (lists(member.peerAddresses) || lists(member.addresses.privateAddresses));
             }));
    };
    const MachineNicSubnetHardwareProfile *successor = nullptr;
    bool sameSubnet = false;
    if (before != nullptr)
    {
      now = prodigyFindSameNic(live.network.nics, machine.hardware.network.nics, *before, address.is6);
      if (now == nullptr) continue;
    }
    if (now == nullptr || std::none_of(now->subnets.begin(), now->subnets.end(), [&](const auto& entry) { return entry.address.is6 == address.is6 && prodigyAddressIsPrivateUnderlay(entry.address); }))
    {
      uint32_t near = 0;
      for (const MachineNicHardwareProfile& nic : live.network.nics)
        for (const MachineNicSubnetHardwareProfile& entry : nic.subnets)
        {
          if (entry.address.is6 != address.is6 || prodigyAddressIsPrivateUnderlay(entry.address) == false || entry.subnet.canonicalized().containsAddress(address) == false) continue;
          near += 1;
          successor = &entry;
        }
      if (near != 1 || available(*successor, true) == false) continue;
      sameSubnet = true;
    }
    else
    {
      const IPPrefix subnet = prodigyFindNicAddress(*before, address)->subnet.canonicalized();
      for (const bool heldBefore : {false, true})
      {
        for (const MachineNicSubnetHardwareProfile& entry : now->subnets)
        {
          if ((prodigyFindNicAddress(*before, entry.address) != nullptr) != heldBefore || available(entry, heldBefore) == false) continue;
          const bool same = entry.subnet.canonicalized().equals(subnet);
          if (heldBefore && same == false && address.is6 == false) continue;
          // Like a Neuron at boot, prefer the interface's last address.
          if (same || sameSubnet == false) successor = &entry;
          sameSubnet = sameSubnet || same;
        }
        if (successor != nullptr) break;
      }
      if (successor == nullptr) continue;
    }

    String successorText = {}, gateway = {};
    (void)ClusterMachine::renderIPAddressLiteral(successor->address, successorText);
    if (successor->gateway.isNull() == false) (void)ClusterMachine::renderIPAddressLiteral(successor->gateway, gateway);
    const auto replace = [&](auto& candidates) {
      for (auto& candidate : candidates)
      {
        if (candidate.address.equals(text) == false) continue;
        candidate.address = successorText;
        if (sameSubnet) continue;
        candidate.cidr = successor->subnet.cidr;
        candidate.gateway = gateway;
      }
    };
    replace(machine.peerAddresses);
    replace(machine.addresses.privateAddresses);
    if (machine.ssh.address.equals(text)) machine.ssh.address = successorText;
    recorded.push_back(successorText);
    report.snprintf_add<" {} to {}"_ctv>(text, successorText);
    moved = true;
  }
  return moved;
}

// What the topology stores of a machine's new inventory. A recorded address
// that its NIC lost, and that has no successor yet, stays in it. So a later
// inventory still shows where the address was.
static inline MachineHardwareProfile prodigyInventoryWithLostRecordedAddresses(const ClusterMachine& machine, const MachineHardwareProfile& live)
{
  MachineHardwareProfile stored = live;
  const auto keep = [&](const auto& candidates) {
    for (const auto& candidate : candidates)
    {
      IPAddress address = {};
      if (ClusterMachine::parseIPAddressLiteral(candidate.address, address) == false || prodigyAddressIsPrivateUnderlay(address) == false ||
          std::any_of(stored.network.nics.begin(), stored.network.nics.end(), [&](const auto& nic) { return prodigyFindNicAddress(nic, address) != nullptr; })) continue;
      for (const MachineNicHardwareProfile& before : machine.hardware.network.nics)
      {
        const MachineNicSubnetHardwareProfile *lost = prodigyFindNicAddress(before, address);
        if (lost == nullptr) continue;
        if (const MachineNicHardwareProfile *now = prodigyFindSameNic(live.network.nics, machine.hardware.network.nics, before, address.is6); now != nullptr)
        {
          Vector<MachineNicSubnetHardwareProfile>& subnets = stored.network.nics[uint32_t(now - live.network.nics.data())].subnets;
          subnets.push_back(*lost);
          subnets.back().internetReachable = false;
        }
        break;
      }
    }
  };
  keep(machine.peerAddresses);
  keep(machine.addresses.privateAddresses);
  return stored;
}

// Whether two inventories list the same NICs with the same addresses.
static inline bool prodigyInventoriesListSameAddresses(const MachineHardwareProfile& lhs, const MachineHardwareProfile& rhs)
{
  const auto same = [](const MachineNicHardwareProfile& left, const MachineNicHardwareProfile& right) { return left.name.equals(right.name) && left.mac.equals(right.mac) && left.subnets == right.subnets; };
  return std::equal(lhs.network.nics.begin(), lhs.network.nics.end(), rhs.network.nics.begin(), rhs.network.nics.end(), same);
}

// The link-local addresses of the NICs that carry a machine's private
// addresses. They come from the hardware, so they outlast every lease, but
// they lead to the machine only on its own network.
static inline void prodigyCollectMachineLinkLocalAddresses(const MachineHardwareProfile& hardware, Vector<IPAddress>& addresses)
{
  addresses.clear();
  for (const MachineNicHardwareProfile& nic : hardware.network.nics)
  {
    if (std::none_of(nic.subnets.begin(), nic.subnets.end(), [](const auto& entry) { return prodigyAddressIsPrivateUnderlay(entry.address); })) continue;
    for (const MachineNicSubnetHardwareProfile& entry : nic.subnets) if (prodigyAddressIsLinkLocal6(entry.address)) addresses.push_back(entry.address);
  }
}
