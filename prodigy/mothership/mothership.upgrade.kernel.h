#pragma once

#include <cstdio>
#include <cstring>
#include <string_view>
#include <sys/utsname.h>
#include <prodigy/kernel.version.h>
#include <prodigy/mothership/mothership.cluster.remove.h>
#include <prodigy/mothership/mothership.ssh.h>

static inline bool mothershipUpgradeKernelSupported(const String& machine, std::string_view release, String& failure)
{
  // uname prints exactly one line. The version parser allows vendor suffixes,
  // so reject extra output before a valid prefix can hide it.
  if (release.ends_with("\r\n")) release.remove_suffix(2);
  else if (release.ends_with('\n')) release.remove_suffix(1);
  if (release.empty() || release.find_first_of("\r\n\0", 0, 3) != std::string_view::npos)
  {
    failure.snprintf<"machine {} returned an empty or malformed kernel release"_ctv>(machine);
    return false;
  }
  if (prodigyKernelReleaseSupported(release)) return true;
  String found = {};
  found.assign(release.data(), release.size());
  failure.snprintf<"machine {} runs kernel {}, but this Prodigy requires " PRODIGY_SUPPORTED_KERNELS "; update its kernel first"_ctv>(machine, found);
  return false;
}

// Inspect only. The upgrade must not be dispatched until every member passes.
template <typename ReadTopology>
static inline bool mothershipRequireSupportedUpgradeKernels(const MothershipProdigyCluster *cluster,
                                                           const struct utsname& local, String& failure,
                                                           ReadTopology&& readTopology)
{
  failure.clear();
  const bool darwin = std::strcmp(local.sysname, "Darwin") == 0;
  if (cluster == nullptr || cluster->deploymentMode == MothershipClusterDeploymentMode::test)
  {
    // Fake machines in a test cluster share the Linux guest kernel. A
    // native Mac client has no binding to the guest that owns this cluster.
    if (darwin)
    {
      std::fputs("Skipping the local upgrade kernel check on macOS: the Linux guest kernel is unknown.\n", stderr);
      return true;
    }
    return mothershipUpgradeKernelSupported("this machine"_ctv, local.release, failure);
  }

  ClusterTopology topology = {};
  Vector<ClusterMachinePeerAddress> localCandidates = {};
  if (!readTopology(*cluster, topology, localCandidates, failure)) return false;
  if (topology.machines.empty())
  {
    failure.assign("cluster returned no machines to check for a supported kernel"_ctv);
    return false;
  }

  ClusterMachine probe = {};
  prodigyAssignClusterMachineAddressesFromPeerCandidates(probe.addresses, localCandidates);

  for (const ClusterMachine& member : topology.machines)
  {
    String name = {}, release = {};
    name.assignItoh(member.uuid);
    if (!darwin && !localCandidates.empty() && member.sameIdentityAs(probe))
    {
      release.assign(local.release);
    }
    else
    {
      MothershipProdigyClusterMachine machine = {};
      mothershipPopulateRemoveMachineFromTopology(member, machine);
      mothershipHydrateTopologyRemoteCandidateSSH(*cluster, machine);
      LIBSSH2_SESSION *session = nullptr;
      int fd = -1;
      String sshFailure = {};
      const bool read = mothershipConnectSSHSession(machine, session, fd, &sshFailure, &cluster->bootstrapSshKeyPackage, &cluster->bootstrapSshPrivateKeyPath) &&
                        mothershipRunSSHCommandCaptureOutput(session, fd, "uname -r"_ctv, release, &sshFailure);
      mothershipCloseSSHSession(session, fd);
      if (!read)
      {
        failure.snprintf<"cannot read the kernel version of machine {} at {}: {}"_ctv>(name, machine.ssh.address, sshFailure);
        return false;
      }
    }
    if (!mothershipUpgradeKernelSupported(name, std::string_view(reinterpret_cast<const char *>(release.data()), release.size()), failure)) return false;
  }
  return true;
}
