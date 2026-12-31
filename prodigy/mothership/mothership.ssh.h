#pragma once

#include <unistd.h>

#include <prodigy/iaas/bootstrap.ssh.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/remote.bootstrap.h>

static inline void mothershipCloseSSHSession(LIBSSH2_SESSION *& session, int& fd)
{
  prodigyCloseBlockingSSHSession(session, fd);
}

static inline bool mothershipConnectSSHSession(
    const MothershipProdigyClusterMachine& machine,
    LIBSSH2_SESSION *& session,
    int& fd,
    String *failure = nullptr,
    const Vault::SSHKeyPackage *sshKeyPackage = nullptr,
    const String *sshKeyPackagePrivateKeyPath = nullptr,
    int setupTimeoutMs = 10'000)
{
  session = nullptr;
  fd = -1;
  if (machine.ssh.hostPublicKeyOpenSSH.size() == 0)
  {
    if (failure)
    {
      failure->assign("missing ssh host public key"_ctv);
    }
    return false;
  }

  String sshPrivateKeyPath = {};
  sshPrivateKeyPath.assign(machine.ssh.privateKeyPath);

  const bool useKeyPackage = sshKeyPackage != nullptr && sshKeyPackagePrivateKeyPath != nullptr && prodigyBootstrapSSHKeyPackageConfigured(*sshKeyPackage) && (machine.ssh.privateKeyPath.size() == 0 || machine.ssh.privateKeyPath.equals(*sshKeyPackagePrivateKeyPath) || ::access(sshPrivateKeyPath.c_str(), R_OK) != 0);

  // A host can accept the connection in its kernel and never answer, so the
  // whole setup has a deadline: the caller then tries its next machine.
  return prodigyConnectBlockingSSHSession(machine.ssh.address, machine.ssh.port, machine.ssh.hostPublicKeyOpenSSH, machine.ssh.user, sshPrivateKeyPath,
                                          useKeyPackage ? sshKeyPackage : nullptr, session, fd, failure, setupTimeoutMs);
}

// Runs one command and returns its standard output alone: the callers parse
// it, and a warning of the remote shell on stderr is not part of an answer.
// A command that passes its deadline can cost the session, so both are taken
// by reference.
static inline bool mothershipRunSSHCommandCaptureOutput(LIBSSH2_SESSION *& session, int& fd, const String& command, String& output, String *failure = nullptr, int timeoutMs = 25'000)
{
  return prodigyRunBlockingSSHCommand(session, fd, command, &output, failure, timeoutMs);
}

static inline void mothershipHydrateTopologyRemoteCandidateSSH(const MothershipProdigyCluster& cluster, MothershipProdigyClusterMachine& candidate)
{
  if (candidate.ssh.address.size() == 0)
  {
    // Managed remote topology machines often do not carry an explicit SSH
    // address; prefer public reachability for Mothership-originated control.
    if (const ClusterMachineAddress *publicAddress = prodigyFirstClusterMachineAddress(candidate.addresses.publicAddresses); publicAddress != nullptr)
    {
      candidate.ssh.address = publicAddress->address;
    }
    else if (const ClusterMachineAddress *privateAddress = prodigyFirstClusterMachineAddress(candidate.addresses.privateAddresses); privateAddress != nullptr)
    {
      candidate.ssh.address = privateAddress->address;
    }
  }

  if (candidate.ssh.port == 0)
  {
    candidate.ssh.port = 22;
  }

  if (candidate.ssh.user.size() == 0)
  {
    if (cluster.bootstrapSshUser.size() > 0)
    {
      candidate.ssh.user = cluster.bootstrapSshUser;
    }
    else
    {
      candidate.ssh.user.assign(defaultMothershipClusterSSHUser());
    }
  }

  if (candidate.ssh.privateKeyPath.size() == 0)
  {
    candidate.ssh.privateKeyPath = cluster.bootstrapSshPrivateKeyPath;
  }

  if (candidate.ssh.hostPublicKeyOpenSSH.size() == 0)
  {
    candidate.ssh.hostPublicKeyOpenSSH = cluster.bootstrapSshHostKeyPackage.publicKeyOpenSSH;
  }
}
