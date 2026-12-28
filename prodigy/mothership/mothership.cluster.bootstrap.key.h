#pragma once

// Per-cluster bootstrap SSH keys.
//
// createCluster generates a fresh ed25519 bootstrap key for every cluster that
// reaches its machines over SSH. Mothership and the cluster's Brains use only
// that key for the cluster's machines; a caller-supplied key package or key
// file is never adopted as a cluster's bootstrap key, so no key is shared
// across clusters.
//
// Adopted machines (local clusters) were not created by Mothership, so they
// cannot carry the cluster key before first contact. The request that adopts
// a machine may name an operator key (the cluster's bootstrapSshPrivateKeyPath
// or the machine's sshPrivateKeyPath). Mothership uses that operator key once,
// only to append the cluster's public key to the machine's authorized_keys,
// then proves the cluster key logs in. The operator key path is neither stored
// in the cluster record nor sent to the cluster; the stored install path is
// the default cluster key path on every machine.

#include <prodigy/iaas/bootstrap.ssh.h>
#include <prodigy/mothership/mothership.cluster.reconcile.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/mothership/mothership.ssh.h>
#include <prodigy/remote.bootstrap.h>

struct MothershipFirstContactKey {
  ClusterMachineSSH ssh;   // address, port, user and pinned host key of the adopted machine
  String operatorKeyPath;  // operator key file used once to install the cluster key
};

static inline bool mothershipClusterUsesBootstrapSSH(const MothershipProdigyCluster& cluster)
{
  switch (cluster.deploymentMode)
  {
    case MothershipClusterDeploymentMode::remote:
      return true;
    case MothershipClusterDeploymentMode::test:
      return cluster.test.spareMachineCount != 0;
    case MothershipClusterDeploymentMode::local:
      return cluster.machines.empty() == false;
  }
  return false;
}

// The SSH coordinates registry normalization will store for this machine.
static inline void mothershipFirstContactSSH(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, ClusterMachineSSH& ssh)
{
  ssh = machine.ssh;
  if (ssh.address.size() == 0)
  {
    if (const ClusterMachineAddress *address = prodigyFirstClusterMachineAddress(machine.addresses.privateAddresses); address != nullptr) ssh.address = address->address;
    else if (const ClusterMachineAddress *address = prodigyFirstClusterMachineAddress(machine.addresses.publicAddresses); address != nullptr) ssh.address = address->address;
  }
  if (ssh.port == 0) ssh.port = 22;
  if (ssh.user.size() == 0)
  {
    if (cluster.bootstrapSshUser.size() > 0) ssh.user = cluster.bootstrapSshUser;
    else ssh.user.assign("root"_ctv);
  }
}

static inline bool mothershipGenerateClusterBootstrapSSHKey(const MothershipProdigyCluster& cluster, Vault::SSHKeyPackage& package, String *failure)
{
  String comment = {};
  if (cluster.name.size() > 0) comment.snprintf<"prodigy-bootstrap-{}"_ctv>(cluster.name);
  else comment.assign("prodigy-bootstrap"_ctv);
  return Vault::generateSSHKeyPackageEd25519(package, comment, failure);
}

// Run once on a createCluster request, before it is stored. Generates the
// cluster's key, rejects any supplied client key, and moves adopted machines'
// operator keys into firstContacts (local clusters only).
static inline bool mothershipPrepareClusterBootstrapSSHKey(MothershipProdigyCluster& cluster,
                                                           Vector<MothershipFirstContactKey>& firstContacts,
                                                           String *failure)
{
  firstContacts.clear();
  if (failure) failure->clear();
  if (mothershipClusterUsesBootstrapSSH(cluster) == false) return true;

  if (prodigyBootstrapSSHKeyPackageConfigured(cluster.bootstrapSshKeyPackage))
  {
    if (failure) failure->assign("bootstrapSshKeyPackage is not accepted: createCluster generates a bootstrap SSH key for each cluster"_ctv);
    return false;
  }

  if (cluster.machines.empty() == false)
  {
    for (MothershipProdigyClusterMachine& machine : cluster.machines)
    {
      MothershipFirstContactKey contact = {};
      mothershipFirstContactSSH(cluster, machine, contact.ssh);
      contact.operatorKeyPath = machine.ssh.privateKeyPath.size() > 0 ? machine.ssh.privateKeyPath : cluster.bootstrapSshPrivateKeyPath;
      if (contact.operatorKeyPath.size() == 0)
      {
        if (failure) failure->assign("adopted machines require an operator ssh key (bootstrapSshPrivateKeyPath or the machine's sshPrivateKeyPath) to install the cluster's bootstrap key"_ctv);
        firstContacts.clear();
        return false;
      }
      machine.ssh.privateKeyPath.assign(prodigyDefaultBootstrapSSHPrivateKeyPath());
      firstContacts.push_back(std::move(contact));
    }
  }
  else if (cluster.bootstrapSshPrivateKeyPath.size() > 0 &&
           cluster.bootstrapSshPrivateKeyPath.equals(prodigyDefaultBootstrapSSHPrivateKeyPath()) == false)
  {
    if (failure) failure->assign("bootstrapSshPrivateKeyPath is accepted only to reach declared adopted machines once: createCluster generates a bootstrap SSH key for each cluster"_ctv);
    return false;
  }

  cluster.bootstrapSshPrivateKeyPath.assign(prodigyDefaultBootstrapSSHPrivateKeyPath());
  if (mothershipGenerateClusterBootstrapSSHKey(cluster, cluster.bootstrapSshKeyPackage, failure) == false)
  {
    cluster.bootstrapSshKeyPackage.clear();
    firstContacts.clear();
    return false;
  }
  return true;
}

static inline const MothershipProdigyClusterMachine *mothershipFindDeclaredMachineBySSH(const MothershipProdigyCluster& cluster, const ClusterMachineSSH& ssh)
{
  for (const MothershipProdigyClusterMachine& machine : cluster.machines)
  {
    const uint16_t lhsPort = machine.ssh.port ? machine.ssh.port : 22;
    const uint16_t rhsPort = ssh.port ? ssh.port : 22;
    if (machine.ssh.address.equals(ssh.address) && lhsPort == rhsPort) return &machine;
  }
  return nullptr;
}

// setLocalClusterMembership: keep the cluster's key (or generate one when the
// cluster has none yet), keep already-declared machines' stored key paths, and
// install the cluster key on each newly declared machine with the operator key
// named in this request.
static inline bool mothershipPrepareLocalMembershipBootstrapSSHKey(const MothershipProdigyCluster& current,
                                                                   MothershipProdigyCluster& desired,
                                                                   const String& operatorKeyPath,
                                                                   Vector<MothershipFirstContactKey>& firstContacts,
                                                                   String *failure)
{
  firstContacts.clear();
  if (failure) failure->clear();
  desired.bootstrapSshKeyPackage = current.bootstrapSshKeyPackage;
  desired.bootstrapSshPrivateKeyPath = current.bootstrapSshPrivateKeyPath;
  if (desired.machines.empty()) return true;

  if (prodigyBootstrapSSHKeyPackageConfigured(desired.bootstrapSshKeyPackage) == false)
  {
    if (mothershipGenerateClusterBootstrapSSHKey(desired, desired.bootstrapSshKeyPackage, failure) == false)
    {
      desired.bootstrapSshKeyPackage.clear();
      return false;
    }
    desired.bootstrapSshPrivateKeyPath.assign(prodigyDefaultBootstrapSSHPrivateKeyPath());
  }
  if (desired.bootstrapSshPrivateKeyPath.size() == 0) desired.bootstrapSshPrivateKeyPath.assign(prodigyDefaultBootstrapSSHPrivateKeyPath());

  for (MothershipProdigyClusterMachine& machine : desired.machines)
  {
    MothershipFirstContactKey contact = {};
    mothershipFirstContactSSH(desired, machine, contact.ssh);
    if (const MothershipProdigyClusterMachine *existing = mothershipFindDeclaredMachineBySSH(current, contact.ssh); existing != nullptr)
    {
      machine.ssh.privateKeyPath = existing->ssh.privateKeyPath;
      continue;
    }
    contact.operatorKeyPath = machine.ssh.privateKeyPath.size() > 0 ? machine.ssh.privateKeyPath : operatorKeyPath;
    if (contact.operatorKeyPath.size() == 0)
    {
      if (failure) failure->assign("newly adopted machines require an operator ssh key (bootstrapSshPrivateKeyPath or the machine's sshPrivateKeyPath) to install the cluster's bootstrap key"_ctv);
      firstContacts.clear();
      return false;
    }
    machine.ssh.privateKeyPath = desired.bootstrapSshPrivateKeyPath;
    firstContacts.push_back(std::move(contact));
  }
  return true;
}

static inline void mothershipRenderInstallClusterBootstrapKeyCommand(const String& publicKey, const String& authorizedKeysPath, String& command)
{
  command.clear();
  command.append("set -eu; umask 077; KEY="_ctv);
  prodigyAppendSingleQuotedShellLiteral(command, publicKey);
  if (authorizedKeysPath.size() > 0)
  {
    command.append("; AUTH="_ctv);
    prodigyAppendSingleQuotedShellLiteral(command, authorizedKeysPath);
  }
  else
  {
    command.append("; AUTH=\"$HOME/.ssh/authorized_keys\""_ctv);
  }
  command.append("; mkdir -p \"$(dirname \"$AUTH\")\"; touch \"$AUTH\"; grep -qxF \"$KEY\" \"$AUTH\" || printf '%s\\n' \"$KEY\" >> \"$AUTH\"; chmod 600 \"$AUTH\""_ctv);
}

static inline bool mothershipConnectWithClusterBootstrapKey(const MothershipFirstContactKey& contact, const Vault::SSHKeyPackage& clusterKey,
                                                            LIBSSH2_SESSION *& session, int& fd, String *failure)
{
  MothershipProdigyClusterMachine machine = {};
  machine.ssh = contact.ssh;
  machine.ssh.privateKeyPath.clear();
  const String installPath = prodigyDefaultBootstrapSSHPrivateKeyPath();
  return mothershipConnectSSHSession(machine, session, fd, failure, &clusterKey, &installPath);
}

struct MothershipBootstrapIdentity {
  String bootID = {};
  String machineID = {};
};

static MothershipBootstrapIdentity mothershipLocalBootstrapIdentity();

// Containers can share a boot ID and cloned images can share a machine ID.
// Without a complete identity, keep the result of the earlier address check.
static inline bool mothershipBootstrapSessionIsLocal(LIBSSH2_SESSION *& session, int& fd, const MothershipBootstrapIdentity& local)
{
  if (local.bootID.empty()) return false;
  String expected = {}, command = {}, answer = {};
#ifdef __APPLE__
  expected.snprintf<"{}\n"_ctv>(local.bootID);
  command.assign("/usr/sbin/sysctl -n kern.bootsessionuuid"_ctv);
#else
  if (local.machineID.empty()) return false;
  expected.snprintf<"{}\n{}"_ctv>(local.bootID, local.machineID);
  command.assign("boot=$(cat /proc/sys/kernel/random/boot_id) && machine=$(cat /etc/machine-id) && printf '%s\\n%s' \"$boot\" \"$machine\""_ctv);
#endif
  return prodigyRunBlockingSSHCommand(session, fd, command, &answer, nullptr, 10'000) && answer.equals(expected);
}

// Make the cluster key log in to one adopted machine. The operator key is
// used only when the cluster key is not yet accepted, and only to append the
// cluster's public key. authorizedKeysPath empty means the login user's
// ~/.ssh/authorized_keys.
static inline bool mothershipInstallClusterBootstrapKey(const MothershipFirstContactKey& contact,
                                                        const Vault::SSHKeyPackage& clusterKey,
                                                        const String& authorizedKeysPath,
                                                        bool *usedOperatorKey,
                                                        String *failure,
                                                        const MothershipBootstrapIdentity& local = mothershipLocalBootstrapIdentity())
{
  if (usedOperatorKey) *usedOperatorKey = false;
  LIBSSH2_SESSION *session = nullptr;
  int fd = -1;
  String clusterFailure = {};
  if (mothershipConnectWithClusterBootstrapKey(contact, clusterKey, session, fd, &clusterFailure))
  {
    const bool own = mothershipBootstrapSessionIsLocal(session, fd, local);
    mothershipCloseSSHSession(session, fd);
    if (own) return mothershipRejectOwnMachine(contact.ssh, failure);
    if (failure) failure->clear();
    return true;
  }

  MothershipProdigyClusterMachine operatorMachine = {};
  operatorMachine.ssh = contact.ssh;
  operatorMachine.ssh.privateKeyPath = contact.operatorKeyPath;
  String operatorFailure = {};
  if (mothershipConnectSSHSession(operatorMachine, session, fd, &operatorFailure) == false)
  {
    if (failure) failure->snprintf<"adopted machine {} accepts neither the cluster bootstrap key nor the operator key: {}"_ctv>(contact.ssh.address, operatorFailure);
    return false;
  }
  if (usedOperatorKey) *usedOperatorKey = true;
  if (mothershipBootstrapSessionIsLocal(session, fd, local))
  {
    mothershipCloseSSHSession(session, fd);
    return mothershipRejectOwnMachine(contact.ssh, failure);
  }

  String publicKey = {};
  publicKey.assign(clusterKey.publicKeyOpenSSH);
  while (publicKey.size() > 0 && (publicKey[publicKey.size() - 1] == '\n' || publicKey[publicKey.size() - 1] == '\r' || publicKey[publicKey.size() - 1] == ' '))
  {
    publicKey.trim(1);
  }
  String command = {};
  mothershipRenderInstallClusterBootstrapKeyCommand(publicKey, authorizedKeysPath, command);
  String commandFailure = {};
  const bool installed = prodigyRunBlockingSSHCommand(session, fd, command, &commandFailure);
  mothershipCloseSSHSession(session, fd);
  if (installed == false)
  {
    if (failure) failure->snprintf<"failed to install the cluster bootstrap key on {}: {}"_ctv>(contact.ssh.address, commandFailure);
    return false;
  }

  if (mothershipConnectWithClusterBootstrapKey(contact, clusterKey, session, fd, &clusterFailure) == false)
  {
    if (failure) failure->snprintf<"cluster bootstrap key still rejected by {} after install: {}"_ctv>(contact.ssh.address, clusterFailure);
    return false;
  }
  mothershipCloseSSHSession(session, fd);
  if (failure) failure->clear();
  return true;
}

// installed, when given, counts the leading contacts that now accept the
// cluster key, also when a later one fails.
static inline bool mothershipInstallClusterBootstrapKeys(const Vector<MothershipFirstContactKey>& firstContacts,
                                                         const Vault::SSHKeyPackage& clusterKey,
                                                         String *failure,
                                                         uint32_t *installed = nullptr)
{
  if (installed) *installed = 0;
  for (const MothershipFirstContactKey& contact : firstContacts)
  {
    if (mothershipInstallClusterBootstrapKey(contact, clusterKey, {}, nullptr, failure) == false) return false;
    if (installed) *installed += 1;
  }
  return true;
}

static inline void mothershipRenderRemoveClusterBootstrapKeyCommand(const String& publicKey, const String& authorizedKeysPath, String& command)
{
  command.clear();
  command.append("set -eu; umask 077; KEY="_ctv);
  prodigyAppendSingleQuotedShellLiteral(command, publicKey);
  if (authorizedKeysPath.size() > 0)
  {
    command.append("; AUTH="_ctv);
    prodigyAppendSingleQuotedShellLiteral(command, authorizedKeysPath);
  }
  else
  {
    command.append("; AUTH=\"$HOME/.ssh/authorized_keys\""_ctv);
  }
  // grep -v exits 1 when it keeps no line, which is not an error here.
  command.append("; [ -f \"$AUTH\" ] || exit 0; TMP=$(mktemp \"$AUTH.XXXXXX\"); trap 'rm -f \"$TMP\"' EXIT; { grep -vxF \"$KEY\" \"$AUTH\" || [ $? -eq 1 ]; } > \"$TMP\"; chmod 600 \"$TMP\"; mv -f \"$TMP\" \"$AUTH\""_ctv);
}

// Takes the cluster's public key back out of an adopted machine's
// authorized_keys, logging in with the cluster key itself.  For a creation
// that installed the key and then failed before the cluster was stored: the
// key belongs to no cluster then.  authorizedKeysPath as for install.
static inline bool mothershipRemoveClusterBootstrapKey(const MothershipFirstContactKey& contact,
                                                       const Vault::SSHKeyPackage& clusterKey,
                                                       const String& authorizedKeysPath,
                                                       String *failure)
{
  LIBSSH2_SESSION *session = nullptr;
  int fd = -1;
  String connectFailure = {};
  if (mothershipConnectWithClusterBootstrapKey(contact, clusterKey, session, fd, &connectFailure) == false)
  {
    if (failure) failure->snprintf<"cannot reach {} with the cluster bootstrap key to remove it: {}"_ctv>(contact.ssh.address, connectFailure);
    return false;
  }
  String publicKey = {};
  publicKey.assign(clusterKey.publicKeyOpenSSH);
  while (publicKey.size() > 0 && (publicKey[publicKey.size() - 1] == '\n' || publicKey[publicKey.size() - 1] == '\r' || publicKey[publicKey.size() - 1] == ' '))
  {
    publicKey.trim(1);
  }
  String command = {};
  mothershipRenderRemoveClusterBootstrapKeyCommand(publicKey, authorizedKeysPath, command);
  String commandFailure = {};
  const bool removed = prodigyRunBlockingSSHCommand(session, fd, command, &commandFailure);
  mothershipCloseSSHSession(session, fd);
  if (removed == false)
  {
    if (failure) failure->snprintf<"failed to remove the cluster bootstrap key from {}: {}"_ctv>(contact.ssh.address, commandFailure);
    return false;
  }
  if (failure) failure->clear();
  return true;
}

// Removes the cluster key from the first count contacts, all of them even
// when one fails; failure names the first that did.
static inline bool mothershipRemoveClusterBootstrapKeys(const Vector<MothershipFirstContactKey>& firstContacts,
                                                        uint32_t count,
                                                        const Vault::SSHKeyPackage& clusterKey,
                                                        String *failure)
{
  if (failure) failure->clear();
  bool removedAll = true;
  for (uint32_t index = 0; index < count && index < firstContacts.size(); ++index)
  {
    String removeFailure = {};
    if (mothershipRemoveClusterBootstrapKey(firstContacts[index], clusterKey, {}, &removeFailure) == false)
    {
      if (removedAll && failure) *failure = removeFailure;
      removedAll = false;
    }
  }
  return removedAll;
}
