#pragma once

#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <prodigy/mothership/mothership.tidesdb.migration.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.virtual.datacenter.recovery.h>
#include <prodigy/remote.bootstrap.h>

// Explicit operator-requested format migration. Normal readers never call this
// owner, and the old database format is opened only by the bundled v9 exporter
// against a private copy. Mothership retains launch and filesystem authority.
namespace MothershipTidesMigration {
namespace fs = std::filesystem;
inline String text(const std::string& value) { String result; result.assign(value.data(), value.size()); return result; }
inline std::string str(const String& value) { return std::string(reinterpret_cast<const char *>(value.data()), value.size()); }
inline std::string quote(const std::string& value) { String result; prodigyAppendShellSingleQuoted(result, text(value)); return str(result); }
inline void require(bool value, const char *message) { if (!value) throw std::runtime_error(message); }
// `grep -q` intentionally stops after its first match.  Under pipefail that
// can leave printf with SIGPIPE when /proc contains many descriptors, turning
// a valid retained preflight into a false rejection.  Redirect ordinary grep
// output instead, so it consumes the complete descriptor listing while its
// exact-match exit status remains the check result.
inline std::string descriptorLockCheckCommand(const std::string& lockPath) {
  return "printf '%s\\n' \"$fds\" | grep -Fx "+quote(lockPath)+" > /dev/null; ";
}
inline std::string read(const fs::path& path) {
  std::ifstream input(path, std::ios::binary); require(bool(input), "migration input unreadable");
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
inline void durable(const fs::path& path, const String& bytes) {
  String directory = text(path.parent_path().string()), failure;
  require(mothershipVDCDurableWrite(directory, path.filename().c_str(), bytes, &failure), "migration checkpoint write failed");
}
inline std::string digest(const fs::path& path) {
  String value, failure; require(prodigyComputeFileSHA256Hex(text(path.string()), value, &failure), "migration file digest failed"); return str(value);
}
inline uint128_t uuid(const std::string& value) {
  require(value.size() >= 3 && value.size() <= 34 && value.substr(0, 2) == "0x", "migration UUID must be hexadecimal");
  require(value.substr(2).find_first_not_of("0123456789abcdef")==std::string::npos,"invalid migration UUID");
  uint128_t result=String::numberFromHexString<uint128_t>(text(value));
  require(result != 0, "zero migration UUID"); return result;
}
inline std::string field(simdjson::dom::element object, const char *key) {
  std::string_view value; require(object[key].get_string().get(value) == simdjson::SUCCESS && !value.empty(), "missing migration plan string");
  require(value.find('\0') == std::string_view::npos, "NUL in migration plan"); return std::string(value);
}
inline void pathCheck(const std::string& value) {
  fs::path p(value); require(p.is_absolute() && p.lexically_normal() == p && value.size() > 5 && value.back() != '/', "unsafe migration path");
  for (const auto& item : p) require(item != "..", "parent traversal in migration path");
}
struct Machine {
  uint128_t uuid = 0; std::string linuxID, address, installedRuntimeSHA, installedBundleSHA; MothershipProdigyClusterMachine registered;
};
struct Plan {
  std::string identity, operationRoot, registryRoot, bundle, runtimeRoot, statePath, secretsPath, oldRuntimeSHA, oldBundleSHA, planSHA;
  uint128_t operationID = 0, clusterUUID = 0;
  std::vector<Machine> machines;
};
inline Plan parse(const char *file) {
  struct stat st {}; require(::lstat(file, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0077) == 0 && st.st_nlink == 1 && st.st_uid == ::geteuid(), "migration plan must be a private owned regular file");
  require(st.st_size > 0 && st.st_size <= 65536, "migration plan size invalid");
  simdjson::dom::parser parser; simdjson::dom::element doc;
  const auto contents = read(file); require(parser.parse(contents).get(doc) == simdjson::SUCCESS, "migration plan JSON invalid");
  // Schemas two through four carried the retired retained-fleet recovery
  // modes. Only the ordinary uniform-predecessor migration remains.
  uint64_t version = 0; require(doc["schemaVersion"].get_uint64().get(version) == simdjson::SUCCESS && version == 1, "unsupported migration plan");
  Plan p; p.identity = field(doc, "clusterUUID"); p.clusterUUID = uuid(p.identity); p.operationID = uuid(field(doc,"operationID"));
  p.operationRoot=field(doc,"operationRoot"); p.registryRoot=field(doc,"registryRoot"); p.bundle=field(doc,"bundlePath");
  p.runtimeRoot=field(doc,"runtimeRoot"); p.statePath=field(doc,"statePath"); p.secretsPath=field(doc,"secretsPath");
  p.oldRuntimeSHA=field(doc,"expectedOldRuntimeSHA256"); p.oldBundleSHA=field(doc,"expectedOldBundleSHA256"); p.planSHA=digest(file);
  for (const auto& v : {p.operationRoot,p.registryRoot,p.bundle,p.runtimeRoot,p.statePath,p.secretsPath}) pathCheck(v);
  require(prodigyIsSHA256HexDigest(text(p.oldRuntimeSHA)) && prodigyIsSHA256HexDigest(text(p.oldBundleSHA)), "invalid old runtime identities");
  require(p.operationRoot.find_first_not_of("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")==std::string::npos,"operation root cannot contain systemd specifiers or whitespace");
  require(p.statePath != p.secretsPath && p.runtimeRoot != p.operationRoot, "overlapping migration paths");
  simdjson::dom::array machines; require(doc["machines"].get_array().get(machines) == simdjson::SUCCESS, "migration machines missing");
  for (auto value : machines) { Machine m; m.uuid=uuid(field(value,"machineUUID")); m.linuxID=field(value,"linuxMachineID"); m.address=field(value,"sshAddress");
    m.installedRuntimeSHA=p.oldRuntimeSHA; m.installedBundleSHA=p.oldBundleSHA;
    require(prodigyIsSHA256HexDigest(text(m.installedRuntimeSHA)) && prodigyIsSHA256HexDigest(text(m.installedBundleSHA)), "invalid installed runtime identity");
    require(m.linuxID.size()==32 && m.linuxID.find_first_not_of("0123456789abcdef")==std::string::npos, "invalid Linux machine identity");
    for (const auto& old : p.machines) require(old.uuid!=m.uuid && old.linuxID!=m.linuxID && old.address!=m.address, "duplicate migration machine");
    p.machines.push_back(std::move(m)); }
  require(p.machines.size()==3, "migration requires the explicitly selected three-Brain cluster");
  // The retired cross-cluster initial-seed runtime repair used this key.
  // A plan that still carries it is rejected rather than run as a migration.
  simdjson::dom::element retiredRepair;
  require(doc["initialSeedRuntimeRepair"].get(retiredRepair)!=simdjson::SUCCESS,
          "initial seed runtime repair is retired");
  return p;
}

// Adoption intent can predate runtime UUID assignment. The persisted topology
// supplies that UUID; registered adoption data remains the SSH authority.
inline void resolveRegisteredMachine(const MothershipProdigyCluster& cluster, Machine& machine) {
  const MothershipProdigyClusterMachine *registered=nullptr;
  for(const auto& candidate:cluster.machines) if(str(candidate.ssh.address)==machine.address) {
    require(registered==nullptr,"ambiguous registered migration SSH address"); registered=&candidate;
  }
  require(registered && registered->isBrain && (registered->uuid==0 || registered->uuid==machine.uuid),"migration adoption identity mismatch");
  ClusterMachine adopted; mothershipFillAdoptedClusterMachine(*registered,adopted);
  const ClusterMachine *runtime=nullptr;
  for(const auto& candidate:cluster.topology.machines) if(candidate.uuid==machine.uuid) {
    require(runtime==nullptr,"ambiguous migration runtime UUID"); runtime=&candidate;
  }
  require(runtime && runtime->isBrain && runtime->sameIdentityAs(adopted) && str(runtime->ssh.address)==machine.address,"migration runtime identity differs from registered topology");
  require(registered->ssh.port && str(registered->ssh.user)=="root" && !registered->ssh.hostPublicKeyOpenSSH.empty(),"registered migration SSH authority incomplete");
  machine.registered=*registered;
}

inline std::string quiesceServiceCommand(bool retainedRecoveryVerified = false) {
  String stop; mothershipBuildTidesDBMigrationServiceQuiesceCommand(stop, retainedRecoveryVerified);
  return "if test \"$(systemctl show -p MainPID --value prodigy)\" != 0; then\n"+str(stop)+"\nfi; test \"$(systemctl show -p MainPID --value prodigy)\" = 0; ";
}

// Shared stopped-runtime publication. Both recovery owners retain the exact
// predecessor and reconcile existing roots by identity before any rename.
inline std::string retainedRuntimePublicationCommand(
    const std::string& root,const std::string& staged,const std::string& retained,
    const std::string& oldRuntimeSHA,const std::string& oldBundleSHA,const std::string& newRuntimeSHA)
{
  std::string cmd="test \"$(systemctl show -p MainPID --value prodigy)\" = 0; ";
  cmd+="if test -e "+quote(retained)+"; then test \"$(sha256sum "+quote(retained+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(oldRuntimeSHA)+"; else test \"$(sha256sum "+quote(root+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(oldRuntimeSHA)+"; test \"$(sha256sum "+quote(root+"/prodigy.bundle.tar.zst")+" | cut -d' ' -f1)\" = "+quote(oldBundleSHA)+"; mv -T "+quote(root)+" "+quote(retained)+"; sync -f "+quote(fs::path(root).parent_path().string())+"; fi; ";
  // A controller can die during the copy after retaining the source. Preserve
  // that incomplete copy under a unique name, then copy the immutable staged
  // release again. Never merge a partial tree into the published runtime.
  const auto pending=root+".migration-new";
  cmd+="if test ! -e "+quote(root)+"; then test ! -L "+quote(pending)+"; if test -e "+quote(pending)+
       "; then test -d "+quote(pending)+"; test \"$(stat -c %u "+quote(pending)+")\" = 0; interrupted=$(mktemp -d "+
       quote(retained+".interrupted-copy.XXXXXX")+"); mv -T "+quote(pending)+" \"$interrupted/runtime\"; sync -f \"$interrupted\"; fi; cp -a --reflink=auto "+quote(staged)+" "+quote(pending)+"; sync -f "+quote(pending)+"; mv -T "+quote(pending)+" "+quote(root)+"; sync -f "+quote(fs::path(root).parent_path().string())+"; fi; ";
  return cmd+"test \"$(sha256sum "+quote(root+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(newRuntimeSHA)+"; ";
}

inline std::string remoteRecoveryStrictShell(const std::string& script) {
  // Recovery commands run through SSH accounts whose noninteractive startup
  // environment is not part of the admitted runtime.  BASH_ENV must not add
  // account-local code to an operation-bound predicate or action.
  return "env -u BASH_ENV bash --noprofile --norc -euo pipefail -c "+quote(script);
}

inline std::string runtimeStartupFenceDropinPath(const std::string& bindingSHA,
                                                 const std::string& dropinDirectory = "/etc/systemd/system/prodigy.service.d") {
  require(prodigyIsSHA256HexDigest(text(bindingSHA)), "runtime fence binding digest invalid");
  pathCheck(dropinDirectory);
  return dropinDirectory+"/99-tidesdb-migration-"+bindingSHA.substr(0,16)+".conf";
}

inline std::string runtimeStartupFenceCommand(const std::string& operationRoot,const std::string& bindingSHA,
                                              const std::string& dropinDirectory = "/etc/systemd/system/prodigy.service.d",
                                              bool inhibitAutomaticRestart = false) {
  pathCheck(operationRoot); require(prodigyIsSHA256HexDigest(text(bindingSHA)), "runtime fence binding digest invalid");
  const auto fence=operationRoot+"/writers-fenced";
  const auto dropin=runtimeStartupFenceDropinPath(bindingSHA,dropinDirectory);
  const auto content="[Unit]\nConditionPathExists=!"+fence+"\n"+
      (inhibitAutomaticRestart ? "[Service]\nRestart=no\n" : "");
  return "umask 077; printf %s "+quote(bindingSHA)+" > "+quote(fence+".new")+"; sync -f "+quote(fence+".new")+"; mv -T "+quote(fence+".new")+" "+quote(fence)+"; sync -f "+quote(operationRoot)+"; mkdir -p "+quote(dropinDirectory)+"; printf %s "+quote(content)+" > "+quote(dropin+".new")+"; sync -f "+quote(dropin+".new")+"; mv -T "+quote(dropin+".new")+" "+quote(dropin)+"; sync -f "+quote(dropinDirectory)+"; systemctl daemon-reload";
}

inline std::string runtimeStartupFencePredicate(const std::string& operationRoot,const std::string& bindingSHA,
                                                const std::string& dropinDirectory = "/etc/systemd/system/prodigy.service.d",
                                                bool inhibitAutomaticRestart = false) {
  pathCheck(operationRoot); require(prodigyIsSHA256HexDigest(text(bindingSHA)), "runtime fence binding digest invalid");
  const auto fence=operationRoot+"/writers-fenced";
  const auto dropin=runtimeStartupFenceDropinPath(bindingSHA,dropinDirectory);
  const auto content="[Unit]\nConditionPathExists=!"+fence+"\n"+
      (inhibitAutomaticRestart ? "[Service]\nRestart=no\n" : "");
  const auto conditions="import json,sys;d=json.load(sys.stdin);x=[r for r in d['data'] if r[0]=='ConditionPathExists' and r[3]==sys.argv[1]];assert d['type']=='a(sbbsi)' and len(x)==1 and x[0][1:3]==[False,True] and isinstance(x[0][4],int)";
  return "test -f "+quote(fence)+"; test ! -L "+quote(fence)+"; test \"$(stat -c '%u:%a:%h' "+quote(fence)+")\" = '0:600:1'; test \"$(cat "+quote(fence)+")\" = "+quote(bindingSHA)+
      "; test -f "+quote(dropin)+"; test ! -L "+quote(dropin)+"; test \"$(stat -c '%u:%a:%h' "+quote(dropin)+")\" = '0:600:1'; printf %s "+quote(content)+" | cmp -s - "+quote(dropin)+
      "; systemctl show -p DropInPaths --value prodigy | tr ' ' '\\n' | grep -Fx -- "+quote(dropin)+" > /dev/null; test \"$(systemctl show -p NeedDaemonReload --value prodigy)\" = no; "+
      (inhibitAutomaticRestart ? "test \"$(systemctl show -p Restart --value prodigy)\" = no; " : "")+
      "busctl --json=short get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/prodigy_2eservice org.freedesktop.systemd1.Unit Conditions | python3 -c "+quote(conditions)+" "+quote(fence)+"; ";
}

// Releases only this operation's exact fence.  The released files remain as
// immutable operation evidence; a retry accepts that retained pair, never an
// ambient unit policy or a same-named file with different contents.
inline std::string runtimeStartupUnfencePredicate(const std::string& operationRoot,const std::string& bindingSHA,
                                                  const std::string& dropinDirectory = "/etc/systemd/system/prodigy.service.d",
                                                  bool inhibitAutomaticRestart = false) {
  pathCheck(operationRoot); require(prodigyIsSHA256HexDigest(text(bindingSHA)), "runtime unfence binding digest invalid");
  const auto fence=operationRoot+"/writers-fenced";
  const auto dropin=runtimeStartupFenceDropinPath(bindingSHA,dropinDirectory);
  const auto releasedFence=operationRoot+"/writers-fenced.released";
  const auto releasedDropin=operationRoot+"/startup-fence-"+bindingSHA.substr(0,16)+".conf.released";
  const auto content="[Unit]\nConditionPathExists=!"+fence+"\n"+
      (inhibitAutomaticRestart ? "[Service]\nRestart=no\n" : "");
  const auto exactFence = [&](const std::string& path) {
    return "test -f "+quote(path)+"; test ! -L "+quote(path)+"; test \"$(stat -c '%u:%a:%h' "+quote(path)+")\" = '0:600:1'; test \"$(cat "+quote(path)+")\" = "+quote(bindingSHA)+"; ";
  };
  const auto exactDropin = [&](const std::string& path) {
    return "test -f "+quote(path)+"; test ! -L "+quote(path)+"; test \"$(stat -c '%u:%a:%h' "+quote(path)+")\" = '0:600:1'; printf %s "+quote(content)+" | cmp -s - "+quote(path)+"; ";
  };
  // Check the show command independently: `! pipeline` alone would turn a
  // systemctl failure into a superficially successful absence result.
  const auto absentLoadedDropin = "loaded=$(systemctl show -p DropInPaths --value prodigy); ! printf '%s\\n' \"$loaded\" | tr ' ' '\\n' | grep -Fx -- "+quote(dropin)+" > /dev/null; test \"$(systemctl show -p NeedDaemonReload --value prodigy)\" = no; ";
  return exactFence(releasedFence)+exactDropin(releasedDropin)+
      "test ! -e "+quote(fence)+"; test ! -L "+quote(fence)+"; test ! -e "+quote(dropin)+"; test ! -L "+quote(dropin)+"; "+absentLoadedDropin;
}

inline std::string runtimeStartupUnfenceCommand(const std::string& operationRoot,const std::string& bindingSHA,
                                                const std::string& dropinDirectory = "/etc/systemd/system/prodigy.service.d",
                                                bool inhibitAutomaticRestart = false) {
  pathCheck(operationRoot); require(prodigyIsSHA256HexDigest(text(bindingSHA)), "runtime unfence binding digest invalid");
  const auto fence=operationRoot+"/writers-fenced";
  const auto dropin=runtimeStartupFenceDropinPath(bindingSHA,dropinDirectory);
  const auto releasedFence=operationRoot+"/writers-fenced.released";
  const auto releasedDropin=operationRoot+"/startup-fence-"+bindingSHA.substr(0,16)+".conf.released";
  const auto released=runtimeStartupUnfencePredicate(operationRoot,bindingSHA,dropinDirectory,inhibitAutomaticRestart);
  const auto exactFence = [&](const std::string& path) {
    return "test -f "+quote(path)+"; test ! -L "+quote(path)+"; test \"$(stat -c '%u:%a:%h' "+quote(path)+")\" = '0:600:1'; test \"$(cat "+quote(path)+")\" = "+quote(bindingSHA)+"; ";
  };
  const auto content="[Unit]\nConditionPathExists=!"+fence+"\n"+
      (inhibitAutomaticRestart ? "[Service]\nRestart=no\n" : "");
  const auto exactDropin = [&](const std::string& path) {
    return "test -f "+quote(path)+"; test ! -L "+quote(path)+"; test \"$(stat -c '%u:%a:%h' "+quote(path)+")\" = '0:600:1'; printf %s "+quote(content)+" | cmp -s - "+quote(path)+"; ";
  };
  // Each item has exactly one authenticated location.  A fully active pair
  // also proves its live systemd state; a partial pair is an interrupted own
  // release and is completed only after both retained/active forms validate.
  const auto itemForms = "test ! -L "+quote(fence)+"; test ! -L "+quote(releasedFence)+"; test ! -L "+quote(dropin)+"; test ! -L "+quote(releasedDropin)+"; "+
      "if test -e "+quote(fence)+"; then test ! -e "+quote(releasedFence)+"; "+exactFence(fence)+"else "+exactFence(releasedFence)+"fi; "+
      "if test -e "+quote(dropin)+"; then test ! -e "+quote(releasedDropin)+"; "+exactDropin(dropin)+"else "+exactDropin(releasedDropin)+"fi; ";
  const auto fullyActive = "test -e "+quote(fence)+" && test -e "+quote(dropin)+"; "+
      runtimeStartupFencePredicate(operationRoot,bindingSHA,dropinDirectory,inhibitAutomaticRestart)+
      "test ! -e "+quote(releasedFence)+"; test ! -e "+quote(releasedDropin)+"; ";
  const auto moveRemaining = "if test -e "+quote(dropin)+"; then mv -T "+quote(dropin)+" "+quote(releasedDropin)+"; sync -f "+quote(operationRoot)+"; fi; "+
      "if test -e "+quote(fence)+"; then mv -T "+quote(fence)+" "+quote(releasedFence)+"; sync -f "+quote(operationRoot)+"; fi; "+
      "systemctl daemon-reload; "+released;
  return "test \"$(stat -c '%d' "+quote(operationRoot)+")\" = \"$(stat -c '%d' "+quote(dropinDirectory)+")\"; "+
      itemForms+"if test -e "+quote(fence)+" && test -e "+quote(dropin)+"; then "+fullyActive+"fi; "+moveRemaining;
}

inline std::string remoteRecoveryMarkerPredicate(const std::string& path,const std::string& bindingSHA) {
  pathCheck(path); require(prodigyIsSHA256HexDigest(text(bindingSHA)),"remote recovery binding digest invalid");
  return "test -f "+quote(path)+"; test ! -L "+quote(path)+"; test \"$(stat -c '%u:%a:%h' "+quote(path)+
         ")\" = '0:600:1'; test \"$(cat "+quote(path)+")\" = "+quote(bindingSHA)+"; ";
}
// A recovery action may have completed after its controller lost the SSH
// reply.  Every destructive remote step therefore writes an operation-bound
// marker only after its predicate succeeds; a retry verifies that marker and
// predicate, never issues the action again based on path existence alone.
inline std::string remoteRecoveryAttestedCommand(const std::string& operationRoot,
                                                 const std::string& bindingSHA,
                                                 const std::string& phase,
                                                 const std::string& safePrecondition,
                                                 const std::string& predicate,
                                                 const std::string& action) {
  pathCheck(operationRoot); require(prodigyIsSHA256HexDigest(text(bindingSHA)), "remote recovery binding digest invalid");
  require(!phase.empty() && phase.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string::npos,
          "remote recovery phase name invalid");
  const auto marker=operationRoot+"/remote-recovery-"+phase;
  const auto effectLock=operationRoot+"/remote-recovery-effect.lock";
  // A shell disables errexit throughout an `if` condition. Execute predicates
  // in a fresh strict shell so an earlier failed identity check cannot be
  // hidden by a later successful command in the same predicate.
  const auto probe=remoteRecoveryStrictShell(predicate);
  const auto perform=remoteRecoveryStrictShell(safePrecondition+"\n"+action+"\n"+predicate);
  const auto checkMarker=[&](const std::string& path) {
    return remoteRecoveryMarkerPredicate(path,bindingSHA);
  };
  const auto publish="mv -T "+quote(marker+".new")+" "+quote(marker)+"; sync -f "+quote(operationRoot)+"; ";
  const auto seal="umask 077; test ! -e "+quote(marker+".new")+"; test ! -L "+quote(marker+".new")+
                  "; (set -o noclobber; printf %s "+quote(bindingSHA)+" > "+quote(marker+".new")+"); "+
                  checkMarker(marker+".new")+"sync -f "+quote(marker+".new")+"; "+publish;
  // First reconcile the postcondition.  In particular, an SSH disconnect
  // between a destructive action and its durable marker must never cause a
  // retry to issue the action again.  A marker is only trusted when it is the
  // private, root-owned regular file for this exact immutable binding.
  const auto script="test -d "+quote(operationRoot)+"; test ! -L "+quote(operationRoot)+
         "; test \"$(stat -c '%u:%a' "+quote(operationRoot)+")\" = '0:700'; "
         "test ! -L "+quote(effectLock)+"; if test ! -e "+quote(effectLock)+"; then (umask 077; set -o noclobber; : > "+quote(effectLock)+") 2>/dev/null || :; fi; "
         "test -f "+quote(effectLock)+"; test ! -L "+quote(effectLock)+"; test \"$(stat -c '%u:%a:%h' "+quote(effectLock)+")\" = '0:600:1'; "
         "exec 9> "+quote(effectLock)+"; flock -n 9; test ! -L "+quote(marker)+
         "; test ! -L "+quote(marker+".new")+"; if test -e "+quote(marker)+"; then "+checkMarker(marker)+probe+
         "; elif test -e "+quote(marker+".new")+"; then "+checkMarker(marker+".new")+probe+"; "+publish+
         "else if "+probe+"; then :; else "+perform+"; fi; "+seal+"fi; ";
  return remoteRecoveryStrictShell(script)+"; ";
}

inline std::string remoteRecoveryCgroupFrozenPredicate(const std::string& serviceCgroup) {
  return "test -r "+quote(serviceCgroup+"/cgroup.events")+" && test \"$(awk '$1 == \"frozen\" { print $2 }' "+quote(serviceCgroup+"/cgroup.events")+
         ")\" = 1";
}

inline std::string remoteRecoveryCgroupUnpopulatedPredicate(const std::string& serviceCgroup) {
  return "test -r "+quote(serviceCgroup+"/cgroup.events")+" && test \"$(awk '$1 == \"populated\" { print $2 }' "+quote(serviceCgroup+"/cgroup.events")+
         ")\" = 0";
}

// Proves on one member that an operation never reached its fence: the source
// is not frozen, no recovery command still runs, and neither a fence nor a
// later effect exists, complete or partial. The fence is durable before its
// drop-in, so this holds across a restart of the source or of its machine.
inline std::string remoteRecoveryUnfencedSourceGuard(const std::string& operationRoot,const std::string& serviceCgroup,
                                                     const std::string& dropinDirectory = "/etc/systemd/system/prodigy.service.d") {
  pathCheck(operationRoot); pathCheck(dropinDirectory);
  const auto effectLock=operationRoot+"/remote-recovery-effect.lock";
  std::string guard="test \"$(awk '$1 == \"frozen\" { print $2 }' "+quote(serviceCgroup+"/cgroup.events")+")\" = 0; "
      "test ! -L "+quote(effectLock)+"; if test -e "+quote(effectLock)+"; then flock -n "+quote(effectLock)+" true; fi; ";
  for(const auto name:{"writers-fenced","remote-recovery-fenced","remote-recovery-frozen","remote-recovery-quiesced",
                        "remote-recovery-installed","remote-recovery-activation-ready","remote-recovery-started","stopped-proof.bin"}) {
    const auto path=operationRoot+"/"+name;
    guard+="test ! -e "+quote(path)+"; test ! -L "+quote(path)+"; test ! -e "+quote(path+".new")+"; test ! -L "+quote(path+".new")+"; ";
  }
  return guard+"if grep -rqsF -- "+quote(operationRoot+"/writers-fenced")+" "+quote(dropinDirectory)+"; then exit 1; fi; ";
}

inline std::string remoteRecoveryFreezeCgroupCommand(const std::string& serviceCgroup) {
  const auto script="test -w "+quote(serviceCgroup+"/cgroup.freeze")+"; printf 1 > "+quote(serviceCgroup+"/cgroup.freeze")+
         "; for i in $(seq 1 100); do "+remoteRecoveryCgroupFrozenPredicate(serviceCgroup)+" && break; sleep 0.05; done; "+
         remoteRecoveryCgroupFrozenPredicate(serviceCgroup)+"; ";
  return remoteRecoveryStrictShell(script)+"; ";
}

inline std::string remoteRecoveryKillFrozenCgroupCommand(const std::string& serviceCgroup) {
  const auto exited="{ test ! -e "+quote(serviceCgroup)+" || { "+remoteRecoveryCgroupUnpopulatedPredicate(serviceCgroup)+"; }; }";
  const auto script=remoteRecoveryCgroupFrozenPredicate(serviceCgroup)+"; test -w "+quote(serviceCgroup+"/cgroup.kill")+
         "; printf 1 > "+quote(serviceCgroup+"/cgroup.kill")+"; for i in $(seq 1 100); do "+
         exited+" && break; sleep 0.05; done; "+exited+"; ";
  return remoteRecoveryStrictShell(script)+"; ";
}
inline std::string runtimeServiceExecStartCheck(const std::string& runtimeRoot) {
  return "systemctl show -p ExecStart --value prodigy | grep -F -- "+quote(runtimeRoot+"/prodigy")+" > /dev/null; ";
}

class Execution final : public MothershipTidesDBMigrationHooks {
public:
  Plan plan; MothershipProdigyCluster cluster; MothershipTidesDBMigrationReceipt receipt;
  std::map<uint128_t, Machine*> machines; std::string localRuntime, remoteRoot, remoteRuntime; int lockFD=-1; std::vector<int> databaseLocks; std::vector<std::pair<std::string,std::string>> artifactLinks;
  explicit Execution(Plan p): plan(std::move(p)) {
    localRuntime=plan.operationRoot+"/runtime"; remoteRoot=plan.operationRoot+"/guest"; remoteRuntime=remoteRoot+"/runtime";
  }
  const std::string& serviceRuntimeRoot() const { return plan.runtimeRoot; }
  std::string serviceExecStartCheck() const {
    return runtimeServiceExecStartCheck(serviceRuntimeRoot());
  }
  ~Execution() { for (int fd : databaseLocks) ::close(fd); if(lockFD>=0) ::close(lockFD); }
  std::string tool(uint128_t machine, const char *name) const { return (machine ? remoteRuntime : localRuntime)+"/tools/"+name; }
  std::string environment(uint128_t machine) const { return "LD_LIBRARY_PATH="+quote((machine ? remoteRuntime : localRuntime)+"/lib")+" "; }
  bool command(uint128_t machine, const std::string& command, String *failure=nullptr, String *output=nullptr, int timeoutMs=600000) {
    if (!machine) return prodigyRunLocalShellCommand(text("set -euo pipefail; "+command), failure);
    auto found=machines.find(machine); if(found==machines.end()) { if(failure) failure->assign("migration machine is not registered"_ctv); return false; }
    const auto& ssh=found->second->registered.ssh; LIBSSH2_SESSION *session=nullptr; int fd=-1;
    const Vault::SSHKeyPackage *package=ssh.privateKeyPath.empty() ? &cluster.bootstrapSshKeyPackage : nullptr;
    if(!prodigyConnectBlockingSSHSession(ssh.address,ssh.port,ssh.hostPublicKeyOpenSSH,ssh.user,ssh.privateKeyPath,package,session,fd,failure)) return false;
    const std::string guarded="set -euo pipefail; test \"$(cat /etc/machine-id)\" = "+quote(found->second->linuxID)+"; "+command;
    // Connection/authentication retains its existing bounded socket-connect
    // behavior; this deadline covers the authenticated SSH command through
    // channel teardown and session disconnect.
    const ProdigySSHDeadline deadline=prodigySSHDeadlineAfter(timeoutMs);
    bool okay=prodigyRunBlockingSSHCommandUntil(session,fd,text(guarded),output,failure,deadline);
    String closeFailure;
    if(!prodigyCloseBlockingSSHSessionUntil(session,fd,deadline,&closeFailure) && okay) {
      if(failure) failure->assign(closeFailure);
      return false;
    }
    return okay;
  }
  void run(uint128_t machine,const std::string& cmd) { String failure; if(!command(machine,cmd,&failure)) throw std::runtime_error("Mothership migration command failed: "+str(failure)); }
  void upload(Machine& machine,const std::string& from,const std::string& to) {
    const auto& ssh=machine.registered.ssh; LIBSSH2_SESSION *session=nullptr; int fd=-1; String failure;
    const Vault::SSHKeyPackage *package=ssh.privateKeyPath.empty() ? &cluster.bootstrapSshKeyPackage : nullptr;
    require(prodigyConnectBlockingSSHSession(ssh.address,ssh.port,ssh.hostPublicKeyOpenSSH,ssh.user,ssh.privateKeyPath,package,session,fd,&failure), "migration SSH upload connection failed");
    bool okay=prodigyUploadLocalFileToSSHSession(session,fd,text(from),text(to),0600,&failure,600000); prodigyCloseBlockingSSHSession(session,fd); require(okay,"migration bundle upload failed");
  }
  enum class PathState { absent, present, unknown };
  PathState probe(uint128_t machine,const std::string& path,String *failure=nullptr) {
    const auto parent=fs::path(path).parent_path().string();
    if(!machine) {
      std::error_code error; const auto type=fs::status(path,error).type();
      if(type==fs::file_type::not_found && fs::is_directory(parent,error)) return PathState::absent;
      if(type!=fs::file_type::none && type!=fs::file_type::not_found) return PathState::present;
      if(failure) failure->assign(text(error.message())); return PathState::unknown;
    }
    // `test -e` answers a failed lookup like an absent path. Only a directory
    // that can be searched proves absence.
    String output; const bool answered=command(machine,"if test -e "+quote(path)+"; then printf present; elif test -d "+quote(parent)+
        " && test -x "+quote(parent)+"; then printf absent; else printf unknown; fi",failure,&output);
    if(answered && output=="present"_ctv) return PathState::present;
    if(answered && output=="absent"_ctv) return PathState::absent;
    return PathState::unknown;
  }
  bool exists(const MothershipTidesDBMigrationDatabase& db,const String& p) override {
    String failure; const auto state=probe(db.machineUUID,str(p),&failure);
    if(state==PathState::unknown) throw std::runtime_error("cannot tell whether "+str(p)+" exists; rerun when its machine answers: "+str(failure));
    return state==PathState::present;
  }
  bool copySource(const MothershipTidesDBMigrationDatabase& db,String *failure) override {
    // Do not publish a partial copy as a resumable source. Reflinks share no
    // mutable inode; neither exporter nor importer receives the original path.
    auto to=str(db.copiedV9Path), from=str(db.livePath);
    return command(db.machineUUID,"set -eu; umask 077; test -d "+quote(from)+"; test ! -L "+quote(from)+"; test ! -e "+quote(to)+"; test ! -e "+quote(to+".partial")+"; cp -a --reflink=auto -- "+quote(from)+" "+quote(to+".partial")+"; sync -f "+quote(to+".partial")+"; mv -T -- "+quote(to+".partial")+" "+quote(to)+"; sync -f "+quote(fs::path(to).parent_path().string()),failure);
  }
  bool runExport(const String&,const MothershipTidesDBMigrationDatabase& db,String *failure) override {
    return command(db.machineUUID,environment(db.machineUUID)+quote(tool(db.machineUUID,"prodigy_tidesdb9_export"))+" "+quote(str(db.copiedV9Path))+" "+quote(str(db.streamPath)),failure);
  }
  bool runImport(const String&,const MothershipTidesDBMigrationDatabase& db,String *failure) override {
    return command(db.machineUUID,environment(db.machineUUID)+quote(tool(db.machineUUID,"prodigy_tidesdb10_import"))+" "+quote(str(db.streamPath))+" "+quote(str(db.preparedV10Path)),failure);
  }
  std::string readPath(uint128_t machine,const std::string& path) {
    if(!machine) return read(path);
    String output,failure; require(command(machine,"test \"$(stat -c %s "+quote(path)+")\" -le 65536; cat "+quote(path),&failure,&output),"migration receipt readback failed");
    return str(output);
  }
  bool verifyDB(const MothershipTidesDBMigrationDatabase& db,const String& path,String *failure,bool evidence) {
    const auto captured=str(db.validationReceiptPath)+".capture";
    if(!command(db.machineUUID,"umask 077; "+environment(db.machineUUID)+quote(tool(db.machineUUID,"prodigy_tidesdb10_import"))+" --verify "+quote(str(db.streamPath))+" "+quote(str(path))+" > "+quote(captured),failure)) return false;
    const auto output=readPath(db.machineUUID,captured);
    simdjson::dom::parser parser; simdjson::dom::element value; uint64_t records=0,families=0;
    require(parser.parse(output).get(value)==simdjson::SUCCESS && value["records"].get_uint64().get(records)==simdjson::SUCCESS && value["columnFamilies"].get_uint64().get(families)==simdjson::SUCCESS,"migration validation JSON malformed");
    const auto streamSHA=field(value,"streamSHA256"); require(prodigyIsSHA256HexDigest(text(streamSHA)) && families<=128,"migration validation metadata invalid");
    if(evidence) {
      String machineText; machineText.snprintf<"{itoh}"_ctv>(db.machineUUID);
      String binding; binding.assign("{\"planSHA256\":"_ctv); prodigyAppendEscapedJSONStringLiteral(binding,text(plan.planSHA));
      binding.append(",\"machineUUID\":"_ctv); prodigyAppendEscapedJSONStringLiteral(binding,machineText);
      binding.append(",\"database\":"_ctv); prodigyAppendEscapedJSONStringLiteral(binding,db.label);
      binding.append(",\"databasePath\":"_ctv); prodigyAppendEscapedJSONStringLiteral(binding,path);
      binding.append(",\"validation\":"_ctv); binding.append(text(output)); binding.append("}\n"_ctv);
      const auto destination=str(db.validationReceiptPath);
      return command(db.machineUUID,"umask 077; printf %s "+quote(str(binding))+" > "+quote(destination+".new")+"; sync -f "+quote(destination+".new")+"; mv -T "+quote(destination+".new")+" "+quote(destination)+"; sync -f "+quote(fs::path(destination).parent_path().string()),failure);
    }
    return true;
  }
  bool validate(const MothershipTidesDBMigrationDatabase& db,const String& path,String *failure) override {
    return verifyDB(db,path,failure,true);
  }
  bool rename(const MothershipTidesDBMigrationDatabase& db,const String& from,const String& to,String *failure) override {
    return command(db.machineUUID,"set -eu; test ! -e "+quote(str(to))+"; test \"$(stat -c %d "+quote(str(from))+")\" = \"$(stat -c %d "+quote(fs::path(str(to)).parent_path().string())+")\"; mv -T -- "+quote(str(from))+" "+quote(str(to))+"; sync -f "+quote(fs::path(str(to)).parent_path().string()),failure);
  }
  bool persist(const MothershipTidesDBMigrationReceipt& state,String *) override {
    auto copy=state; String bytes; BitseryEngine::serialize(bytes,copy); durable(fs::path(plan.operationRoot)/"receipt",bytes); return true;
  }
  void addDB(uint128_t machine,const std::string& label,const std::string& live,const std::string& root) {
    MothershipTidesDBMigrationDatabase db; db.machineUUID=machine; db.label=text(label); db.livePath=text(live);
    db.retainedV9Path=text(live+".tidesdb9-"+plan.planSHA.substr(0,16)); db.copiedV9Path=text(root+"/"+label+".copy9");
    db.streamPath=text(root+"/"+label+".kv"); db.preparedV10Path=text(root+"/"+label+".new10"); db.validationReceiptPath=text(root+"/"+label+".validation");
    receipt.databases.push_back(std::move(db));
  }
  void populateDatabases() {
    receipt.databases.clear();
    addDB(0,"clusters",plan.registryRoot+"/clusters",plan.operationRoot); addDB(0,"provider_credentials",plan.registryRoot+"/provider_credentials",plan.operationRoot);
    for(auto& m:plan.machines) { addDB(m.uuid,"state",plan.statePath,remoteRoot); addDB(m.uuid,"secrets",plan.secretsPath,remoteRoot); }
  }
  void prepareDB(MothershipTidesDBMigrationDatabase& db) {
    String failure;
    if(!exists(db,db.preparedV10Path)) {
      if(!exists(db,db.copiedV9Path)) require(copySource(db,&failure),"migration source copy failed");
      if(!exists(db,db.streamPath)) require(runExport({},db,&failure),"migration v9 export failed");
      require(runImport({},db,&failure),"migration v10 import failed");
    }
    require(validate(db,db.preparedV10Path,&failure),"migration prepared data validation failed");
  }
  void lockRegistry() {
    for (const char *name : {"clusters", "provider_credentials"}) {
      const auto index=std::string(name)=="clusters" ? 0 : 1;
      const auto& db=receipt.databases[index];
      const auto path=(fs::exists(str(db.retainedV9Path)) ? str(db.retainedV9Path) : str(db.livePath))+"/LOCK";
      int fd=::open(path.c_str(),O_RDWR|O_CLOEXEC|O_NOFOLLOW); require(fd>=0,"old Mothership database lock unavailable");
      struct flock range {}; range.l_type=F_WRLCK; range.l_whence=SEEK_SET;
      if(::fcntl(fd,F_SETLK,&range)!=0) { ::close(fd); throw std::runtime_error("another Mothership process holds the old database"); }
      databaseLocks.push_back(fd);
    }
  }
  void initialize() {
    const char *registryEnvironment=::getenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH");
    require(registryEnvironment && plan.registryRoot==registryEnvironment,"migration registry differs from selected Mothership owner");
    require(fs::weakly_canonical(plan.operationRoot)==fs::path(plan.operationRoot),"migration operation root contains a symlink");
    fs::create_directories(plan.operationRoot); require(::chmod(plan.operationRoot.c_str(),0700)==0,"cannot protect migration operation root");
    lockFD=::open((plan.operationRoot+"/lock").c_str(),O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    require(lockFD>=0 && ::flock(lockFD,LOCK_EX|LOCK_NB)==0,"migration operation already running");
    auto planFile=fs::path(plan.operationRoot)/"plan.sha256";
    if(fs::exists(planFile)) require(read(planFile)==plan.planSHA,"migration plan differs from retained operation"); else durable(planFile,text(plan.planSHA));
    String bundleSHA,failure; require(prodigyApproveBundleArtifact(text(plan.bundle),bundleSHA,&failure),"migration bundle not approved");
    require(prodigyInstallBundleToRoot(text(plan.bundle),text(localRuntime),&failure),"migration bundle staging failed");
    require(digest(localRuntime+"/prodigy.bundle.tar.zst")==str(bundleSHA),"staged migration bundle differs");
    const auto newRuntimeSHA=digest(localRuntime+"/prodigy");
    for (const auto& machine : plan.machines) require(newRuntimeSHA!=machine.installedRuntimeSHA,"migration requires a successor runtime");
    if(fs::exists(plan.operationRoot+"/receipt")) {
      String bytes=text(read(plan.operationRoot+"/receipt")); require(BitseryEngine::deserializeSafe(bytes,receipt),"migration receipt invalid");
      require(receipt.operationID==plan.operationID && receipt.clusterUUID==plan.clusterUUID && str(receipt.approvedBundleSHA256)==str(bundleSHA) && str(receipt.newRuntimeSHA256)==newRuntimeSHA && str(receipt.oldRuntimeSHA256)==plan.oldRuntimeSHA && receipt.databases.size()==8,"migration receipt identity mismatch");
      auto stored=receipt; populateDatabases();
      for(size_t i=0;i<receipt.databases.size();++i) { const auto& a=stored.databases[i]; const auto& b=receipt.databases[i];
        require(a.machineUUID==b.machineUUID && a.label==b.label && a.livePath==b.livePath && a.retainedV9Path==b.retainedV9Path && a.copiedV9Path==b.copiedV9Path && a.streamPath==b.streamPath && a.preparedV10Path==b.preparedV10Path && a.validationReceiptPath==b.validationReceiptPath,"migration receipt paths differ from immutable plan"); }
      receipt=std::move(stored);
    } else {
      receipt.clusterUUID=plan.clusterUUID; receipt.operationID=plan.operationID; receipt.oldRuntimeSHA256=text(plan.oldRuntimeSHA); receipt.newRuntimeSHA256=text(newRuntimeSHA); receipt.approvedBundleSHA256=bundleSHA;
      populateDatabases();
      persist(receipt,nullptr);
    }
  }

  void resolveMachines() {
    // The shadow registry is read only after export/import has verified it. Its
    // credential-bearing original remains v9 and is never opened by this build.
    auto& registry=receipt.databases[0];
    const auto authority=plan.operationRoot+"/clusters.authority10";
    if(!fs::exists(authority)) {
      require(receipt.phase < MothershipTidesDBMigrationPhase::validated,"migration authority copy is missing after commit preparation");
      prepareDB(registry);
      run(0,"cp -a --reflink=auto "+quote(str(registry.preparedV10Path))+" "+quote(authority)+"; sync -f "+quote(authority));
    }
    String failure; require(verifyDB(registry,text(authority),&failure,false),"migration registry authority copy differs from export");
    {
      MothershipClusterRegistry shadow(text(authority));
      require(shadow.getClusterByIdentity(text(plan.identity),cluster,&failure),"migrated registry cannot resolve selected cluster");
    }
    require(cluster.clusterUUID==plan.clusterUUID && cluster.nBrains==3 && cluster.machines.size()==3 && cluster.deploymentMode!=MothershipClusterDeploymentMode::test,"migration target is not the registered three-machine production cluster");
    require(str(cluster.remoteProdigyPath)==plan.runtimeRoot,"migration runtime path differs from registered bootstrap owner");
    for(auto& m:plan.machines) {
      resolveRegisteredMachine(cluster,m);
      machines.emplace(m.uuid,&m);
    }
  }
  std::string observeContainers() const {
    return R"SH(snapshot_containers() {
      for leaf in /sys/fs/cgroup/containers.slice/*.slice/leaf; do
        [ -f "$leaf/cgroup.procs" ] || continue
        for pid in $(cat "$leaf/cgroup.procs"); do
          [ -r "/proc/$pid/stat" ] || return 1
          line=$(cat "/proc/$pid/stat") || return 1
          rest=${line##*) }
          start=$(printf '%s\n' "$rest" | awk '{print $20}')
          [ -n "$start" ] || return 1
          printf '%s %s %s\n' "${leaf#/sys/fs/cgroup}" "$pid" "$start"
        done
      done | sort
    }
)SH";
  }
  void buildArtifactManifest() {
    std::string manifest;
    for(const auto& entry:fs::recursive_directory_iterator(localRuntime)) {
      const auto relative=fs::relative(entry.path(),localRuntime).string();
      require(relative.find_first_of("\n\r\\")==std::string::npos,"unsupported bundle filename");
      if(entry.is_symlink()) {
        require(fs::weakly_canonical(entry.path()).string().starts_with(localRuntime+"/"),"bundle symlink escapes staging root");
        artifactLinks.emplace_back(entry.path().lexically_relative(localRuntime).string(),fs::read_symlink(entry.path()).string());
      } else if(entry.is_regular_file()) manifest+=digest(entry.path())+"  "+relative+"\n";
      else require(entry.is_directory(),"unexpected bundle file type");
    }
    durable(fs::path(plan.operationRoot)/"runtime.files.sha256",text(manifest));
  }
  void verifyRuntime(Machine& machine,const std::string& root) {
    std::string cmd="cd "+quote(root)+"; sha256sum --quiet -c "+quote(remoteRoot+"/runtime.files.sha256")+"; ";
    for(const auto& [name,target]:artifactLinks) cmd+="test -L "+quote(name)+"; test \"$(readlink "+quote(name)+")\" = "+quote(target)+"; ";
    for(const auto& name:{"prodigy","tools/prodigy_tidesdb9_export","tools/prodigy_tidesdb10_import"}) cmd+="test -f "+quote(name)+"; test ! -L "+quote(name)+"; test -x "+quote(name)+"; ";
    run(machine.uuid,cmd);
  }
  void stageAndPreflight() {
    for(auto& machine:plan.machines) {
      const auto id=machine.uuid;
      run(id,"test \"$(realpath -m "+quote(remoteRoot)+")\" = "+quote(remoteRoot)+"; umask 077; mkdir -p "+quote(remoteRoot)+"; chmod 700 "+quote(remoteRoot));
      MothershipTidesDBMigrationDatabase marker; marker.machineUUID=id;
      if(!exists(marker,text(remoteRuntime))) {
        const auto bundle=remoteRoot+"/successor.bundle.tar.zst";
        upload(machine,plan.bundle,bundle); upload(machine,plan.bundle+".sha256",bundle+".sha256");
        String install; prodigyBuildBundleInstallCommand(text(bundle),text(remoteRuntime),install);
        run(id,"test \"$(sha256sum "+quote(bundle)+" | cut -d' ' -f1)\" = "+quote(str(receipt.approvedBundleSHA256))+"; "+str(install));
      }
      upload(machine,plan.operationRoot+"/runtime.files.sha256",remoteRoot+"/runtime.files.sha256");
      verifyRuntime(machine,remoteRuntime);
      run(id,"test \"$(sha256sum "+quote(remoteRuntime+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(str(receipt.newRuntimeSHA256)));
      if(receipt.phase < MothershipTidesDBMigrationPhase::preflighted) {
        const auto& activeRoot=serviceRuntimeRoot(); const auto binary=activeRoot+"/prodigy";
        std::string cmd="test \"$(sha256sum "+quote(binary)+" | cut -d' ' -f1)\" = "+quote(machine.installedRuntimeSHA)+"; test \"$(sha256sum "+quote(activeRoot+"/prodigy.bundle.tar.zst")+" | cut -d' ' -f1)\" = "+quote(machine.installedBundleSHA)+"; ";
        cmd+=serviceExecStartCheck()+"test \"$(systemctl show -p KillMode --value prodigy)\" = control-group; test \"$(systemctl show -p Restart --value prodigy)\" = always; ";
        cmd+="pid=$(systemctl show -p MainPID --value prodigy); test \"$pid\" -gt 1; test \"$(readlink -f /proc/$pid/exe)\" = "+quote(binary)+"; test \"$(cat /proc/$pid/cgroup)\" = '0::/system.slice/prodigy.service'; ";
        cmd+="fds=$(for f in /proc/$pid/fd/*; do readlink \"$f\" || true; done); ";
        for(const auto& dbPath:{plan.statePath,plan.secretsPath}) cmd+="test -d "+quote(dbPath)+"; test ! -L "+quote(dbPath)+"; test \"$(stat -c %d "+quote(dbPath)+")\" = \"$(stat -c %d "+quote(remoteRoot)+")\"; "+descriptorLockCheckCommand(dbPath+"/LOCK");
        cmd+=observeContainers()+"snapshot_containers > "+quote(remoteRoot+"/containers.check")+"; ";
        cmd+="if test -f "+quote(remoteRoot+"/containers.before")+"; then cmp "+quote(remoteRoot+"/containers.before")+" "+quote(remoteRoot+"/containers.check")+"; else mv "+quote(remoteRoot+"/containers.check")+" "+quote(remoteRoot+"/containers.before")+"; sync -f "+quote(remoteRoot)+"; fi";
        run(id,cmd);
      }
    }
  }
  std::string fencePath() const { return remoteRoot+"/writers-fenced"; }
  void fenceWriters() {
    for(auto& machine:plan.machines) {
      // Persist the startup fence before stop. Unlike a runtime-only systemd
      // mask it survives a host reboot during directory or executable swaps.
      run(machine.uuid,runtimeStartupFenceCommand(remoteRoot,plan.planSHA));
    }
  }
  void unfence(Machine& machine) {
    run(machine.uuid,"if test -e "+quote(fencePath())+"; then test \"$(cat "+quote(fencePath())+")\" = "+quote(plan.planSHA)+"; rm -- "+quote(fencePath())+"; sync -f "+quote(remoteRoot)+"; fi");
  }
  void quiesce() {
    fenceWriters();
    for(size_t index=0; index<plan.machines.size(); ++index) {
      auto& machine=plan.machines[index];
      // A stopped unit remains stopped through process failure/reentry; no
      // application leaf belongs to this service's cgroup.
      run(machine.uuid,quiesceServiceCommand()+observeContainers()+"snapshot_containers > "+quote(remoteRoot+"/containers.stopped")+"; cmp "+quote(remoteRoot+"/containers.before")+" "+quote(remoteRoot+"/containers.stopped"));
    }
    receipt.phase=MothershipTidesDBMigrationPhase::writersQuiesced; persist(receipt,nullptr);
  }
  void installRuntimes() {
    for(auto& machine:plan.machines) {
      const auto& serviceRoot=serviceRuntimeRoot();
      const auto retained=serviceRoot+".tidesdb9-"+plan.planSHA.substr(0,16);
      run(machine.uuid,retainedRuntimePublicationCommand(serviceRoot,remoteRuntime,retained,
          machine.installedRuntimeSHA,machine.installedBundleSHA,str(receipt.newRuntimeSHA256))+serviceExecStartCheck());
    }
  }
  void activate() {
    require(mothershipTidesDBMigrationAllDatabasesSwapped(receipt),"not all databases are prepared for activation");
    if(!receipt.activationBoundaryCrossed) {
      for(auto& machine:plan.machines) {
        verifyRuntime(machine,serviceRuntimeRoot());
        run(machine.uuid,"test \"$(systemctl show -p MainPID --value prodigy)\" = 0; "+observeContainers()+"snapshot_containers > "+quote(remoteRoot+"/containers.pre-activation")+"; "+
            "cmp "+quote(remoteRoot+"/containers.before")+" "+quote(remoteRoot+"/containers.pre-activation"));
      }
      receipt.activationBoundaryCrossed=true; receipt.phase=MothershipTidesDBMigrationPhase::activationStarted; persist(receipt,nullptr);
    }
    for(auto& machine:plan.machines) {
      upload(machine,plan.operationRoot+"/runtime.files.sha256",remoteRoot+"/runtime.files.sha256");
      verifyRuntime(machine,serviceRuntimeRoot());
      unfence(machine);
      run(machine.uuid,serviceExecStartCheck()+"test \"$(sha256sum "+quote(serviceRuntimeRoot()+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(str(receipt.newRuntimeSHA256))+"; systemctl start prodigy; systemctl is-active --quiet prodigy; pid=$(systemctl show -p MainPID --value prodigy); test \"$pid\" -gt 1; test \"$(sha256sum /proc/$pid/exe | cut -d' ' -f1)\" = "+quote(str(receipt.newRuntimeSHA256)));
    }
    receipt.phase=MothershipTidesDBMigrationPhase::completed; persist(receipt,nullptr);
  }
  // Repeatable: a database already restored has no retained copy left.
  void restoreDatabases() {
    for(auto& db:receipt.databases) {
      if(exists(db,db.retainedV9Path)) {
        String failure;
        if(exists(db,db.livePath)) {
          require(!exists(db,db.preparedV10Path) && validate(db,db.livePath,&failure),"rollback found unverified live data");
          require(rename(db,db.livePath,db.preparedV10Path,&failure),"rollback could not retain prepared v10 data");
        }
        require(rename(db,db.retainedV9Path,db.livePath,&failure),"rollback could not restore original database");
      }
      // An old Brain creates an empty database where it finds none. Rollback
      // starts no Brain until every original is proven back in place.
      require(!exists(db,db.retainedV9Path) && exists(db,db.livePath),"rollback has not restored the original database");
      db.swapped=false; persist(receipt,nullptr);
    }
  }
  void rollback() {
    initialize(); require(!receipt.activationBoundaryCrossed,"automatic rollback is forbidden after new writers may have committed");
    lockRegistry(); resolveMachines();
    // No stop is needed before preflight: that phase cannot have changed a
    // service or original database. Later phases must restore every old owner
    // before restarting any Brain.
    if(receipt.phase<MothershipTidesDBMigrationPhase::preflighted) { receipt.phase=MothershipTidesDBMigrationPhase::rolledBack; persist(receipt,nullptr); return; }
    if(receipt.phase==MothershipTidesDBMigrationPhase::preflighted) {
      // Before quiescence is checkpointed, no database or runtime swap can have
      // begun. Remove startup fences and restart only already-stopped old units.
      for(auto& db:receipt.databases) require(exists(db,db.livePath) && !exists(db,db.retainedV9Path),"unexpected database swap before quiescence");
      for(auto& m:plan.machines) {
        run(m.uuid,"test \"$(sha256sum "+quote(serviceRuntimeRoot()+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(m.installedRuntimeSHA)+"; ");
      }
      for(auto& m:plan.machines) { unfence(m); run(m.uuid,"systemctl start prodigy; systemctl is-active --quiet prodigy"); }
      receipt.phase=MothershipTidesDBMigrationPhase::rolledBack; persist(receipt,nullptr); return;
    }
    for(auto& m:plan.machines) run(m.uuid,quiesceServiceCommand());
    receipt.phase=MothershipTidesDBMigrationPhase::rollbackRequired; persist(receipt,nullptr);
    restoreDatabases();
    for(auto& m:plan.machines) {
      const auto& serviceRoot=serviceRuntimeRoot();
      const auto retained=serviceRoot+".tidesdb9-"+plan.planSHA.substr(0,16);
      const auto& oldSHA=m.installedRuntimeSHA;
      std::string cmd="if test -e "+quote(retained)+"; then test \"$(sha256sum "+quote(retained+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(oldSHA)+"; if test -e "+quote(serviceRoot)+"; then test \"$(sha256sum "+quote(serviceRoot+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(str(receipt.newRuntimeSHA256))+"; test ! -e "+quote(remoteRoot+"/rolled-back-runtime")+"; mv -T "+quote(serviceRoot)+" "+quote(remoteRoot+"/rolled-back-runtime")+"; fi; mv -T "+quote(retained)+" "+quote(serviceRoot)+"; sync -f "+quote(fs::path(serviceRoot).parent_path().string())+"; fi; ";
      cmd+=serviceExecStartCheck()+"test \"$(sha256sum "+quote(serviceRoot+"/prodigy")+" | cut -d' ' -f1)\" = "+quote(oldSHA); run(m.uuid,cmd);
    }
    for(auto& m:plan.machines) { unfence(m); run(m.uuid,"systemctl start prodigy; systemctl is-active --quiet prodigy"); }
    receipt.phase=MothershipTidesDBMigrationPhase::rolledBack; persist(receipt,nullptr);
  }
  void execute() {
    initialize();
    require(receipt.phase < MothershipTidesDBMigrationPhase::rollbackRequired,"migration is in rollback state");
    buildArtifactManifest();
    if(receipt.phase==MothershipTidesDBMigrationPhase::completed) { resolveMachines(); activate(); return; }
    if(!receipt.activationBoundaryCrossed) lockRegistry();
    resolveMachines();
    if(receipt.activationBoundaryCrossed) { activate(); return; }
    if(receipt.phase < MothershipTidesDBMigrationPhase::preflighted) prepareDB(receipt.databases[1]);
    stageAndPreflight();
    if(receipt.phase < MothershipTidesDBMigrationPhase::preflighted) { receipt.phase=MothershipTidesDBMigrationPhase::preflighted; persist(receipt,nullptr); }
    if(receipt.phase<MothershipTidesDBMigrationPhase::writersQuiesced) quiesce();
    else for(auto& m:plan.machines) run(m.uuid,"test \"$(systemctl show -p MainPID --value prodigy)\" = 0");
    String failure;
    if(!mothershipMigrateTidesDB9To10Offline(receipt,"prodigy_tidesdb9_export"_ctv,"prodigy_tidesdb10_import"_ctv,*this,&failure))
      throw std::runtime_error("migration database preparation/swap failed: "+str(failure));
    installRuntimes(); activate();
  }

};

inline bool run(const char *planPath, bool rollback, String *failure) {
  try {
    Plan plan=parse(planPath);
    Execution execution(std::move(plan)); if(rollback) execution.rollback(); else execution.execute(); return true;
  }
  catch(const std::exception& error) { if(failure) failure->assign(error.what()); return false; }
}
} // namespace MothershipTidesMigration
