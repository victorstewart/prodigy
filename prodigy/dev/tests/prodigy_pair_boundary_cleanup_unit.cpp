#include <prodigy/mothership/mothership.virtual.datacenter.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

class TestSuite {
public:
  int failed = 0;
  void expect(bool condition, const char *name)
  {
    if (!condition)
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      ++failed;
    }
  }
};

static void testPairOwnedLinkCleanupRace(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "pair_cleanup_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source)
  {
    suite.expect(false, "pair_cleanup_fixture_reads_provider_owner");
    return;
  }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("pair_link_identity()\n{\n");
  const size_t end = text.find("\npair_require_no_clients()\n", begin);
  const size_t controlBegin = text.find("pair_control_link_owned()\n{\n");
  const size_t controlEnd = text.find("\npair_control_addresses()\n", controlBegin);
  suite.expect(begin != std::string::npos && end != std::string::npos &&
               controlBegin != std::string::npos && controlEnd != std::string::npos,
               "pair_cleanup_fixture_extracts_owned_link_owner");
  if (begin == std::string::npos || end == std::string::npos ||
      controlBegin == std::string::npos || controlEnd == std::string::npos) return;

  // Execute the real identity/remove helper with only a mocked `ip` command.
  // The race case models the kernel dropping the source veth peer after the
  // initial probe but before its JSON identity query.  A still-present foreign
  // link must remain an error and must never receive `link del`.
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) +
                       text.substr(controlBegin, controlEnd - controlBegin) + R"TEST(
pair_dir="$PWD/pair"
pair_control_dir="$PWD/pair-control"
mkdir -p "$pair_dir" "$pair_control_dir"
printf '[1,2,"02:aa:bb:cc:dd:ee"]\n' > "$pair_dir/source-link"
printf '[1,2,"02:aa:bb:cc:dd:ee"]\n' > "$pair_control_dir/first-link"
cat > "$PWD/ip" <<'IP'
#!/usr/bin/env bash
set -euo pipefail
mode="$(<"$PWD/mode")"
args="$*"
if [[ "$args" == *"-j link show"* && "$args" == *"pairSource0"* ]]; then
  case "$mode" in
    vanished|control_vanished) echo 'Device "pairSource0" does not exist.' >&2; exit 1 ;;
    replacement) printf '[{"ifindex":9,"link_index":8,"address":"02:ff:ff:ff:ff:ff"}]\n'; exit 0 ;;
    owned|disappear_delete) printf '[{"ifindex":1,"link_index":2,"address":"02:aa:bb:cc:dd:ee"}]\n'; exit 0 ;;
  esac
fi
if [[ "$args" == *"-j link show"* ]]; then
  count=0; [[ ! -r "$PWD/inventory-count" ]] || count="$(<"$PWD/inventory-count")"
  count=$((count + 1)); printf '%s\n' "$count" > "$PWD/inventory-count"
  case "$mode" in
    lookup_error) echo 'RTNETLINK answers: Permission denied' >&2; exit 2 ;;
    malformed) printf '{not json}\n'; exit 0 ;;
    malformed_json) printf '[{}]\n'; exit 0 ;;
    vanished|disappear_delete|control_vanished) [[ "$count" == 1 ]] && printf '[{"ifname":"pairSource0"}]\n' || printf '[]\n'; exit 0 ;;
    replacement|owned) printf '[{"ifname":"pairSource0"}]\n'; exit 0 ;;
  esac
fi
if [[ "$args" == *"link del"* && "$args" == *"pairSource0"* ]]; then
  if [[ "$mode" == disappear_delete ]]; then
    echo 'Device "pairSource0" does not exist.' >&2; exit 1
  fi
  printf 'del\n' >> "$PWD/deletions"
  exit 0
fi
exit 1
IP
chmod 0700 "$PWD/ip"
PATH="$PWD:$PATH"
run_case() {
  local case_name="$1"
  rm -f inventory-count deletions
  printf '%s\n' "$case_name" > mode
  pair_remove_owned_link source pairSource0
}
run_case vanished
[[ ! -e deletions ]]
run_case disappear_delete
[[ ! -e deletions ]]
if run_case replacement; then exit 1; fi
[[ ! -e deletions ]]
if run_case lookup_error; then exit 1; fi
[[ ! -e deletions ]]
if run_case malformed; then exit 1; fi
[[ ! -e deletions ]]
if run_case malformed_json; then exit 1; fi
[[ ! -e deletions ]]
run_case owned
[[ "$(<deletions)" == del ]]
rm -f inventory-count deletions
printf 'control_vanished\n' > mode
pair_control_remove_owned_link first pairSource0
[[ ! -e deletions ]]
)TEST";
  char temporary[] = "./pair-boundary-cleanup-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr)
  {
    suite.expect(false, "pair_cleanup_fixture_creates_owned_directory");
    return;
  }
  String path = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  String failure = {};
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_cleanup_accepts_disappeared_owned_peer_and_refuses_surviving_replacement");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlServiceDescriptorStatusIsolation(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_service_status_fixture_locates_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_service_status_fixture_reads_provider"); return; }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const auto extract = [&](const char *first, const char *after) {
    const size_t begin = text.find(first), end = text.find(after, begin);
    return begin == std::string::npos || end == std::string::npos ? std::string{} : text.substr(begin, end - begin);
  };
  const std::string descriptors = extract("pair_control_service_slots()\n{\n", "\npair_control_service_side()\n");
  const std::string installRoute = extract("pair_control_parent_local_service_route_name()\n{\n", "\npair_control_install_service_inside()\n");
  const std::string validation = extract("pair_control_validate_service_one_inside()\n{\n", "\npair_control_remove_service_route()\n");
  const std::string cleanup = extract("pair_control_cleanup_inside()\n{\n", "\npair_control_bind_parents()\n");
  suite.expect(!descriptors.empty() && !validation.empty() && !cleanup.empty() && !installRoute.empty(),
               "pair_service_status_fixture_extracts_real_provider_helpers");
  if (descriptors.empty() || validation.empty() || cleanup.empty() || installRoute.empty()) return;

  // The external route and namespace operations are mocked.  The status
  // plumbing itself is real extracted provider code: absence is optional only
  // for a missing descriptor, never for malformed state or a failed owned
  // route removal.
  const std::string script = "set -euo pipefail\n" + descriptors + validation + cleanup + installRoute + R"TEST(
pair_control_dir="$PWD/pair"
pair_control_router_ns=""
pair_control_first_link=""
pair_control_second_link=""
pair_control_first_subnet="fd42:1::/64"
pair_control_second_subnet="fd42:2::/64"
mkdir -p "$pair_control_dir"
mode=valid
pair_control_parse_service_args() {
  pair_control_service_source_uuid=0x01; pair_control_service_destination_uuid=0x02
  pair_control_service_source_address=2001:db8:1::2; pair_control_service_destination_address=2001:db8:2::3
  pair_control_service_source_ingress_private6=fd42:1::4; pair_control_service_destination_ingress_private6=fd42:2::5
  pair_control_service_source_side=first; pair_control_service_destination_side=second
  pair_control_service_source_router=fd42:1::1; pair_control_service_destination_router=fd42:2::1
  return 0
}
pair_control_service_descriptor() { printf '%s\n' "${pair_control_service_args[@]}"; }
pair_control_service_side() { return 0; }
pair_control_service_route_journal_valid() { [[ "$mode" != validation_fail ]]; }
pair_control_service_route_exact() { [[ "$mode" != validation_fail ]]; }
pair_control_remove_service_route() { [[ "$mode" != cleanup_fail ]]; }
pair_control_load_masque_descriptor() { return 3; }
pair_write() { printf '%s\n' "$2" > "$1"; }
write_descriptor() { for _ in $(seq 1 13); do printf x; printf '\n'; done > "$pair_control_dir/service-descriptor"; }
status_of() { if "$@"; then printf 0; else printf '%s' "$?"; fi; }
[[ "$(status_of pair_control_load_service_descriptor base)" == 3 ]]
printf x > "$pair_control_dir/service-descriptor"
[[ "$(status_of pair_control_load_service_descriptor base)" == 2 ]]
rm -f "$pair_control_dir/service-descriptor"
[[ "$(status_of pair_control_validate_service_inside)" == 0 ]]
write_descriptor
printf prepared > "$pair_control_dir/service-phase"
mode=validation_fail
[[ "$(status_of pair_control_validate_service_inside)" == 1 ]]
# Independent same-direction tuples retain the first descriptor and choose
# distinct durable slots. Retrying either tuple must reuse its original slot.
mode=valid
pair_control_service_args=(); for _ in $(seq 1 13); do pair_control_service_args+=(y); done
pair_control_select_service_slot
[[ "$pair_control_service_transit_slot" == opposite ]]
pair_write "$(pair_control_service_path service-descriptor opposite)" "$(pair_control_service_descriptor)"
pair_control_service_args=(); for _ in $(seq 1 13); do pair_control_service_args+=(z); done
pair_control_select_service_slot
[[ "$pair_control_service_transit_slot" == flow-2 ]]
pair_write "$(pair_control_service_path service-descriptor flow-2)" "$(pair_control_service_descriptor)"
pair_control_service_args=(); for _ in $(seq 1 13); do pair_control_service_args+=(y); done
pair_control_select_service_slot
[[ "$pair_control_service_transit_slot" == opposite ]]
[[ "$(head -1 "$pair_control_dir/service-descriptor")" == x ]]
mode=cleanup_fail
if pair_control_cleanup_inside; then exit 1; fi
[[ ! -e "$pair_control_dir/phase" ]]
# Multiple ports can share a route only after this operation journaled ownership.
pair_control_service_route_expected() { printf '%s via %s dev %s\n' "$1" "$2" "$3"; }
pair_control_service_route_exact() { [[ -f "$PWD/kernel-route" ]]; }
ip() { printf added >> "$PWD/adds"; touch "$PWD/kernel-route"; }
pair_control_install_service_route pc-first service-source-route ::1/128 ::2 vdcbr0
[[ "$(cat adds)" == added ]]
pair_control_install_service_route pc-first service-source-route-flow-2 ::1/128 ::2 vdcbr0
[[ "$(cat adds)" == added ]]
[[ "$(cat "$pair_control_dir/service-source-route-flow-2-intent")" == '::1/128 via ::2 dev vdcbr0' ]]
# The identical bytes in another namespace or without journaled intent are foreign.
if pair_control_install_service_route pc-second service-foreign-route ::1/128 ::2 vdcbr0; then exit 1; fi
if pair_control_install_service_route pc-first service-foreign-route ::3/128 ::2 vdcbr0; then exit 1; fi
)TEST";
  char temporary[] = "./pair-service-status-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_service_status_fixture_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_service_absence_is_distinct_from_invalid_descriptor_validation_and_cleanup_failure");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static MothershipVirtualDatacenterPairBoundaryDescriptor testPairDrainBoundary()
{
  MothershipVirtualDatacenterPairBoundaryDescriptor boundary = {};
  boundary.operationID = "0x0abc"_ctv;
  boundary.sourceClusterUUID = "0x0a11"_ctv;
  boundary.targetClusterUUID = "0x0a22"_ctv;
  boundary.sourceWorkspace = "/tmp/source"_ctv;
  boundary.targetWorkspace = "/tmp/target"_ctv;
  boundary.sourceRuntimeIdentity = "1001"_ctv;
  boundary.targetRuntimeIdentity = "1002"_ctv;
  boundary.sourceParentNamespace = "pvd-p-1001"_ctv;
  boundary.targetParentNamespace = "pvd-p-1002"_ctv;
  boundary.sourceMachineIndex = 1; boundary.targetMachineIndex = 2;
  boundary.sourceMachinePrivate4 = "10.0.0.10"_ctv;
  boundary.targetMachinePrivate4 = "10.0.1.11"_ctv;
  boundary.endpointIPv4 = "198.18.0.1"_ctv; boundary.endpointPort = 19090;
  return boundary;
}

static void testPairDrainObservationParser(TestSuite& suite)
{
  const auto boundary = testPairDrainBoundary();
  const std::string valid =
      "PAIR_BOUNDARY operationID=0x0abc sourceClusterUUID=0x0a11 targetClusterUUID=0x0a22 "
      "sourceRuntimeIdentity=1001 targetRuntimeIdentity=1002 sourceMachineIndex=1 targetMachineIndex=2 "
      "selected=2 drainCapability=1 sourceFlows=0 targetFlows=17\n";
  MothershipVirtualDatacenterPairDrainObservation observation = {};
  String failure = {};
  suite.expect(mothershipVirtualDatacenterParsePairDrainObservation(String(valid.c_str()), boundary, observation, &failure) &&
               mothershipVirtualDatacenterPairDrainObservationBoundValid(boundary, observation, &failure) &&
               observation.selectedTarget && observation.drainCapability && observation.sourceFlows == 0 && observation.targetFlows == 17,
               "pair_drain_parser_accepts_bound_zero_source_observation");
  String encoded = {}; auto serialized = observation;
  BitseryEngine::serialize(encoded, serialized);
  MothershipVirtualDatacenterPairDrainObservation decoded = {};
  suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) &&
               mothershipVirtualDatacenterPairDrainObservationBoundValid(boundary, decoded, &failure) && decoded.targetFlows == 17,
               "pair_drain_observation_serializes_for_durable_receipt");
  auto reject = [&](const std::string& candidate, const char *name) {
    MothershipVirtualDatacenterPairDrainObservation rejected = {};
    suite.expect(!mothershipVirtualDatacenterParsePairDrainObservation(String(candidate.c_str()), boundary, rejected, &failure) &&
                 rejected.operationID.empty(), name);
  };
  reject(valid.substr(0, valid.find(" targetFlows=")) + "\n", "pair_drain_parser_rejects_missing_field");
  reject(valid + "sourceFlows=0\n", "pair_drain_parser_rejects_duplicate_or_trailing_field");
  reject(valid.substr(0, valid.size() - 1) + "\r", "pair_drain_parser_rejects_cr_without_lf");
  reject(valid + "junk", "pair_drain_parser_rejects_data_after_newline");
  std::string wrongOperation = valid; wrongOperation.replace(wrongOperation.find("0x0abc"), 6, "0x0abd");
  reject(wrongOperation, "pair_drain_parser_rejects_wrong_operation");
  std::string wrongRuntime = valid; wrongRuntime.replace(wrongRuntime.find("targetRuntimeIdentity=1002"), 26, "targetRuntimeIdentity=1003");
  reject(wrongRuntime, "pair_drain_parser_rejects_wrong_runtime");
  std::string overflow = valid; overflow.replace(overflow.find("targetFlows=17"), 14, "targetFlows=18446744073709551616");
  reject(overflow, "pair_drain_parser_rejects_overflow_counter");
  std::string notDrained = valid; notDrained.replace(notDrained.find("sourceFlows=0"), 13, "sourceFlows=1");
  MothershipVirtualDatacenterPairDrainObservation nonzero = {};
  suite.expect(mothershipVirtualDatacenterParsePairDrainObservation(String(notDrained.c_str()), boundary, nonzero, &failure) &&
               nonzero.sourceFlows != 0,
               "pair_drain_parser_reports_nonzero_source_for_caller_to_reject");
}

static void testPairGuestResetFenceParser(TestSuite& suite)
{
  const auto boundary = testPairDrainBoundary();
  String descriptor = {};
  suite.expect(mothershipVirtualDatacenterPairDescriptorSHA256(boundary, descriptor) && descriptor.size() == 64,
               "pair_guest_reset_descriptor_digest_is_available");
  const std::string oldBoot = "01234567-89ab-cdef-0123-456789abcdef";
  const std::string newBoot = "fedcba98-7654-3210-fedc-ba9876543210";
  const String oldBootValue(oldBoot.c_str());
  const String newBootValue(newBoot.c_str());
  const std::string arm = "PAIR_GUEST_RESET operationID=0x0abc descriptorSHA256=" + std::string(descriptor.c_str()) +
      " bootID=" + oldBoot + " guestID=pvd-guest_1\n";
  const std::string completion = "PAIR_GUEST_RESET_COMPLETE operationID=0x0abc descriptorSHA256=" + std::string(descriptor.c_str()) +
      " bootID=" + oldBoot + " guestID=pvd-guest_1 completedBootID=" + newBoot + "\n";
  MothershipVirtualDatacenterPairGuestResetFence fence = {};
  String completed = {};
  suite.expect(mothershipVirtualDatacenterParsePairGuestResetObservation(String(arm.c_str()), boundary, fence) &&
               mothershipVirtualDatacenterPairGuestResetFenceValid(fence, boundary) && fence.bootID.equals(oldBootValue) &&
               fence.guestID.equals("pvd-guest_1"_ctv),
               "pair_guest_reset_arm_parser_accepts_exact_bound_fence");
  suite.expect(mothershipVirtualDatacenterParsePairGuestResetObservation(String(completion.c_str()), boundary, fence, &completed) &&
               completed.equals(newBootValue) && completed != fence.bootID,
               "pair_guest_reset_completion_parser_requires_changed_kernel_boot");

  auto rejectArm = [&](const std::string& candidate, const char *name) {
    MothershipVirtualDatacenterPairGuestResetFence rejected = {};
    suite.expect(!mothershipVirtualDatacenterParsePairGuestResetObservation(String(candidate.c_str()), boundary, rejected) &&
                 rejected.operationID.empty(), name);
  };
  auto rejectCompletion = [&](const std::string& candidate, const char *name) {
    MothershipVirtualDatacenterPairGuestResetFence rejected = {};
    String rejectedBoot = {};
    suite.expect(!mothershipVirtualDatacenterParsePairGuestResetObservation(
                     String(candidate.c_str()), boundary, rejected, &rejectedBoot) && rejected.operationID.empty(), name);
  };
  std::string wrongOperation = arm; wrongOperation.replace(wrongOperation.find("operationID=0x0abc"), 18, "operationID=0x0abd");
  rejectArm(wrongOperation, "pair_guest_reset_parser_rejects_operation_nonce_substitution");
  std::string wrongDescriptor = arm; wrongDescriptor.replace(wrongDescriptor.find(std::string(descriptor.c_str())), descriptor.size(), 64, '0');
  rejectArm(wrongDescriptor, "pair_guest_reset_parser_rejects_descriptor_nonce_substitution");
  std::string zeroBoot = arm; zeroBoot.replace(zeroBoot.find(oldBoot), oldBoot.size(), "00000000-0000-0000-0000-000000000000");
  rejectArm(zeroBoot, "pair_guest_reset_parser_rejects_zero_boot");
  rejectArm("PAIR_GUEST_RESET operationID=0x0abc descriptorSHA256=" + std::string(descriptor.c_str()) +
            " bootID=" + oldBoot + "\n", "pair_guest_reset_parser_rejects_missing_guest");
  rejectArm(arm + "trailing", "pair_guest_reset_parser_rejects_trailing_bytes");
  rejectArm(arm.substr(0, arm.size() - 1) + "\r", "pair_guest_reset_parser_rejects_cr_without_lf");
  std::string sameBoot = completion; sameBoot.replace(sameBoot.find(newBoot), newBoot.size(), oldBoot);
  rejectCompletion(sameBoot, "pair_guest_reset_completion_parser_rejects_equal_boot");
  auto conflictingBoundary = boundary;
  conflictingBoundary.targetMachineIndex += 1;
  MothershipVirtualDatacenterPairGuestResetFence conflictingFence = {};
  suite.expect(!mothershipVirtualDatacenterParsePairGuestResetObservation(
                   String(arm.c_str()), conflictingBoundary, conflictingFence) && conflictingFence.operationID.empty(),
               "pair_guest_reset_parser_rejects_conflicting_descriptor_binding");
}

static void testPairGuestResetAbsenceProofFailsClosed(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "pair_guest_reset_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source)
  {
    suite.expect(false, "pair_guest_reset_fixture_reads_provider_owner");
    return;
  }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("pair_guest_reset_absence_proven()\n{\n");
  const size_t end = text.find("\nworkspace_guest_reset_stop_safe()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "pair_guest_reset_fixture_extracts_absence_proof");
  if (begin == std::string::npos || end == std::string::npos) return;

  // Exercise the provider's real absence proof with only the kernel identity
  // and filesystem primitives mocked.  Any namespace, link, or cgroup command
  // is a test failure: a changed boot proves old guest resources are absent;
  // it never authorizes cleanup against the replacement guest.
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
pair_dir="$PWD/pair"
pair_source_workspace="$PWD/source"
pair_target_workspace="$PWD/target"
pair_id=0x0abc
fixture_old_boot=01234567-89ab-cdef-0123-456789abcdef
fixture_new_boot=fedcba98-7654-3210-fedc-ba9876543210
fixture_guest=pvd-guest_1
mkdir -p "$pair_dir" "$pair_source_workspace" "$pair_target_workspace" "$PWD/mockbin"
printf 'reset-required\n' > "$pair_dir/phase"
printf 'bootID=%s\nguestID=%s\n' "$fixture_old_boot" "$fixture_guest" > "$pair_dir/guest-reset.fence"
for command in ip nsenter unshare mount umount cgdelete; do
  cat > "$PWD/mockbin/$command" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$0 $*" >> "$PWD/forbidden"
exit 88
MOCK
  chmod 0700 "$PWD/mockbin/$command"
done
PATH="$PWD/mockbin:$PATH"
pair_owner_dead() { [[ "$mode" != live ]]; }
pair_guest_reset_identity() { printf '%s\t%s\n' "$fixture_current_boot" "$fixture_guest"; }
pair_fence_exact() { [[ "$mode" != partial && "$mode" != mismatch && "$1" == "$fixture_old_boot" && "$2" == "$fixture_guest" ]]; }
pair_workspace_provider_dead() { [[ "$mode" != mismatch ]]; }
pair_regular_root_receipt() { [[ -f "$1" && ! -L "$1" ]]; }
pair_fence_text() { printf 'bootID=%s\nguestID=%s\n' "$1" "$2"; }
pair_descriptor_sha256() { printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'; }
pair_receipt_exact() { [[ -f "$1" && ! -L "$1" && "$(<"$1")" == "$2" ]]; }
pair_write() { printf '%s\n' "$2" > "$1"; printf 'write\n' >> "$PWD/writes"; }
run_case() {
  mode="$1"
  fixture_current_boot="$2"
  rm -f forbidden writes "$pair_dir/guest-reset-absence"
  pair_guest_reset_absence_proven
}
if run_case sameboot "$fixture_old_boot"; then exit 1; fi
[[ ! -e "$pair_dir/guest-reset-absence" && ! -e writes ]]
if run_case live "$fixture_new_boot"; then exit 1; fi
[[ ! -e "$pair_dir/guest-reset-absence" && ! -e writes ]]
if run_case partial "$fixture_new_boot"; then exit 1; fi
[[ ! -e "$pair_dir/guest-reset-absence" && ! -e writes ]]
if run_case mismatch "$fixture_new_boot"; then exit 1; fi
[[ ! -e "$pair_dir/guest-reset-absence" && ! -e writes ]]
run_case changed "$fixture_new_boot"
grep -qx write writes
[[ "$(<"$pair_dir/guest-reset-absence")" == *"bootID=$fixture_old_boot"* && "$(<"$pair_dir/guest-reset-absence")" == *"currentBootID=$fixture_new_boot"* ]]
[[ ! -e forbidden ]]
)TEST";
  char temporary[] = "./pair-guest-reset-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr)
  {
    suite.expect(false, "pair_guest_reset_fixture_creates_owned_directory");
    return;
  }
  String path = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  String failure = {};
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_guest_reset_absence_proof_rejects_same_boot_live_partial_and_mismatch_without_kernel_cleanup");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairGuestResetCompletionAndWorkspaceCleanupGuards(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_guest_reset_guards_locate_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_guest_reset_guards_read_provider"); return; }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const auto extract = [&](const char *first, const char *after) {
    const size_t begin = text.find(first), end = text.find(after, begin);
    return begin == std::string::npos || end == std::string::npos ? std::string{} : text.substr(begin, end - begin);
  };
  const std::string completion = extract("pair_guest_reset_completion_line()\n{\n", "\nworkspace_has_mountpoint_beneath()\n");
  const std::string cleanup = extract("workspace_has_mountpoint_beneath()\n{\n", "\nworkspace_guest_reset_stop_safe()\n");
  suite.expect(!completion.empty() && !cleanup.empty(), "pair_guest_reset_guards_extract_provider_helpers");
  if (completion.empty() || cleanup.empty()) return;
  const std::string script = "set -euo pipefail\n" + completion + cleanup + R"TEST(
pair_dir="$PWD/pair"
mkdir -p "$pair_dir" "$PWD/mockbin" "$PWD/workspace"
fixture_armed=01234567-89ab-cdef-0123-456789abcdef
fixture_completed=fedcba98-7654-3210-fedc-ba9876543210
fixture_later=11111111-2222-3333-4444-555555555555
fixture_guest=pvd-guest_1
printf 'removed\n' > "$pair_dir/phase"
printf 'bootID=%s\nguestID=%s\n' "$fixture_armed" "$fixture_guest" > "$pair_dir/guest-reset.fence"
printf 'FENCE\ncurrentBootID=%s\n' "$fixture_completed" > "$pair_dir/guest-reset-absence"
pair_id=0x0abc
pair_guest_reset_identity() { printf '%s\t%s\n' "$fixture_later" "$fixture_guest"; }
pair_fence_text() { printf FENCE; }
pair_descriptor_sha256() { printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'; }
pair_fence_exact() { return 0; }
pair_fence_removed_exact() { return 0; }
pair_regular_root_receipt() { [[ -f "$1" && ! -L "$1" ]]; }
pair_receipt_exact() { return 0; }
line="$(pair_guest_reset_completion_line)"
[[ "$line" == *"bootID=$fixture_armed"* && "$line" == *"completedBootID=$fixture_completed"* && "$line" != *"completedBootID=$fixture_later"* ]]
workspace_guest_reset_stop_safe() { return 0; }
cat > "$PWD/mockbin/findmnt" <<'MOCK'
#!/usr/bin/env bash
exit 1
MOCK
cat > "$PWD/mockbin/rm" <<'MOCK'
#!/usr/bin/env bash
printf 'rm\n' >> "$PWD/forbidden"
exit 99
MOCK
chmod 0700 "$PWD/mockbin/findmnt" "$PWD/mockbin/rm"
PATH="$PWD/mockbin:$PATH"
if workspace_reset_only_cleanup "$PWD/workspace" "$PWD/no-parent/socket"; then exit 1; fi
[[ ! -e forbidden && -d "$PWD/workspace" ]]
)TEST";
  char temporary[] = "./pair-guest-reset-guards.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_guest_reset_guards_create_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_guest_reset_replays_retained_completion_and_rejects_findmnt_failure_before_cleanup");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}


static void testPairGuestResetMarkerAndWorkspaceFenceSubstitution(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_guest_reset_substitution_locates_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_guest_reset_substitution_reads_provider"); return; }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const auto extract = [&](const char *first, const char *after) {
    const size_t begin = text.find(first), end = text.find(after, begin);
    return begin == std::string::npos || end == std::string::npos ? std::string{} : text.substr(begin, end - begin);
  };
  const std::string identityValid = extract("pair_guest_reset_identity_valid()\n{\n", "\npair_guest_reset_identity()\n");
  const std::string marker = extract("pair_workspace_reset_flagged()\n{\n", "\npair_arm_guest_reset()\n");
  std::string stop = extract("workspace_guest_reset_stop_safe()\n{\n", "\npair_owner_live()\n");
  const std::string productionPairPath = "pair_path=\"/mnt/prodigy-vdc-pairs/${operation}\"";
  const std::string fixturePairPath = "pair_path=\"$PWD/pairs/${operation}\"";
  const size_t pairPath = stop.find(productionPairPath);
  if (pairPath != std::string::npos) stop.replace(pairPath, productionPairPath.size(), fixturePairPath);
  suite.expect(!identityValid.empty() && !marker.empty() && !stop.empty() && pairPath != std::string::npos,
               "pair_guest_reset_substitution_extracts_marker_and_stop_guards");
  if (identityValid.empty() || marker.empty() || stop.empty() || pairPath == std::string::npos) return;
  const std::string script = "set -euo pipefail\n" + identityValid + marker + stop + R"TEST(
pair_guest_reset_identity_valid 01234567-89ab-cdef-0123-456789abcdef pvd-guest_1
if pair_guest_reset_identity_valid 01234567-89ab-cdef-0123-456789abcdeg pvd-guest_1; then exit 1; fi
if pair_guest_reset_identity_valid 00000000-0000-0000-0000-000000000000 pvd-guest_1; then exit 1; fi
workspace="$PWD/workspace"
fixture_peer="$PWD/peer"
pair_dir="$PWD/pairs/0x0abc"
mkdir -p "$workspace" "$fixture_peer" "$pair_dir"
pair_workspace_fence_path() { printf '%s/virtual-datacenter.pair-guest-reset\n' "$1"; }
pair_regular_root_receipt() { [[ -f "$1" && ! -L "$1" ]]; }
printf malformed > "$(pair_workspace_fence_path "$workspace")"
pair_workspace_reset_flagged "$workspace"
rm -f "$(pair_workspace_fence_path "$workspace")"
printf target > "$PWD/marker-target"
ln -s "$PWD/marker-target" "$(pair_workspace_fence_path "$workspace")"
pair_workspace_reset_flagged "$workspace"
rm -f "$(pair_workspace_fence_path "$workspace")"
fixture_armed=01234567-89ab-cdef-0123-456789abcdef
fixture_completed=fedcba98-7654-3210-fedc-ba9876543210
fixture_guest=pvd-guest_1
printf 'operationID=0x0abc\nbootID=%s\nguestID=%s\nsubstituted=1\n' "$fixture_armed" "$fixture_guest" > "$(pair_workspace_fence_path "$workspace")"
printf 'removed\n' > "$pair_dir/phase"
for n in $(seq 1 14); do printf 'descriptor-%s\n' "$n"; done > "$pair_dir/descriptor"
printf 'FENCE\ncurrentBootID=%s\n' "$fixture_completed" > "$pair_dir/guest-reset-absence"
pair_guest_reset_identity() { printf '%s\t%s\n' "$fixture_completed" "$fixture_guest"; }
pair_fence_exact() { return 0; }
pair_fence_removed_exact() { return 0; }
pair_parse() { pair_source_workspace="$workspace"; pair_target_workspace="$fixture_peer"; return 0; }
pair_descriptor() { cat "$pair_dir/descriptor"; }
pair_fence_text() { printf FENCE; }
pair_receipt_exact() { [[ "$1" != "$(pair_workspace_fence_path "$workspace")" ]]; }
if workspace_guest_reset_stop_safe "$workspace"; then exit 1; fi
)TEST";
  char temporary[] = "./pair-guest-reset-substitution.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_guest_reset_substitution_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_guest_reset_blocks_suspect_markers_and_workspace_fence_substitution");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}


static void testPairResetTombstoneCleanup(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_tombstone_locates_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_tombstone_reads_provider"); return; }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("workspace_reset_tombstone_cleanup()\n{\n");
  const size_t end = text.find("\nworkspace_reset_only_cleanup()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos, "pair_tombstone_extracts_helper");
  if (begin == std::string::npos || end == std::string::npos) return;
  const std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
pair_regular_root_receipt() { [[ -f "$1" && ! -L "$1" ]]; }
make_case() {
  fixture_case="$1"; fixture_workspace="$PWD/$fixture_case/workspace"; fixture_parent="$fixture_workspace/control"; fixture_socket="$fixture_parent/mothership.sock"
  mkdir -p "$fixture_parent"; chmod 0700 "$fixture_parent"
  python3 - "$fixture_workspace/test-cluster-manifest.json" "$fixture_workspace" "$fixture_socket" <<'PYMANIFEST'
import json,sys
open(sys.argv[1],'w').write(json.dumps({'workspaceRoot':sys.argv[2],'controlSocketPath':sys.argv[3]}))
PYMANIFEST
}
make_socket() { python3 - "$fixture_socket" <<'PYSOCKET'
import socket,sys
s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.close()
PYSOCKET
}
make_case stale; make_socket; workspace_reset_tombstone_cleanup "$fixture_workspace" "$fixture_socket"; [[ ! -e "$fixture_parent" ]]
make_case absent; rmdir "$fixture_parent"; workspace_reset_tombstone_cleanup "$fixture_workspace" "$fixture_socket"
make_case symlink; rmdir "$fixture_parent"; mkdir "$PWD/symlink-target"; ln -s "$PWD/symlink-target" "$fixture_parent"; if workspace_reset_tombstone_cleanup "$fixture_workspace" "$fixture_socket"; then exit 1; fi
make_case unexpected; touch "$fixture_parent/unexpected"; if workspace_reset_tombstone_cleanup "$fixture_workspace" "$fixture_socket"; then exit 1; fi
make_case mismatch; printf '{}' > "$fixture_workspace/test-cluster-manifest.json"; if workspace_reset_tombstone_cleanup "$fixture_workspace" "$fixture_socket"; then exit 1; fi
make_case foreign; chown 65534 "$fixture_parent"; [[ "$(stat -c %u "$fixture_parent")" == 65534 ]]; if workspace_reset_tombstone_cleanup "$fixture_workspace" "$fixture_socket"; then exit 1; fi
make_case live
python3 - "$fixture_socket" <<'PYLIVE' &
import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); time.sleep(20)
PYLIVE
fixture_pid=$!; sleep 1
if workspace_reset_tombstone_cleanup "$fixture_workspace" "$fixture_socket"; then kill "$fixture_pid"; exit 1; fi
kill "$fixture_pid"; wait "$fixture_pid" || true
)TEST";
  char temporary[] = "/tmp/pgt.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_tombstone_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_tombstone_removes_stale_socket_and_rejects_live_or_ambiguous_state");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlFaultDirectionSelection(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_fault_direction_locates_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_fault_direction_reads_provider"); return; }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("pair_control_fault_selected_sides()\n{\n");
  const size_t end = text.find("\npair_control_fault_inside()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "pair_fault_direction_extracts_real_provider_selector");
  if (begin == std::string::npos || end == std::string::npos) return;
  const std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
pair_control_fault_direction=both
[[ "$(pair_control_fault_selected_sides)" == $'first\nsecond' ]]
pair_control_fault_direction=first-to-second
[[ "$(pair_control_fault_selected_sides)" == first ]]
pair_control_fault_direction=second-to-first
[[ "$(pair_control_fault_selected_sides)" == second ]]
pair_control_fault_direction=outside-boundary
if pair_control_fault_selected_sides; then exit 1; fi
[[ "$(pair_control_fault_rule_witness first 0)" == first0-to-second0-DROP ]]
[[ "$(pair_control_fault_rule_witness first 1)" == first0-to-second0-ABSENT ]]
[[ "$(pair_control_fault_rule_witness second 0)" == second0-to-first0-DROP ]]
[[ "$(pair_control_fault_rule_witness second 1)" == second0-to-first0-ABSENT ]]
if pair_control_fault_rule_witness first 2; then exit 1; fi
pair_control_dir="$PWD/pair"; mkdir -p "$pair_control_dir"
pair_control_fault_delay_ms=7; pair_control_fault_duration_ms=9
pair_control_fault_direction=first-to-second; pair_control_fault_touched=1
printf 'delayMs=7 durationMs=9 direction=first-to-second\n' > "$pair_control_dir/fault-active"
printf '5000000\n' > "$pair_control_dir/fault-begin-ns"
printf 'digest\n' > "$pair_control_dir/firewall-digest"
pair_control_fault_remove_rule() { printf '%s\n' "$1" >> "$pair_control_dir/removed"; }
pair_control_firewall_digest() { printf digest; }
pair_control_fault_monotonic_ns() { printf 10000000; }
pair_write() { printf '%s\n' "$2" > "$1"; }
pair_control_fault_restore_inside
[[ "$(<"$pair_control_dir/removed")" == first ]]
[[ ! -e "$pair_control_dir/fault-active" ]]
[[ "$(<"$pair_control_dir/fault-last")" == 'delayMs=7 durationMs=9 direction=first-to-second beginNs=5000000 endNs=10000000 rules=first' ]]
# An interrupt after an installed drop but before the begin marker must restore
# the selected rule without publishing a false completed interval.
rm -f "$pair_control_dir/fault-begin-ns" "$pair_control_dir/fault-end-ns" "$pair_control_dir/fault-last" "$pair_control_dir/removed"
printf 'delayMs=7 durationMs=9 direction=first-to-second\n' > "$pair_control_dir/fault-active"
pair_control_fault_touched=1
pair_control_fault_restore_inside
[[ "$(<"$pair_control_dir/removed")" == first ]]
[[ ! -e "$pair_control_dir/fault-active" && ! -e "$pair_control_dir/fault-end-ns" && ! -e "$pair_control_dir/fault-last" ]]
rm -f "$pair_control_dir/removed"
printf 'delayMs=7 durationMs=9 direction=both\n' > "$pair_control_dir/fault-active"
pair_control_fault_touched=1
if pair_control_fault_restore_inside; then exit 1; fi
[[ -f "$pair_control_dir/fault-active" && ! -e "$pair_control_dir/removed" ]]
)TEST";
  char temporary[] = "./pair-fault-direction-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_fault_direction_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_fault_direction_admits_only_exact_boundary_directions");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlFaultEmitsOnlyFaultReceipt(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_fault_stdout_locates_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_fault_stdout_reads_provider"); return; }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("pair_control_fault_inside()\n{\n");
  const size_t end = text.find("\npair_control_action()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "pair_fault_stdout_extracts_real_inside_owner");
  if (begin == std::string::npos || end == std::string::npos) return;
  const std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
pair_control_dir="$PWD/pair"; mkdir -p "$pair_control_dir"
pair_control_id=0x0900; pair_control_fault_delay_ms=7; pair_control_fault_duration_ms=9
pair_control_query_inside() { printf 'PAIR_CONTROL preflight should-not-leak\n'; }
pair_write() { printf '%s\n' "$2" > "$1"; }
pair_control_fault_sleep() { :; }
pair_control_fault_rule_text() { printf 'owned-%s' "$1"; }
pair_control_fault_rule_witness() {
  case "$1:${2:-0}" in
    first:0) printf first0-to-second0-DROP ;;
    first:1) printf first0-to-second0-ABSENT ;;
    second:0) printf second0-to-first0-DROP ;;
    second:1) printf second0-to-first0-ABSENT ;;
    *) return 2 ;;
  esac
}
pair_control_fault_rule_present() { return 1; }
pair_control_fault_add_rule() { :; }
pair_control_fault_selected_sides() { case "$pair_control_fault_direction" in both) printf 'first\nsecond\n' ;; first-to-second) printf 'first\n' ;; second-to-first) printf 'second\n' ;; esac; }
pair_control_fault_monotonic_ns() { if [[ -e "$pair_control_dir/clock" ]]; then printf 20000000; else : > "$pair_control_dir/clock"; printf 10000000; fi; }
pair_control_fault_restore_inside() { printf 20000000 > "$pair_control_dir/fault-end-ns"; pair_control_fault_touched=0; }
run_case() {
  local direction="$1" expected="$2" output
  rm -f "$pair_control_dir"/*
  pair_control_fault_direction="$direction"
  output="$(pair_control_fault_inside)"
  [[ "$output" == "$expected" ]]
}
run_case both 'PAIR_CONTROL_FAULT operationID=0x0900 clock=CLOCK_BOOTTIME delayMs=7 durationMs=9 beginNs=10000000 endNs=20000000'
run_case first-to-second 'PAIR_CONTROL_FAULT operationID=0x0900 clock=CLOCK_BOOTTIME delayMs=7 durationMs=9 direction=first-to-second installRule=first0-to-second0-DROP restoreRule=first0-to-second0-ABSENT beginNs=10000000 endNs=20000000'
run_case second-to-first 'PAIR_CONTROL_FAULT operationID=0x0900 clock=CLOCK_BOOTTIME delayMs=7 durationMs=9 direction=second-to-first installRule=second0-to-first0-DROP restoreRule=second0-to-first0-ABSENT beginNs=10000000 endNs=20000000'
)TEST";
  char temporary[] = "./pair-fault-stdout-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_fault_stdout_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_fault_stdout_contains_exactly_one_fault_receipt");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlNetemOwnershipAndCleanup(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_netem_locates_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_netem_reads_provider"); return; }
  std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("pair_control_netem_validate()\n{\n");
  const size_t end = text.find("\npair_control_fault_rule_text()\n", begin);
  const size_t cleanupBegin = text.find("pair_control_cleanup_inside()\n{\n");
  const size_t cleanupEnd = text.find("\npair_control_bind_parents()\n", cleanupBegin);
  suite.expect(begin != std::string::npos && end != std::string::npos &&
               cleanupBegin != std::string::npos && cleanupEnd != std::string::npos, "pair_netem_extracts_real_owner");
  if (begin == std::string::npos || end == std::string::npos ||
      cleanupBegin == std::string::npos || cleanupEnd == std::string::npos) return;
  std::string cleanup = text.substr(cleanupBegin, cleanupEnd - cleanupBegin);
  // Redirect only the namespace mountpoint inventory to ordinary fixture
  // files. All external operations remain mocked; no real /run path is used.
  for (size_t at = 0; (at = cleanup.find("/run/netns/", at)) != std::string::npos; )
  { cleanup.replace(at, 11, "$PWD/namespaces/"); at += 16; }
  // No namespaces, links, or qdiscs are created. Only the external ip/tc
  // boundary is mocked; parser, exact JSON validation, journals, trap cleanup,
  // partial-install recovery, and receipt construction are real provider code.
  const std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + cleanup + R"TEST(
pair_control_dir="$PWD/pair"; mkdir -p "$pair_control_dir" "$PWD/state"
pair_control_id=0x0900; pair_control_router_ns=pc-r-unit
pair_control_netem_scope() { return 0; }
tc() { return 99; } # command -v only; every invocation must pass through ip.
pair_write() { printf '%s\n' "$2" > "$1"; }
pair_control_query_inside() { printf 'preflight-must-not-leak\n'; }
pair_control_fault_monotonic_ns() {
  if [[ -e "$PWD/clock" ]]; then printf 1001000000; else : > "$PWD/clock"; printf 1000000; fi
}
pair_control_fault_sleep() {
  if [[ "$1" == 1000 && "$failure" == interrupt ]]; then return 1; fi
  if [[ "$1" == 1000 && "$failure" == signal ]]; then kill -TERM "$BASHPID"; fi
}
reset_fixture() {
  rm -f "$pair_control_dir"/netem-* "$PWD/state/first0" "$PWD/state/second0" "$PWD/deletions" "$PWD/clock" "$PWD/output"
  printf '999\n' > "$pair_control_dir/router-namespace"
  pair_control_fault_kind=delay; pair_control_fault_delay_ms=0; pair_control_fault_duration_ms=1000
  pair_control_fault_latency_ms=17; pair_control_fault_percentage_bps=0; pair_control_fault_seed=12345
  pair_control_fault_direction=both; failure=none
}
fixture_json() {
  case "$pair_control_fault_kind" in
    delay) printf '[{"kind":"netem","handle":"%s","root":true,"refcnt":2,"options":{"limit":1000,"delay":{"delay":0.017,"jitter":0,"correlation":0},"seed":12345,"ecn":false,"gap":0}}]\n' "$1" ;;
    loss) printf '[{"kind":"netem","handle":"%s","root":true,"refcnt":2,"options":{"limit":1000,"loss-random":{"loss":0.0456,"correlation":0},"seed":12345,"ecn":false,"gap":0}}]\n' "$1" ;;
    reorder) printf '[{"kind":"netem","handle":"%s","root":true,"refcnt":2,"options":{"limit":1000,"delay":{"delay":0.023,"jitter":0,"correlation":0},"reorder":{"reorder":0.1234,"correlation":0},"seed":12345,"ecn":false,"gap":1}}]\n' "$1" ;;
  esac
}
ip() {
  local device handle side expected actual="$*"
  case "$actual" in
    'netns del pc-r-unit') rm -f "$PWD/namespaces/pc-r-unit"; return ;;
    '-n pc-r-unit -j link show dev first0') printf '[{"ifindex":10}]\n'; return ;;
    '-n pc-r-unit -j link show dev second0') printf '[{"ifindex":11}]\n'; return ;;
    'netns exec pc-r-unit tc qdisc add netem help') printf 'Usage: netem delay loss reorder seed\n' >&2; return 1 ;;
  esac
  [[ "$1 $2 $3 $4" == 'netns exec pc-r-unit tc' ]] || return 91
  shift 4
  if [[ "$1 $2 $3 $4 $5" == '-j qdisc show dev first0' || "$1 $2 $3 $4 $5" == '-j qdisc show dev second0' ]]; then
    if [[ -f "$PWD/state/$5" ]]; then cat "$PWD/state/$5"; else printf '[{"kind":"noqueue","handle":"0:","root":true}]\n'; fi
    return
  fi
  [[ "$1" == qdisc && "$3" == dev && "$5" == root ]] || return 92
  device="$4"
  case "$device" in first0) handle=7d01:; side=second ;; second0) handle=7d02:; side=first ;; *) return 93 ;; esac
  if [[ "$2" == del ]]; then
    [[ "$*" == "qdisc del dev $device root handle $handle" && -f "$pair_control_dir/netem-$side-intent" ]] || return 94
    printf '%s\n' "$device" >> "$PWD/deletions"; rm -f "$PWD/state/$device"; return
  fi
  [[ "$2" == add && ! -f "$PWD/state/$device" && -f "$pair_control_dir/netem-$side-intent" ]] || return 95
  [[ "$(<"$pair_control_dir/netem-$side-intent")" == "$(pair_control_netem_tuple) routerInode=999 ifindex=$([[ "$device" == first0 ]] && printf 10 || printf 11) egress=$device handle=$handle" ]] || return 96
  expected="qdisc add dev $device root handle $handle netem limit 1000"
  case "$pair_control_fault_kind" in
    delay) expected+=' delay 17ms' ;;
    loss) expected+=' loss random 4.56% 0%' ;;
    reorder) expected+=' delay 23ms reorder 12.34% 0%' ;;
  esac
  [[ "$*" == "$expected seed 12345" ]] || return 97
  [[ "$failure:$device" != second-add:first0 ]] || return 7
  fixture_json "$handle" > "$PWD/state/$device"
  [[ "$failure" != after-add ]] || return 7
}
reset_fixture
[[ "$(pair_control_netem_device first)" == second0 && "$(pair_control_netem_device second)" == first0 ]]
[[ "$(pair_control_netem_handle first)" == 7d02: && "$(pair_control_netem_handle second)" == 7d01: ]]
pair_control_netem_validate
for field in pair_control_fault_delay_ms pair_control_fault_duration_ms pair_control_fault_latency_ms pair_control_fault_percentage_bps pair_control_fault_seed; do
  reset_fixture
  case "$field" in
    pair_control_fault_delay_ms) pair_control_fault_delay_ms=30001 ;;
    pair_control_fault_duration_ms) pair_control_fault_duration_ms=60001 ;;
    pair_control_fault_latency_ms) pair_control_fault_latency_ms=30001 ;;
    pair_control_fault_percentage_bps) pair_control_fault_percentage_bps=1 ;;
    pair_control_fault_seed) pair_control_fault_seed=0 ;;
  esac
  if pair_control_netem_validate 2>/dev/null; then exit 1; fi
done
reset_fixture; pair_control_fault_kind=reorder; pair_control_fault_percentage_bps=1; pair_control_fault_latency_ms=0
if pair_control_netem_validate 2>/dev/null; then exit 1; fi
reset_fixture; pair_control_fault_seed=01
if pair_control_netem_validate 2>/dev/null; then exit 1; fi
for kind in delay loss reorder; do
  reset_fixture; pair_control_fault_kind="$kind"
  case "$kind" in loss) pair_control_fault_latency_ms=0; pair_control_fault_percentage_bps=456 ;; reorder) pair_control_fault_latency_ms=23; pair_control_fault_percentage_bps=1234 ;; esac
  output="$(pair_control_netem_inside)"
  [[ "$output" == "PAIR_CONTROL_FAULT operationID=0x0900 clock=CLOCK_BOOTTIME kind=$kind onsetMs=0 durationMs=1000 latencyMs=$pair_control_fault_latency_ms percentageBps=$pair_control_fault_percentage_bps seed=12345 direction=both installQdisc=second0:7d02:netem,first0:7d01:netem restoreQdisc=second0:7d02:ABSENT,first0:7d01:ABSENT beginNs=1000000 endNs=1001000000" ]]
  [[ ! -e "$pair_control_dir/netem-active" && ! -e "$PWD/state/first0" && ! -e "$PWD/state/second0" ]]
  [[ "$(<"$PWD/deletions")" == $'second0\nfirst0' ]]
done
for direction in first-to-second second-to-first; do
  reset_fixture; pair_control_fault_direction="$direction"
  pair_control_netem_inside > "$PWD/output"
  device=second0; handle=7d02:; [[ "$direction" == first-to-second ]] || { device=first0; handle=7d01:; }
  [[ "$(<"$PWD/deletions")" == "$device" && "$(<"$PWD/output")" == *" direction=$direction installQdisc=$device:${handle}netem restoreQdisc=$device:${handle}ABSENT "* ]]
done
# Both an error before second add and a failed ACK after kernel installation
# must clean only the first owned handle and publish no completed interval.
for mode in second-add after-add interrupt; do
  reset_fixture; failure="$mode"
  if (pair_control_netem_inside > "$PWD/output"); then exit 1; fi
  [[ ! -s "$PWD/output" && ! -e "$pair_control_dir/netem-last" && ! -e "$pair_control_dir/netem-active" ]]
  [[ ! -e "$PWD/state/first0" && ! -e "$PWD/state/second0" && -e "$pair_control_dir/netem-restored" ]]
done
# Test a real shell signal only, never a runtime process/network fault.
if [[ -n "${BASHPID:-}" ]]; then
  reset_fixture; failure=signal
  if (pair_control_netem_inside > "$PWD/output"); then exit 1; fi
  [[ ! -s "$PWD/output" && ! -e "$pair_control_dir/netem-active" && ! -e "$PWD/state/first0" && ! -e "$PWD/state/second0" ]]
fi
# Foreign roots, altered parameters, and malformed readbacks must not be
# overwritten/deleted even if an ownership journal exists.
for changed in foreign wrong-seed wrong-latency malformed; do
  reset_fixture; pair_control_fault_direction=first-to-second
  pair_write "$pair_control_dir/netem-active" "$(pair_control_netem_tuple)"
  pair_control_netem_install first
  case "$changed" in
    foreign) printf '[{"kind":"fq_codel","handle":"abcd:","root":true}]\n' > "$PWD/state/second0" ;;
    wrong-seed) fixture_json 7d02: | sed 's/12345/54321/' > "$PWD/state/second0" ;;
    wrong-latency) fixture_json 7d02: | sed 's/0.017/0.019/' > "$PWD/state/second0" ;;
    malformed) printf 'not-json\n' > "$PWD/state/second0" ;;
  esac
  if pair_control_netem_restore 2>/dev/null; then exit 1; fi
  [[ -e "$pair_control_dir/netem-active" && ! -e "$PWD/deletions" ]]
done
reset_fixture
printf '[{"kind":"fq_codel","handle":"abcd:","root":true}]\n' > "$PWD/state/second0"
if pair_control_netem_preflight 2>/dev/null; then exit 1; fi
[[ ! -e "$pair_control_dir/netem-active" && ! -e "$PWD/deletions" ]]
# Restart/dead-owner restoration reloads the exact persisted tuple, including
# direction, without guessing from the caller's default DROP arguments.
reset_fixture; pair_control_fault_direction=first-to-second
pair_write "$pair_control_dir/netem-active" "$(pair_control_netem_tuple)"
pair_control_netem_install first
pair_control_fault_kind=drop; pair_control_fault_seed=0; pair_control_fault_direction=both
pair_control_netem_load_active
[[ "$pair_control_fault_kind" == delay && "$pair_control_fault_seed" == 12345 && "$pair_control_fault_direction" == first-to-second ]]
pair_control_netem_restore
[[ ! -e "$PWD/state/second0" && ! -e "$pair_control_dir/netem-active" ]]
reset_fixture; pair_control_fault_direction=first-to-second
pair_write "$pair_control_dir/netem-active" "$(pair_control_netem_tuple)"
pair_control_netem_install first
# Simulate cleanup_inside's separately verified removal of both owned peers.
rm -f "$PWD/state/second0"
pair_control_netem_forget_removed_links
[[ ! -e "$pair_control_dir/netem-active" && ! -e "$pair_control_dir/netem-first-intent" && "$(<"$pair_control_dir/netem-restored")" == *'ownedPeersRemoved=1' ]]
# Exercise the actual supervisor/dead-owner cleanup integration as well as
# the helpers. Namespace inventories below are only empty fixture files.
pair_control_service_slots() { printf '%s\n' base opposite; }
pair_control_load_service_descriptor() { return 3; }
pair_control_load_masque_descriptor() { return 3; }
pair_control_service_path() { printf '%s/%s-%s' "$pair_control_dir" "$1" "$2"; }
pair_control_remove_owned_link() {
  [[ "$failure:$1" != cleanup-link:second ]] || return 1
  rm -f "$PWD/state/pc-$1"
  if [[ "$1" == first ]]; then rm -f "$PWD/state/second0"; else rm -f "$PWD/state/first0"; fi
}

pair_link_presence() { [[ -e "$PWD/state/$1" ]] && return 0; return 1; }
umount() { rm -f -- "$1"; }
stat() { [[ "$*" == "-Lc %i $PWD/namespaces/pc-r-unit" ]] || return 1; printf 999; }
setup_cleanup() {
  reset_fixture
  mkdir -p "$PWD/namespaces"
  : > "$PWD/namespaces/pc-first"; : > "$PWD/namespaces/pc-second"; : > "$PWD/namespaces/pc-r-unit"
  : > "$PWD/state/pc-first"; : > "$PWD/state/pc-second"
  pair_control_first_link=pcunita; pair_control_second_link=pcunitb
  pair_control_first_subnet=fd42:1::/64; pair_control_second_subnet=fd42:2::/64
  pair_control_fault_direction=first-to-second
  pair_write "$pair_control_dir/netem-active" "$(pair_control_netem_tuple)"
  pair_control_netem_install first
}
setup_cleanup
pair_control_cleanup_inside
[[ "$(<"$pair_control_dir/phase")" == removed && ! -e "$PWD/state/second0" && ! -e "$pair_control_dir/netem-active" ]]
setup_cleanup
printf '[{"kind":"fq_codel","handle":"abcd:","root":true}]\n' > "$PWD/state/second0"
if pair_control_cleanup_inside 2>/dev/null; then exit 1; fi
[[ -e "$pair_control_dir/netem-active" && -e "$PWD/namespaces/pc-r-unit" && -e "$PWD/state/pc-first" && -e "$PWD/state/pc-second" ]]
setup_cleanup
rm -f "$PWD/namespaces/pc-r-unit"
pair_control_cleanup_inside
[[ "$(<"$pair_control_dir/phase")" == removed && "$(<"$pair_control_dir/netem-restored")" == *'ownedPeersRemoved=1' && ! -e "$pair_control_dir/netem-active" ]]
setup_cleanup
rm -f "$PWD/namespaces/pc-r-unit" "$pair_control_dir/phase"; failure=cleanup-link
if pair_control_cleanup_inside; then exit 1; fi
[[ -e "$pair_control_dir/netem-active" && -e "$PWD/state/pc-second" && ! -e "$pair_control_dir/phase" ]]
)TEST";
  char temporary[] = "./pair-netem-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_netem_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_netem_exact_parameters_partial_failure_signal_and_dead_owner_cleanup");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlMasqueMachineRouteAbsent(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "pair_masque_route_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_masque_route_fixture_reads_provider_owner"); return; }
  const std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("pair_control_masque_machine_route_exact()\n{\n");
  const size_t end = text.find("\npair_control_masque_machine_route_journal_valid()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "pair_masque_route_fixture_extracts_exact_route_validator");
  if (begin == std::string::npos || end == std::string::npos) return;

  // Execute the production validator with a mocked read-only `ip` response.
  // A clean [] is the expected state before the provider owns and installs its
  // exact /128; it must be distinguishable from malformed JSON.
  const std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
mode=empty
ip() {
  [[ "$*" == "-n pcm-unit -j -6 route show exact 2001:db8:100::d/128" ]] || return 99
  if [[ "$mode" == empty ]]; then printf '[]\n'; else printf '[{not-json}\n'; fi
}
check_status() {
  local expected="$1" status=0
  if pair_control_masque_machine_route_exact pcm-unit 2001:db8:100::d/128 fd00:10::1 bond0 fd00:10::a; then status=0; else status=$?; fi
  [[ "$status" == "$expected" ]]
}
check_status 1
mode=malformed
check_status 2
)TEST";
  char temporary[] = "./pair-masque-route-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_masque_route_fixture_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_masque_route_absence_is_installable_and_malformed_state_fails_closed");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlAbsentRouterServiceRouteCleanup(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_absent_router_service_fixture_locates_provider"); return; }
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_absent_router_service_fixture_reads_provider"); return; }
  const std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const size_t begin = text.find("pair_control_router_namespace_missing_owned()\n{\n");
  const size_t end = text.find("\npair_control_firewall_digest()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "pair_absent_router_service_fixture_extracts_owned_cleanup");
  if (begin == std::string::npos || end == std::string::npos) return;

  // A recovery process must leave parent-route cleanup to its callers, but an
  // already-gone private router is a completed no-op only with its immutable
  // route journal and a dead recorded owner.  No `ip -n` operation is allowed.
  const std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
pair_control_dir="$PWD/pair"; pair_dir="$pair_control_dir"; mkdir -p "$pair_control_dir"
pair_control_router_ns="pc-r-cleanup-fixture-$$"
pair_control_owner_dead() { [[ "$owner" == dead ]]; }
pair_control_parent_local_service_route_name() { return 1; }
pair_control_service_route_expected() { printf '%s via %s dev %s\n' "$1" "$2" "$3"; }
pair_control_service_route_exact() { : > "$PWD/ip-was-called"; return 2; }
ip() { : > "$PWD/ip-was-called"; return 2; }
prefix=2001:db8:42::2/128; gateway=fd42::1; device=first0; name=service-router-source-route
expected="$prefix via $gateway dev $device"
seed() {
  rm -f "$PWD/ip-was-called" "$pair_control_dir"/*
  printf '999\n' > "$pair_control_dir/router-namespace"
  printf '%s\n' "$expected" > "$pair_control_dir/$name-intent"
  printf '%s\n' "$expected" > "$pair_control_dir/$name"
}
owner=dead; seed
pair_control_remove_service_route "$pair_control_router_ns" "$name" "$prefix" "$gateway" "$device"
[[ ! -e "$PWD/ip-was-called" ]]
owner=live; seed
if pair_control_remove_service_route "$pair_control_router_ns" "$name" "$prefix" "$gateway" "$device"; then exit 1; fi
[[ ! -e "$PWD/ip-was-called" ]]
owner=dead; seed; printf foreign > "$pair_control_dir/$name-intent"
if pair_control_remove_service_route "$pair_control_router_ns" "$name" "$prefix" "$gateway" "$device"; then exit 1; fi
[[ ! -e "$PWD/ip-was-called" ]]
owner=dead; seed; rm -f "$pair_control_dir/router-namespace"
if pair_control_remove_service_route "$pair_control_router_ns" "$name" "$prefix" "$gateway" "$device"; then exit 1; fi
[[ ! -e "$PWD/ip-was-called" ]]
)TEST";
  char temporary[] = "./pair-absent-router-service-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_absent_router_service_fixture_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_absent_router_service_cleanup_requires_dead_owner_and_exact_journal");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlSharedParentDeliveryRoutes(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "pair_shared_parent_fixture_locates_provider"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  std::ifstream source(sourcePath);
  if (!source) { suite.expect(false, "pair_shared_parent_fixture_reads_provider"); return; }
  const std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  const auto extract = [&](const char *first, const char *after) {
    const size_t begin = text.find(first), end = text.find(after, begin);
    return begin == std::string::npos || end == std::string::npos ? std::string{} : text.substr(begin, end - begin);
  };
  const auto install = extract("pair_control_parent_local_service_route_name()\n{\n", "\npair_control_install_service_inside()\n");
  const auto remove = extract("pair_control_remove_service_route()\n{\n", "\npair_control_firewall_digest()\n");
  suite.expect(!install.empty() && !remove.empty(), "pair_shared_parent_fixture_extracts_production_owners");
  if (install.empty() || remove.empty()) return;
  // Only the route inventory, kernel mutation, live namespace proof and the
  // external lock/durable-write primitives are mocked. The actual install,
  // reference validation, crash replay and cleanup owners execute below.
  const std::string script = "set -euo pipefail\n" + install + remove + R"TEST(
mkdir -p "$PWD/vdc" "$PWD/ab" "$PWD/cb"
pair_control_first_workspace="$PWD/vdc"; pair_control_second_workspace="$PWD/vdc"
pair_control_first_runtime=1001; pair_control_second_runtime=1001
printf '901\n' > "$PWD/ab/second-namespace"
printf '901\n' > "$PWD/cb/first-namespace"
pair_control_current_parent_bound() { [[ "$(<"$pair_control_dir/$1-namespace")" == 901 && "$runtime" == 1001 ]]; }
pair_lock_workspace() { mkdir "$1/lock" 2>/dev/null || return 1; printf -v "$2" '%s' "$1/lock"; }
pair_unlock_workspace() { rmdir "$1"; }
pair_regular_root_receipt() { [[ -f "$1" && ! -L "$1" ]]; }
pair_write() { [[ "$1" != "$fail_write" ]] || return 1; printf '%s\n' "$2" > "$1"; }
sync() { :; }
pair_control_digest() { printf '%064d\n' "$operation_id"; }
pair_control_service_route_expected() { printf '%s via %s dev %s\n' "$1" "$2" "$3"; }
pair_control_router_namespace_missing_owned() { return 1; }
prefix=2001:db8::b/128; gateway=fd00:b::1; expected="$prefix via $gateway dev vdcbr0"
pair_control_service_route_exact() {
  [[ -f "$PWD/kernel-route" ]] || return 1
  [[ "$(<"$PWD/kernel-route")" == "$(pair_control_service_route_expected "$2" "$3" "$4")" ]] || return 2
}
ip() {
  [[ "$1" == -n && "$3" == -6 && "$4" == route ]] || return 99
  printf '%s\n' "$5" >> "$PWD/kernel-operations"
  case "$5" in
    add) printf '%s\n' "$expected" > "$PWD/kernel-route" ;;
    del) rm "$PWD/kernel-route" ;;
    *) return 99 ;;
  esac
}
select_ab() { pair_control_dir="$PWD/ab"; operation_id=1; namespace=pc-second; }
select_cb() { pair_control_dir="$PWD/cb"; operation_id=2; namespace=pc-first; }
name=service-destination-local-route; fail_write=""
install() { pair_control_install_service_route "$namespace" "$name" "$prefix" "$gateway" vdcbr0; }
remove() { pair_control_remove_service_route "$namespace" "$name" "$prefix" "$gateway" vdcbr0; }
validate() { pair_control_parent_local_service_route validate "$namespace" "$name" "$prefix" "$gateway" vdcbr0; }
ref() { printf '%s/ref-%064d-%s' "$route_directory" "$operation_id" "$name"; }

# Two pairs can use opposite aliases for the same verified VDC namespace.
select_ab; install; validate
route_directory="$(printf '%s\n' "$PWD/vdc/virtual-datacenter.service-routes/"*)"
select_cb; install; validate
[[ "$(cat "$PWD/kernel-operations")" == add ]]
select_ab; remove; remove
[[ -f "$PWD/kernel-route" && ! -e "$(ref)" ]]
select_cb; validate; remove; remove
[[ ! -e "$PWD/kernel-route" && "$(cat "$PWD/kernel-operations")" == $'add\ndel' ]]
# The retained retry witness cannot reclaim an identical foreign route after
# every reference was released. Repeated cleanup must leave that route alone.
printf '%s\n' "$expected" > "$PWD/kernel-route"
if install; then exit 1; fi
remove
[[ -f "$PWD/kernel-route" ]]
rm "$PWD/kernel-route"

# Multiple source ports within one pair also retain independent references.
select_ab; install
name=service-destination-local-route-flow-2; install
name=service-destination-local-route; remove
[[ -f "$PWD/kernel-route" ]]
name=service-destination-local-route-flow-2; remove
[[ ! -e "$PWD/kernel-route" ]]
name=service-destination-local-route

# A crash before reference publication cannot release another pair's route.
select_ab; install
select_cb; fail_write="$(ref)"
if install; then exit 1; fi
fail_write=""; remove
[[ -f "$PWD/kernel-route" ]]
install
# A crash after reference publication but before completion replays exactly.
rm "$pair_control_dir/$name"
fail_write="$pair_control_dir/$name"
if install; then exit 1; fi
fail_write=""; install; validate
select_ab; remove
select_cb
# A dead supervisor's last route may already have vanished; recovery releases
# its durable reference without attempting a kernel mutation against absence.
rm "$PWD/kernel-route"
before="$(cat "$PWD/kernel-operations")"; remove
[[ ! -e "$(ref)" && "$(cat "$PWD/kernel-operations")" == "$before" ]]

# Reject a changed namespace, a held lifecycle lock and foreign kernel state.
select_ab; install
select_cb; printf '902\n' > "$pair_control_dir/first-namespace"
if install || remove || validate; then exit 1; fi
printf '901\n' > "$pair_control_dir/first-namespace"
pair_control_first_runtime=1002
if install; then exit 1; fi
pair_control_first_runtime=1001
mkdir "$PWD/vdc/lock"
if install || remove; then exit 1; fi
select_ab; validate
select_cb
rmdir "$PWD/vdc/lock"
install
printf foreign > "$PWD/kernel-route"
if remove; then exit 1; fi
[[ -e "$(ref)" ]]
printf '%s\n' "$expected" > "$PWD/kernel-route"

# Malformed, symlinked or mismatched owner/reference receipts fail closed.
badref="$(ref)"; cp "$badref" "$PWD/reference-copy"
printf foreign > "$badref"
select_ab
if install || remove || validate; then exit 1; fi
cp "$PWD/reference-copy" "$badref"
rm "$badref"; ln -s "$PWD/reference-copy" "$badref"
if install || remove; then exit 1; fi
rm "$badref"; cp "$PWD/reference-copy" "$badref"
cp "$route_directory/owner" "$PWD/owner-copy"
printf foreign > "$route_directory/owner"
if install || remove; then exit 1; fi
cp "$PWD/owner-copy" "$route_directory/owner"
remove; select_cb; remove
[[ ! -f "$PWD/kernel-route" ]]

# Legacy exact intents remain recoverable, but foreign routes are not adopted.
rm -rf "$PWD/vdc/virtual-datacenter.service-routes"
select_ab; rm -f "$pair_control_dir/$name" "$pair_control_dir/$name-intent"
printf '%s\n' "$expected" > "$PWD/kernel-route"
if install; then exit 1; fi
[[ ! -e "$pair_control_dir/$name-intent" ]]
printf '%s\n' "$expected" > "$pair_control_dir/$name-intent"
remove
[[ ! -e "$PWD/kernel-route" ]]
printf '%s\n' "$expected" > "$PWD/kernel-route"
install; validate; remove
[[ ! -e "$PWD/kernel-route" ]]
printf 'PASS shared parent delivery routes, cleanup, crash recovery and identity rejection\n'
)TEST";
  char temporary[] = "./pair-shared-parent-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "pair_shared_parent_fixture_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "pair_shared_parent_routes_preserve_other_pairs_and_fail_closed_on_foreign_state");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testPairControlMasqueTransitContract(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "pair_masque_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  const std::string providerPath = sourcePath + "/mothership/mothership.virtual.datacenter.provider.sh";
  const std::string mothershipPath = sourcePath + "/mothership/mothership.cpp";
  std::ifstream provider(providerPath), mothership(mothershipPath);
  if (!provider || !mothership) { suite.expect(false, "pair_masque_fixture_reads_owned_sources"); return; }
  const std::string script((std::istreambuf_iterator<char>(provider)), std::istreambuf_iterator<char>());
  const std::string cpp((std::istreambuf_iterator<char>(mothership)), std::istreambuf_iterator<char>());
  suite.expect(script.find("pair_control_parse_masque_args()") != std::string::npos &&
                   script.find("-p udp --dport \"$pair_control_masque_udp_port\"") != std::string::npos &&
                   script.find("${pair_control_masque_destination_public6}/128") != std::string::npos &&
                   script.find("masque-source-machine-route") != std::string::npos &&
                   script.find("pair_control_masque_bind_source_machine") != std::string::npos &&
                   script.find("pair_control_masque_machine_route_exact") != std::string::npos &&
                   script.find("dev \"$device\" src \"$source\"") != std::string::npos &&
                   script.find("\"$pair_control_masque_source_router\" bond0 \"$pair_control_masque_source_public6\"") != std::string::npos &&
                   script.find("\"$pair_control_masque_source_router\" bond0 \"$pair_control_masque_source_private6\"") == std::string::npos &&
                   script.find("pair_control_validate_masque_inside") != std::string::npos,
               "pair_masque_provider_admits_one_journaled_udp_128_tuple_and_source_pinned_machine_route");
  suite.expect(script.find("pair_control_masque_source_public6") != std::string::npos &&
                   script.find("masque-router-source-public-route") != std::string::npos &&
                   script.find("pair_control_masque_snat_present") != std::string::npos &&
                   script.find("masque-router-snat-intent") != std::string::npos &&
                   script.find("--to-source \"$pair_control_masque_destination_router\"") != std::string::npos,
               "pair_masque_provider_derives_unique_connector_public_identity_and_journals_exact_reverse_snat");
  suite.expect(cpp.find("validatePairControlMasqueTransit") != std::string::npos &&
                   cpp.find("activateValidatedPairControlMasqueTransit") != std::string::npos &&
                   cpp.find("loadCrossClusterMasqueGateway(intent.pairUUID, localMachineUUID") != std::string::npos &&
                   cpp.find("local.localRole != CrossClusterMasqueGatewayRole::connector") != std::string::npos &&
                   cpp.find("peer.localRole != CrossClusterMasqueGatewayRole::listener") != std::string::npos &&
                   cpp.find("mothershipClusterUsesVirtualDatacenter(*localCluster)") != std::string::npos &&
                   cpp.find("intent, connector.localMachineUUID, listener.localMachineUUID, activationFailure") != std::string::npos &&
                   cpp.find("action == \"masque\"_ctv") != std::string::npos,
               "pair_masque_owner_derives_tuple_from_reciprocal_authority_and_activates_vdc_carrier_inline");
}

int main()
{
  TestSuite suite;
  testPairOwnedLinkCleanupRace(suite);
  testPairControlServiceDescriptorStatusIsolation(suite);
  testPairControlFaultDirectionSelection(suite);
  testPairControlFaultEmitsOnlyFaultReceipt(suite);
  testPairControlNetemOwnershipAndCleanup(suite);
  testPairControlMasqueMachineRouteAbsent(suite);
  testPairControlAbsentRouterServiceRouteCleanup(suite);
  testPairControlSharedParentDeliveryRoutes(suite);
  testPairControlMasqueTransitContract(suite);
  testPairDrainObservationParser(suite);
  testPairGuestResetFenceParser(suite);
  testPairGuestResetAbsenceProofFailsClosed(suite);
  testPairGuestResetCompletionAndWorkspaceCleanupGuards(suite);
  testPairGuestResetMarkerAndWorkspaceFenceSubstitution(suite);
  testPairResetTombstoneCleanup(suite);
  return suite.failed ? 1 : 0;
}
