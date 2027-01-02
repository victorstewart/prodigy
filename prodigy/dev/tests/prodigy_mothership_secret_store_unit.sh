#!/usr/bin/env bash
# Mothership's 1Password copies, through the real CLI and a stand-in `op` that
# keeps a vault in a JSON file.
# Usage: <mothership binary> <prodigy_mothership_vault_unit binary>
set -u
mothership=$1
vault_unit=$2
scratch=$(mktemp -d "${TMPDIR:-/tmp}/prodigy-secret-store.XXXXXX")
failures=0
at() { PRODIGY_MOTHERSHIP_TIDESDB_PATH=$scratch/$1 "$mothership" "${@:2}" 2>&1; }
at_new() { "$mothership" "$@" 2>&1; }
trap 'PRODIGY_MOTHERSHIP_TIDESDB_PATH=$scratch/b/first at_new stop >/dev/null; for machine in a b c d e f g; do at $machine stop >/dev/null; done; rm -rf "$scratch"' EXIT
expect() { # name, text, pattern
  if [[ $2 == *"$3"* ]]; then echo "PASS: $1"; else echo "FAIL: $1"; printf '  wanted: %s\n  got: %s\n' "$3" "$2"; failures=$((failures + 1)); fi
}
refuse() { # name, text, pattern that must not be there
  if [[ $2 != *"$3"* ]]; then echo "PASS: $1"; else echo "FAIL: $1"; printf '  unwanted: %s\n  got: %s\n' "$3" "$2"; failures=$((failures + 1)); fi
}
only() { PRODIGY_MOTHERSHIP_TIDESDB_PATH=$scratch/$1 "$mothership" "${@:2}" 2>/dev/null; } # what a script reads
mkdir -p "$scratch/bin" "$scratch/a" "$scratch/b" "$scratch/d"
export FAKE_OP_VAULT=$scratch/vault.json PATH=$scratch/bin:$PATH
cat > "$scratch/bin/op" <<'PY'
#!/usr/bin/env python3
import json, os, sys
path = os.environ["FAKE_OP_VAULT"]
if os.path.exists(path + ".locked"):
    sys.exit("[ERROR] account is locked")
state = json.load(open(path)) if os.path.exists(path) else {"vaults": [], "items": {}, "next": 1, "arguments": []}
state["arguments"].append(sys.argv[1:])
args = [a for i, a in enumerate(sys.argv[1:], 1) if not a.startswith("--") and not (sys.argv[i - 1] in ("--vault", "--tags", "--format", "--account"))]
def out(value): print(json.dumps(value))
def item(i): return state["items"].get(i) or sys.exit("[ERROR] no such item")
noun, verb, rest = args[0], args[1], args[2:]
if noun == "vault" and verb == "list": out(state["vaults"])
elif noun == "vault" and verb == "create":
    state["vaults"].append({"id": "v1", "name": rest[0]}); out(state["vaults"][-1])
elif verb == "list": out([{k: i[k] for k in ("id", "title", "version", "tags")} for i in state["items"].values()])
elif verb == "get": out(item(rest[0]))
elif verb == "delete": item(rest[0]); del state["items"][rest[0]]
else:
    new = json.load(sys.stdin)
    new["id"] = "i%d" % state["next"] if verb == "create" else item(rest[0])["id"]
    new["version"] = 1 if verb == "create" else item(rest[0])["version"] + 1
    state["next"] += 1
    state["items"][new["id"]] = new; out(new)
json.dump(state, open(path, "w"))
PY
chmod +x "$scratch/bin/op"
credential() { printf '{"name":"%s","provider":"vultr","mode":"staticMaterial","material":"%s"}' "$1" "$2"; }

expect "a_command_before_setup_leaves_1password_alone" "$(at a createProviderCredential "$(credential first SECRET-ONE)"; ls "$scratch")" "created=1"
[[ -e $FAKE_OP_VAULT ]] && { echo "FAIL: 1password_was_called_before_setup"; failures=$((failures + 1)); }
refuse "without_clusters_nothing_is_warned" "$(at a createProviderCredential "$(credential zero SECRET-ZERO)"; at a removeProviderCredential zero)" "No vault is linked"
expect "a_report_without_clusters_needs_no_vault" "$(only a printClusters)" "secretStore=notNeeded uncopied="
expect "setup_creates_the_vault_and_copies" "$(at a configureSecretStore Prodigy)" "item=credential/first created"
expect "setup_reports_the_vault" "$(at a configureSecretStore Prodigy)" "createdVault=0"
at a createProviderCredential "$(credential second 'SECRET \"TWO\"')" >/dev/null
expect "a_new_credential_is_copied_by_its_own_command" "$(cat "$FAKE_OP_VAULT")" "credential/second"
expect "nothing_changed_copies_nothing" "$(at a syncSecretStore)" "copied=0"
python3 - "$FAKE_OP_VAULT" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
ok = "SECRET" not in json.dumps(s["arguments"])
fields = {f["label"]: f["value"] for i in s["items"].values() if "credential/second" in i["tags"][1] for f in i["fields"]}
ok = ok and fields["material"] == 'SECRET "TWO"'
print("PASS: secrets_never_appear_in_arguments" if ok else "FAIL: secrets_never_appear_in_arguments")
sys.exit(not ok)
PY
failures=$((failures + $?))
expect "state_file_is_private_and_holds_no_secret" "$(ls -l "$scratch/a/secret_store.json"; grep -c SECRET "$scratch/a/secret_store.json")" "-rw-------"

at b configureSecretStore Prodigy >/dev/null
expect "another_mothership_restores" "$(at b restoreSecretStore)" "restoreSecretStore success=1 items=2"
expect "the_restored_credential_is_usable" "$(at b pullProviderCredential second)" "success=1"
expect "a_second_restore_changes_nothing" "$(at b restoreSecretStore)" "item=credential/first unchanged"

at b removeProviderCredential first >/dev/null
if grep -q credential/first <(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["items"])' "$FAKE_OP_VAULT"); then
  echo "FAIL: removal_deletes_the_item"; failures=$((failures + 1)); else echo "PASS: removal_deletes_the_item"; fi
expect "a_stale_mothership_does_not_recreate_it" "$(at a syncSecretStore --replace credential/none; at a syncSecretStore)" "success=1"

# Two Motherships disagree about one record.
at a removeProviderCredential first >/dev/null
at b createProviderCredential "$(credential shared FROM-B)" >/dev/null
expect "a_different_copy_is_a_conflict" "$(at a createProviderCredential "$(credential shared FROM-A)")" "stored by another Mothership"
expect "removal_reports_anothers_copy" "$(at a removeProviderCredential shared)" "another Mothership stored a different copy"
expect "removal_keeps_anothers_copy" "$(cat "$FAKE_OP_VAULT")" "FROM-B"
at a createProviderCredential "$(credential shared FROM-A)" >/dev/null
expect "restore_keeps_local_changes" "$(at a restoreSecretStore credential/shared)" "changes 1Password lacks"
expect "restore_replace_takes_the_stored_copy" "$(at a restoreSecretStore credential/shared --replace)" "credential/shared restored"
expect "sync_replace_stores_this_copy" "$(at a syncSecretStore --replace credential/shared)" "credential/shared updated"

# 1Password is locked: the command succeeds and the deletion is finished later.
touch "$FAKE_OP_VAULT.locked"
expect "a_locked_1password_only_warns" "$(at a removeProviderCredential shared)" "success=1 removed=1"
rm "$FAKE_OP_VAULT.locked"
expect "sync_finishes_the_deletion" "$(at a syncSecretStore)" "credential/shared deleted"

# Created again before its deletion is finished: one sync does both.
at a createProviderCredential "$(credential again BEFORE)" >/dev/null
touch "$FAKE_OP_VAULT.locked"
at a removeProviderCredential again >/dev/null
at a createProviderCredential "$(credential again AFTER)" >/dev/null
rm "$FAKE_OP_VAULT.locked"
expect "a_recreated_credential_is_stored_by_the_same_sync" "$(at a syncSecretStore)" "credential/again created"

# The fleet: losing the key that signs its changes would freeze it for good.
expect "a_new_fleet_is_copied_by_its_own_command" "$(at a createFleet 2602:fac0::/40; cat "$FAKE_OP_VAULT")" "Prodigy fleet"
warning="only this Mothership has the key that signs the fleet's changes"
mkdir -m 700 "$scratch/f" "$scratch/g"
expect "a_fleet_without_a_vault_still_works" "$(at f createFleet 3fff::/40)" "createFleet success=1"
expect "status_repeats_the_warning_without_a_vault" "$(at f fleetStatus)" "$warning"
status=$(at a fleetStatus)
expect "status_with_a_vault_works" "$status" "fleetStatus success=1"
refuse "status_with_a_vault_is_quiet" "$status" "$warning"

# Rehearse with an empty roster. Only read from the restored copy.
vault_items() { python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["items"], sort_keys=True))' < "$FAKE_OP_VAULT"; }
before=$(vault_items)
restored=$(at g attachSecretStore Prodigy)
expect "rehearsal_succeeds" "$restored" "attachSecretStore success=1"
expect "rehearsal_restores_the_signing_key" "$restored" "item=fleet/"
expect "rehearsal_keeps_identity_and_generation" "$(at g fleetStatus)" "$status"
at g stop >/dev/null
if [[ -n $before && $before == "$(vault_items)" ]]; then
    echo "PASS: rehearsal_leaves_the_vault_alone"
else
    echo "FAIL: rehearsal_leaves_the_vault_alone"
    failures=$((failures + 1))
fi

mkdir -p "$scratch/e"
at e configureSecretStore Prodigy >/dev/null
expect "another_mothership_restores_the_fleet" "$(at e restoreSecretStore)" "item=fleet/"
fleet() { at "$1" fleetStatus | grep -o "fleetUUID=[^ ]*"; }
expect "it_is_the_same_fleet" "$(fleet e)" "$(fleet a)"
expect "it_can_change_the_fleet" "$(at e setFleetSharedIPv4 198.51.100.0/24)" "success=1"
expect "the_first_mothership_takes_the_change" "$(at a restoreSecretStore; at a fleetStatus)" "198.51.100.0/24"
at b createFleet 2602:fac0::/40 >/dev/null
expect "a_different_fleet_is_not_replaced" "$(at b restoreSecretStore)" "already manages another fleet"

# A registry with every kind of record, and a machine that has only the vault.
# Mothership's own machine never joins a cluster.
own() { at a createCluster "{\"name\":\"own\",\"deploymentMode\":\"$1\"$2}"; }
expect "the_own_machine_is_refused" "$(own remote ',"includeLocalMachine":true')" "createCluster success=0 failure=includeLocalMachine is no longer accepted"
expect "without_machines_it_says_to_list_them" "$(own local "")" "list the cluster's machines in machines"
expect "the_own_address_is_refused" "$(own local ',"machines":[{"source":"adopted","backing":"owned","kind":"vm","lifetime":"owned","isBrain":true,"ssh":{"address":"localhost","port":22,"user":"root","privateKeyPath":"/nonexistent"}}]')" "localhost is the machine that runs Mothership"
at a stop >/dev/null
expect "the_first_cluster_warns" "$(PRODIGY_MOTHERSHIP_TIDESDB_PATH=$scratch/b/first at_new createCluster '{"name":"first","deploymentMode":"remote"}')" "warning: No vault is linked."

rm "$FAKE_OP_VAULT"
"$vault_unit" seed "$scratch/c" || { echo "FAIL: every_kind_of_record_is_seeded"; failures=$((failures + 1)); }
expect "a_change_without_a_vault_warns" "$(at c createACMEAccount '{"name":"other","accountEmail":"other@example.com","termsAgreed":true}')" "warning: No vault is linked."
expect "the_warning_says_what_to_do" "$(at c removeACMEAccount other)" 'mothership configureSecretStore <vault>` (1Password is the only one supported for now)'
expect "a_failing_change_warns_too" "$(at c removeCluster nobody)" "warning: No vault is linked."
refuse "a_read_does_not_warn" "$(at c pullProviderCredentials)" "warning:"
refuse "scripts_read_no_warning" "$(only c removeACMEAccount other; only c printClusters)" "warning:"
expect "a_report_warns" "$(at c printClusters)" "warning: No vault is linked."
expect "a_report_says_it_to_programs" "$(only c printClusters)" "secretStore=missing uncopied="
setup=$(at c configureSecretStore Prodigy)
expect "every_kind_of_record_is_copied" "$setup" "syncSecretStore success=1 records=12 copied=12"
expect "a_login_of_this_machine_is_named" "$setup" "Credential gcp-login only refers to this machine's gcloud login"
refuse "a_stored_key_is_not" "$setup" "Credential vultr-key"
expect "a_report_says_that_all_is_copied" "$(only c printClusters)" "secretStore=current uncopied="
expect "taking_over_creates_no_vault" "$(at d attachSecretStore Mistyped; grep -c Mistyped "$FAKE_OP_VAULT")" "1Password has no vault named Mistyped
0"
taken=$(at d attachSecretStore Prodigy)
expect "one_command_takes_everything" "$taken" "attachSecretStore success=1 vault=Prodigy items=12 clusters=3 reachable=0"
expect "each_cluster_is_tried" "$taken" "attachSecretStore cluster=remote clusterUUID=0x0a11 reachable=0 reason=cluster has no unixSocket controls"
expect "an_unfinished_removal_is_named" "$taken" "attachSecretStore cluster=leaving clusterUUID=0x0a13 reachable=0 reason=its removal was not finished"
expect "unfinished_work_is_named" "$taken" "attachSecretStore unfinished=recovery/0x0a11 startedOn=$(uname -n) startedAt=20"
expect "a_restored_login_is_named" "$taken" "Credential gcp-login only refers to"
at c stop >/dev/null; at d stop >/dev/null
"$vault_unit" compare "$scratch/c" "$scratch/d"
failures=$((failures + $?))

# Work that the first machine started. The fixture's removal cannot succeed,
# and fails before it reaches any machine or provider.
refusal=$(at d removeCluster leaving)
expect "a_restored_removal_waits_for_permission" "$refusal" "repeat the command with --resume-restored"
expect "the_refusal_names_the_machine_and_the_time" "$refusal" "$(uname -n) started an unfinished operation of this cluster (cluster/"
expect "other_commands_still_work" "$(at d pullProviderCredential vultr-key)" "success=1"
sleep 1
expect "permission_lets_the_removal_go_on" "$(at d removeCluster leaving --resume-restored)" "inconsistent provider or adoption state"
expect "permission_is_needed_once" "$(at d removeCluster leaving)" "inconsistent provider or adoption state"
expect "the_first_machine_learns_that_it_was_taken_over" "$(at c removeCluster leaving)" "the operation is now run by"
expect "no_other_command_takes_the_permission" "$(at d removeProviderCredential --resume-restored)" "name=--resume-restored"

# What could not be copied is named until it is.
touch "$FAKE_OP_VAULT.locked"
expect "an_uncopied_record_is_named" "$(at d createProviderCredential "$(credential late SECRET-LATE)")" "does not hold the current copy of credential/late (1Password"
expect "the_next_change_names_it_again" "$(at d removeProviderCredential nobody)" "credential/late"
expect "a_report_names_it" "$(only d printClusters)" "secretStore=behind uncopied=credential/late"
rm "$FAKE_OP_VAULT.locked"
at d syncSecretStore >/dev/null
expect "an_included_own_machine_is_warned_about" "$(at d printClusters)" "Cluster local includes the machine that ran Mothership"
expect "a_member_elsewhere_can_be_confirmed_gone" "$(at d confirmMachineGone local 0x0d20 --resume-restored)" "confirmMachineGone success=1"
refuse "a_sync_ends_it" "$(at d printClusters)" "credential/late"

rm "$scratch/bin/op"
if ! command -v op >/dev/null; then
  expect "a_missing_cli_is_named" "$(at a syncSecretStore --replace credential/second)" "is not installed"
fi
echo "failures=$failures"
exit $((failures != 0))
