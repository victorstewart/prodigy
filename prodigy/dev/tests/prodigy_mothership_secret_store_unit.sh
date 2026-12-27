#!/usr/bin/env bash
# Mothership's 1Password copies, through the real CLI and a stand-in `op` that
# keeps a vault in a JSON file. Usage: <mothership binary>
set -u
mothership=$1
scratch=$(mktemp -d "${TMPDIR:-/tmp}/prodigy-secret-store.XXXXXX")
failures=0
at() { PRODIGY_MOTHERSHIP_TIDESDB_PATH=$scratch/$1 "$mothership" "${@:2}" 2>&1; }
trap 'at a stop >/dev/null; at b stop >/dev/null; at c stop >/dev/null; at d stop >/dev/null; rm -rf "$scratch"' EXIT
expect() { # name, text, pattern
  if [[ $2 == *"$3"* ]]; then echo "PASS: $1"; else echo "FAIL: $1"; printf '  wanted: %s\n  got: %s\n' "$3" "$2"; failures=$((failures + 1)); fi
}
mkdir -p "$scratch/bin" "$scratch/a" "$scratch/b"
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
mkdir -m 700 "$scratch/d"
expect "a_fleet_without_a_vault_still_works" "$(at d createFleet 3fff::/40)" "createFleet success=1"
expect "status_repeats_the_warning_without_a_vault" "$(at d fleetStatus)" "$warning"
status=$(at a fleetStatus)
expect "status_with_a_vault_works" "$status" "fleetStatus success=1"
if [[ $status == *"$warning"* ]]; then echo "FAIL: status_warned_with_a_vault"; failures=$((failures + 1)); fi

# Rehearse with an empty roster. Only read from the restored copy.
mkdir -m 700 "$scratch/c"
expect "rehearsal_uses_the_existing_vault" "$(at c configureSecretStore Prodigy)" "createdVault=0"
restored=$(at c restoreSecretStore)
expect "rehearsal_succeeds" "$restored" "restoreSecretStore success=1"
expect "rehearsal_restores_the_signing_key" "$restored" "item=fleet/"
expect "rehearsal_keeps_identity_and_generation" "$(at c fleetStatus)" "$status"
at c stop >/dev/null
rm -rf "$scratch/c"

# Now simulate a handover to a new Mothership that can make changes.
mkdir -p "$scratch/c"
at c configureSecretStore Prodigy >/dev/null
expect "another_mothership_restores_the_fleet" "$(at c restoreSecretStore)" "item=fleet/"
fleet() { at "$1" fleetStatus | grep -o "fleetUUID=[^ ]*"; }
expect "it_is_the_same_fleet" "$(fleet c)" "$(fleet a)"
expect "it_can_change_the_fleet" "$(at c setFleetSharedIPv4 198.51.100.0/24)" "success=1"
expect "the_first_mothership_takes_the_change" "$(at a restoreSecretStore; at a fleetStatus)" "198.51.100.0/24"
at b createFleet 2602:fac0::/40 >/dev/null
expect "a_different_fleet_is_not_replaced" "$(at b restoreSecretStore)" "already manages another fleet"
rm "$scratch/bin/op"
if ! command -v op >/dev/null; then
  expect "a_missing_cli_is_named" "$(at a syncSecretStore --replace credential/second)" "is not installed"
fi
echo "failures=$failures"
exit $((failures != 0))
