#!/usr/bin/env bash
set -euo pipefail

harness="${1:?harness path required}"
temporary="$(mktemp -d)"
trap 'rm -rf "${temporary}"' EXIT
for function in mothership_locked_retry cluster_report
do
   sed -n "/^${function}()/,/^}$/p" "${harness}" >>"${temporary}/functions.sh"
done
source "${temporary}/functions.sh"

cat >"${temporary}/mothership" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
root="${MOCK_ROOT:?}"
count="$(( $(cat "${root}/count") + 1 ))"
printf '%s\n' "${count}" >"${root}/count"
case "$(cat "${root}/mode")" in
   once)
      if (( count == 1 )); then
         echo 'unknown control target: tidesdb_open failed: locked (-12)' >&2
         exit 1
      fi
      echo "${1} success=1"
      ;;
   fatal)
      echo 'unrelated Mothership failure' >&2
      exit 1
      ;;
   always)
      echo 'tidesdb_open failed: locked (-12)' >&2
      exit 1
      ;;
esac
MOCK
chmod +x "${temporary}/mothership"
export MOCK_ROOT="${temporary}"
mothership_bin="${temporary}/mothership"
cluster_name=fixture-cluster
sleep() { :; }

printf 'once\n' >"${temporary}/mode"
printf '0\n' >"${temporary}/count"
cluster_report "${temporary}/result"
[[ "$(cat "${temporary}/count")" == 2 ]]
[[ "$(cat "${temporary}/result")" == 'clusterReport success=1' ]]

printf 'fatal\n' >"${temporary}/mode"
printf '0\n' >"${temporary}/count"
if cluster_report "${temporary}/result"; then exit 1; fi
[[ "$(cat "${temporary}/count")" == 1 ]]
[[ "$(cat "${temporary}/result")" == 'unrelated Mothership failure' ]]

printf 'always\n' >"${temporary}/mode"
printf '0\n' >"${temporary}/count"
if mothership_locked_retry "${temporary}/result" "${mothership_bin}" faultTestCluster fixture-cluster; then exit 1; fi
[[ "$(cat "${temporary}/count")" == 20 ]]
echo MOTHERSHIP_LOCK_RETRY_UNIT_PASS
