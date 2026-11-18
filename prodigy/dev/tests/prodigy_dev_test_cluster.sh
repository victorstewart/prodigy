#!/usr/bin/env bash
set -Eeuo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../../.." && pwd)"
harness="${script_dir}/prodigy_dev_netns_harness.sh"

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

usage()
{
   echo "usage: $0 /path/to/prodigy [Mothership test-cluster options]" >&2
   echo "       $0 --hold-apple-route" >&2
   echo "       $0 --evaluation-session /path/to/bundle" >&2
   echo "       $0 --evaluation-command /path/to/bundle status|update" >&2
   echo "       $0 --check-boundary (inside the Linux guest)" >&2
   exit 2
}

launcher_mode=test-cluster
evaluation_bundle=
evaluation_action=start
if [[ "${1:-}" == --check-boundary ]]; then
   [[ $# -eq 1 && "$(uname -s)" == Linux ]] || fail "--check-boundary requires the approved Linux guest"
   launcher_mode=check-boundary
elif [[ "${1:-}" == --evaluation-session || "${1:-}" == --evaluation-command ]]
then
   launcher_mode="${1#--}"
   evaluation_bundle="${2:-}"
   [[ -d "${evaluation_bundle}" ]] || usage
   evaluation_bundle="$(cd "${evaluation_bundle}" && pwd -P)"
   shift 2
   if [[ "${launcher_mode}" == evaluation-command ]]; then
      evaluation_action="${1:-}"
      [[ "${evaluation_action}" == status || "${evaluation_action}" == update ]] || usage
      shift
   fi
   [[ $# -eq 0 ]] || usage
elif [[ "${1:-}" == --hold-apple-route ]]
then
   launcher_mode=apple-route-owner
   shift
   [[ $# -eq 0 ]] || usage
else
   [[ $# -gt 0 ]] || usage
fi

case "$(uname -s)" in
   Darwin)
      for command in container jq netstat
      do
         command -v "${command}" >/dev/null || fail "required command is unavailable: ${command}"
      done
      container system status | grep -Eq '^status[[:space:]]+running$' || fail "Apple Containers is not running"

      launcher="${APPLE_LINUX_DEV_LAUNCHER:-${HOME}/apple-linux-dev/bin/dev-container}"
      instance="${PRODIGY_APPLE_CONTAINER_INSTANCE:-${HOME}/Library/Application Support/apple-linux-dev/instances/nametag-prodigy.json}"
      [[ -x "${launcher}" ]] || fail "Apple Linux Dev launcher is unavailable: ${launcher}"
      [[ -f "${instance}" ]] || fail "Apple Linux Dev instance is unavailable: ${instance}"
      [[ "$(jq -er '.labels["dev.prodigy.bpf-authorized"]' "${instance}")" == guest-only &&
         "$(jq -er '.environment.PRODIGY_DEV_ALLOW_BPF_ATTACH' "${instance}")" == 1 &&
         "$(jq -er '.environment.PRODIGY_BPF_AUTHORIZATION' "${instance}")" == guest-only ]] ||
         fail "selected Apple Container instance does not carry standing guest-only BPF authorization"

      container_name="$(jq -er .name "${instance}")"
      evaluation_host_lock=
      if [[ "${launcher_mode}" == evaluation-session ]]; then
         evaluation_host_lock="${TMPDIR:-/tmp}/prodigy-evaluation-${UID}-${container_name}.lock"
         mkdir "${evaluation_host_lock}" 2>/dev/null || fail "another evaluation owns ${container_name}; stop its foreground terminal first (lock: ${evaluation_host_lock})"
         printf '%s\n' "$$" > "${evaluation_host_lock}/pid"
         trap 'rm -f "${evaluation_host_lock}/pid"; rmdir "${evaluation_host_lock}"' EXIT
      fi
      if [[ "${launcher_mode}" == evaluation-command ]]; then
         "${launcher}" verify "${instance}"
      else
         "${launcher}" ensure "${instance}"
      fi
      container_name="$(jq -er .name "${instance}")"

      apple_route_owned=0
      guest_evaluation_bundle=
      cleanup_apple_container()
      {
         status=$?
         trap - EXIT HUP INT TERM
         if [[ "${launcher_mode}" == evaluation-session && -n "${guest_evaluation_bundle}" ]]; then
            container exec --user 0 "${container_name}" python3 \
               "${guest_evaluation_bundle}/tools/evaluation/session.py" "${guest_evaluation_bundle}" stop || status=1
         fi
         if [[ "${apple_route_owned}" == 1 ]] &&
            ! /usr/bin/sudo /sbin/route -n delete -net "${apple_route_prefix}" "${apple_guest_ipv4}" >/dev/null
         then
            [[ "${status}" -ne 0 ]] || status=1
         fi
         if ! "${launcher}" stop "${instance}"
         then
            [[ "${status}" -ne 0 ]] || status=1
         fi
         if [[ -n "${evaluation_host_lock}" ]]; then
            rm -f "${evaluation_host_lock}/pid"
            rmdir "${evaluation_host_lock}" || status=1
         fi
         exit "${status}"
      }
      if [[ "${launcher_mode}" != evaluation-command ]]; then
         trap cleanup_apple_container EXIT
         trap 'exit 129' HUP
         trap 'exit 130' INT
         trap 'exit 143' TERM
      fi

      inspection="$(container inspect "${container_name}")"
      [[ "$(jq -r '.[0].configuration.platform.os' <<< "${inspection}")" == linux ]] || fail "selected Apple Container is not Linux"
      jq -e '.[0].configuration.capAdd | index("ALL") != null' <<< "${inspection}" >/dev/null ||
         fail "selected Apple Container lacks the capabilities required by the virtual-datacenter provider"
      apple_guest_ipv4="$(jq -er '
         [.[0].status.networks[] | select(.network == "default") | .ipv4Address | split("/")[0]]
         | unique
         | if length == 1 then .[0] else empty end
      ' <<< "${inspection}")" || fail "selected Apple Container has no unique default-network IPv4 address"
      apple_route_mtu="$(jq -er '
         [.[0].status.networks[] | select(.network == "default") | .mtu]
         | unique
         | if length == 1 and (.[0] | type) == "number" and (.[0] | floor) == .[0] and .[0] >= 576
           then ([.[0], 1500] | min) else empty end
      ' <<< "${inspection}")" || fail "selected Apple Container has no valid default-network MTU"
      apple_route_destination=198.18.0.0
      apple_route_mask=255.255.0.0
      apple_route_prefix=198.18.0.0/16
      apple_route_probe=198.18.0.1
      apple_route_owned=0

      verify_no_more_specific_apple_routes()
      {
         local conflicts
         conflicts="$(/usr/sbin/netstat -rn -f inet | awk '
            function prefix_length(destination, slash, parts) {
               slash = index(destination, "/")
               if (slash != 0)
                  return substr(destination, slash + 1) + 0
               return split(destination, parts, ".") * 8
            }
            $1 ~ /^198[.]18([.]|\/)/ && prefix_length($1) > 16 {
               print $1 " via " $2
            }
         ')"
         [[ -z "${conflicts}" ]] ||
            fail "${apple_route_prefix} contains conflicting more-specific routes: ${conflicts//$'\n'/, }"
      }

      translate_path()
      {
         jq -er --arg path "$1" '
            [.[0].configuration.mounts[]
               | select(.source as $source | $path == $source or ($path | startswith($source + "/")))]
            | sort_by(.source | length)
            | last as $mount
            | if $mount == null then empty else $mount.destination + $path[($mount.source | length):] end
         ' <<< "${inspection}"
      }

      if [[ "${launcher_mode}" == evaluation-* ]]; then
         guest_evaluation_bundle="$(translate_path "${evaluation_bundle}")" || fail "evaluation bundle is not mounted in ${container_name}"
         if [[ "${launcher_mode}" == evaluation-command ]]; then
            exec container exec --user 0 "${container_name}" python3 \
               "${guest_evaluation_bundle}/tools/evaluation/session.py" "${guest_evaluation_bundle}" "${evaluation_action}"
         fi
      fi

      route_metric_mtu()
      {
         awk '$1 == "recvpipe" {
            for (column = 1; column <= NF; column += 1)
               if ($column == "mtu" && getline > 0) {
                  print $column
                  exit
               }
         }'
      }

      command=()
      if [[ "${launcher_mode}" == evaluation-session ]]; then
         command=(container exec --user 0
            --env "PRODIGY_DEV_TEST_BOUNDARY=apple-container"
            --env "PRODIGY_DEV_APPLE_CONTAINER_ID=${container_name}"
            --env "PRODIGY_DEV_ALLOW_BPF_ATTACH=1"
            --env "PRODIGY_BPF_AUTHORIZATION=guest-only"
            "${container_name}" bash "${guest_evaluation_bundle}/prodigy/dev/tests/prodigy_dev_test_cluster.sh"
            --evaluation-session "${guest_evaluation_bundle}")
      fi
      if [[ "${launcher_mode}" == test-cluster ]]
      then
         guest_repo="$(translate_path "${repo_root}")" || fail "Prodigy repository is not mounted in ${container_name}"
         guest_harness="$(translate_path "${harness}")" || fail "test harness is not mounted in ${container_name}"
         prodigy_path="$1"
         shift
         if [[ "${prodigy_path}" != /* ]]
         then
            prodigy_path="$(cd "$(dirname "${prodigy_path}")" && pwd)/$(basename "${prodigy_path}")"
         fi
         guest_prodigy="$(translate_path "${prodigy_path}")" || fail "Prodigy binary is not mounted in ${container_name}"

         translated=()
         guest_only_upgrade=0
         for argument in "$@"
         do
            [[ "${argument}" != --adjacent-clean=1 ]] || guest_only_upgrade=1
            if [[ "${argument}" == --*=/* ]]
            then
               option="${argument%%=*}"
               value="${argument#*=}"
               mapped="$(translate_path "${value}")" || mapped=
               [[ -z "${mapped}" ]] || argument="${option}=${mapped}"
            fi
            translated+=("${argument}")
         done

         # Hold the configured launcher's lifecycle lease for the whole test,
         # so another build or cleanup cannot stop its guest mid-scenario.
         command=("${launcher}" exec "${instance}" -- env -C "${guest_repo}")
         while IFS='=' read -r name _
         do
            case "${name}" in
               PRODIGY_DEV_TEST_BOUNDARY|PRODIGY_DEV_APPLE_CONTAINER_ID|PRODIGY_DEV_ALLOW_BPF_ATTACH|PRODIGY_BPF_AUTHORIZATION) ;;
               PRODIGY_*) command+=("${name}=${!name}") ;;
            esac
         done < <(env)
         command+=(
            "PRODIGY_DEV_TEST_BOUNDARY=apple-container"
            "PRODIGY_DEV_APPLE_CONTAINER_ID=${container_name}"
            "PRODIGY_DEV_ALLOW_BPF_ATTACH=1"
            "PRODIGY_BPF_AUTHORIZATION=guest-only"
            "${guest_harness}"
            "${guest_prodigy}"
         )
         [[ "${#translated[@]}" -eq 0 ]] || command+=("${translated[@]}")
         # All clean-upgrade observations come from Mothership in this guest.
         # No Mac client needs a route to the disposable machine network.
         if [[ "${guest_only_upgrade}" == 1 ]]; then
            "${command[@]}"
            exit 0
         fi
      fi
      # Darwin alone owns the temporary route into the Apple guest; Linux and production paths never touch the macOS route table.
      verify_no_more_specific_apple_routes
      route_state="$(/sbin/route -n get "${apple_route_probe}" 2>/dev/null || true)"
      route_destination="$(awk '$1 == "destination:" { print $2; exit }' <<< "${route_state}")"
      route_mask="$(awk '$1 == "mask:" { print $2; exit }' <<< "${route_state}")"
      route_gateway="$(awk '$1 == "gateway:" { print $2; exit }' <<< "${route_state}")"
      route_mtu="$(route_metric_mtu <<< "${route_state}")"
      if [[ "${route_destination}" == "${apple_route_destination}" && "${route_mask}" == "${apple_route_mask}" ]]
      then
         [[ "${route_gateway}" == "${apple_guest_ipv4}" ]] ||
            fail "${apple_route_prefix} already uses a different gateway: ${route_gateway:-unknown}"
         [[ "${route_mtu}" == "${apple_route_mtu}" ]] ||
            fail "${apple_route_prefix} already uses a different MTU: ${route_mtu:-unknown}"
      else
         [[ -z "${route_destination}" || "${route_destination}" == default ]] ||
            fail "${apple_route_probe} already uses a non-default route through ${route_gateway:-an unknown gateway}"
         /usr/bin/sudo /sbin/route -n add -net "${apple_route_prefix}" "${apple_guest_ipv4}" -mtu "${apple_route_mtu}"
         apple_route_owned=1
         route_state="$(/sbin/route -n get "${apple_route_probe}")"
         route_destination="$(awk '$1 == "destination:" { print $2; exit }' <<< "${route_state}")"
         route_mask="$(awk '$1 == "mask:" { print $2; exit }' <<< "${route_state}")"
         route_gateway="$(awk '$1 == "gateway:" { print $2; exit }' <<< "${route_state}")"
         route_mtu="$(route_metric_mtu <<< "${route_state}")"
         [[ "${route_destination}" == "${apple_route_destination}" &&
            "${route_mask}" == "${apple_route_mask}" &&
            "${route_gateway}" == "${apple_guest_ipv4}" &&
            "${route_mtu}" == "${apple_route_mtu}" ]] || fail "failed to verify the Apple Container host route"
      fi
      verify_no_more_specific_apple_routes
      if [[ "${launcher_mode}" == apple-route-owner ]]
      then
         echo "APPLE_ROUTE_OWNER: guest=${container_name} gateway=${apple_guest_ipv4} prefix=${apple_route_prefix} mtu=${apple_route_mtu}"
         while true
         do
            sleep 1
         done
      fi
      "${command[@]}"
      ;;
   Linux)
      [[ "${launcher_mode}" != apple-route-owner ]] || fail "--hold-apple-route requires macOS"
      boundary="${PRODIGY_DEV_TEST_BOUNDARY:-}"
      if [[ "${boundary}" == apple-container ]]
      then
         [[ -n "${PRODIGY_DEV_APPLE_CONTAINER_ID:-}" ]] || fail "Apple Container boundary identity is missing"
         command -v systemd-detect-virt >/dev/null &&
            [[ "$(systemd-detect-virt --container 2>/dev/null || true)" != none ]] ||
            fail "Apple Container boundary was declared outside a Linux container"
      else
         marker="${PRODIGY_DEV_DISPOSABLE_LINUX_MARKER:-/run/prodigy-disposable-linux}"
         [[ -f "${marker}" && "$(cat "${marker}")" == prodigy-disposable-linux-v1 ]] ||
            fail "privileged test clusters require a disposable KVM guest or sacrificial-host marker: ${marker}"
         [[ "$(stat -c %u "${marker}")" == 0 ]] || fail "disposable Linux marker must be root-owned"
         mode="$(stat -c %a "${marker}")"
         (( (8#${mode} & 022) == 0 )) || fail "disposable Linux marker must not be group/other-writable"
      fi

      kernel_major="$(uname -r | sed 's/[^0-9].*//')"
      [[ "${kernel_major}" =~ ^[0-9]+$ && "${kernel_major}" -ge 7 ]] || fail "Prodigy test clusters require Linux 7.0 or newer"
      if [[ "${launcher_mode}" == check-boundary ]]; then
         [[ "${EUID}" -eq 0 ]] || fail "building app artifacts requires root inside the approved Linux guest"
         exit 0
      fi
      if [[ "${launcher_mode}" == evaluation-* ]]; then
         exec python3 "${evaluation_bundle}/tools/evaluation/session.py" "${evaluation_bundle}" "${evaluation_action}"
      fi
      exec "${harness}" "$@"
      ;;
   *)
      fail "Prodigy test clusters require Linux, using Apple Containers when launched from macOS"
      ;;
esac
