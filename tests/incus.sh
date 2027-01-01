#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612271200-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  tests/incus.sh
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Sunday, December 27, 2026 12:00 EST
# @@File             :  incus.sh
# @@Description      :  Test service lifecycle on Debian systemd and Alpine OpenRC containers.
# @@Changelog        :  Added full-app init-system coverage.
# @@TODO             :  None
# @@Other            :  Standalone full-app test; never invoked by make test.
# @@Resource         :  Docker, Incus, outbound network for Tor and I2P bootstrap.
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -

set -Eeuo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
if ! command -v incus >/dev/null 2>&1; then
  printf '%s\n' 'Incus is required for the full-app systemd/OpenRC test.' >&2
  exit 69
fi
if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is required to build the test binaries.' >&2
  exit 69
fi

mode="${1:-all}"
case "$mode" in
  systemd | openrc) modes=("$mode") ;;
  all) modes=(systemd openrc) ;;
  *)
    printf 'Usage: %s [systemd|openrc|all]\n' "${0##*/}" >&2
    exit 2
    ;;
esac

project_name=dict
project_org=apimgr
internal_name="${INTERNAL_NAME:-dict}"
internal_org="${INTERNAL_ORG:-apimgr}"
if [[ ! "$internal_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ || ! "$internal_org" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  printf '%s\n' 'Internal project identity contains unsupported characters.' >&2
  exit 2
fi
project_tmp_dir="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$project_org/$internal_name}"
if [[ "$(realpath -m -- "$project_tmp_dir")" == "$project_dir"* ]]; then
  printf 'Project temp path must be outside the checkout: %s\n' "$project_tmp_dir" >&2
  exit 1
fi
bin_dir="${BINDIR:-$project_tmp_dir/go/bin}"
go_cache="${GO_CACHE:-$project_tmp_dir/go/mod}"
go_build="${GO_BUILD:-$project_tmp_dir/go/build}"
mkdir -p "$bin_dir" "$go_cache" "$go_build"

build_name="${project_name}-$(od -N4 -An -tx1 /dev/urandom | tr -d ' \n')"
# shellcheck disable=SC2016
timeout -k 30 3600 docker run --rm --no-healthcheck --name "$build_name" \
  --memory=4g --cpus=2 --cpu-shares=256 \
  --mount "type=bind,src=$project_dir,dst=/app" \
  --mount "type=bind,src=$bin_dir,dst=/project-tmp/go/bin" \
  --mount "type=bind,src=$go_cache,dst=/usr/local/share/go/pkg/mod" \
  --mount "type=bind,src=$go_build,dst=/usr/local/share/go/cache" \
  --workdir /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e INTERNAL_NAME="$internal_name" -e INTERNAL_ORG="$internal_org" \
  casjaysdev/go:latest sh -ec \
  'go build -buildvcs=false -gcflags "all=-N -l" -ldflags "-X main.InternalName=$INTERNAL_NAME -X main.InternalOrg=$INTERNAL_ORG" -o /project-tmp/go/bin/dict ./src && go build -buildvcs=false -gcflags "all=-N -l" -o /project-tmp/go/bin/dict-cli ./src/client'

container_name=''
current_init=''
operation_timeout="${INCUS_OP_TIMEOUT:-60}"
install_timeout="${INCUS_INSTALL_TIMEOUT:-900}"
run_timeout="${INCUS_RUN_TIMEOUT:-3600}"
incus_call() {
  local limit="$1"
  shift
  timeout -k 30 "$limit" incus "$@"
}
cleanup() {
  local status=$?
  if [[ -n "$container_name" ]]; then
    if ((status != 0)); then
      local diagnostics_dir="$project_tmp_dir/runs/incus-$container_name"
      mkdir -p -- "$diagnostics_dir"
      chmod 0700 -- "$diagnostics_dir"
      if [[ "$current_init" == systemd ]]; then
        incus_call 60 exec "$container_name" -- sh -c \
          'systemctl status dict.service --no-pager; journalctl -u dict.service -n 150 --no-pager' \
          >"$diagnostics_dir/service-diagnostics.log" 2>&1 || true
      else
        incus_call 60 exec "$container_name" -- sh -c \
          'rc-service dict status; tail -n 150 /var/log/messages 2>/dev/null || true' \
          >"$diagnostics_dir/service-diagnostics.log" 2>&1 || true
      fi
      printf 'Saved service failure diagnostics to %s\n' "$diagnostics_dir/service-diagnostics.log" >&2
    fi
    incus_call 120 delete "$container_name" --force || status=$?
  fi
  return "$status"
}
trap cleanup EXIT INT TERM

remote_test() {
  local init_mode="$1"
  incus_call "$run_timeout" exec "$container_name" -- env \
    INIT_MODE="$init_mode" REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
    INTERNAL_ORG="$internal_org" INTERNAL_NAME="$internal_name" \
    TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s <<'REMOTE'
set -Eeuo pipefail
failures=0
fail() { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }
pass() { printf 'PASS: %s\n' "$*"; }
check() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else fail "$label"; fi; }
wait_for() { local limit="$1"; shift; local n; for ((n = 0; n < limit; n++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

config_file=/etc/apimgr/dict/server.yml
port() {
  awk '/^server:/ {inside=1; next} /^[^[:space:]#]/ {inside=0} inside && /^[[:space:]]+port:/ {value=$2; gsub(/[^0-9,]/, "", value); sub(/,.*/, "", value); print value; exit}' "$config_file"
}
health() { curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$base/api/v1/server/healthz"; }
healthy() { health | jq -e '.status' >/dev/null; }
service_pid() {
  if [ "$INIT_MODE" = systemd ]; then systemctl show -p MainPID --value dict; else cat /var/run/apimgr-dict.pid; fi
}
service_active() {
  if [ "$INIT_MODE" = systemd ]; then systemctl is-active --quiet dict; else rc-service dict status 2>&1 | grep -q started; fi
}
service_enabled() {
  if [ "$INIT_MODE" = systemd ]; then systemctl is-enabled --quiet dict; else rc-update show default | grep -qw dict; fi
}
service_stopped() { ! service_active; }
service_runs_as_account() { [ "$(stat -c %U "/proc/$(service_pid)")" = dict ]; }

if [ "$INIT_MODE" = systemd ]; then
  check 'PID 1 is systemd' test "$(cat /proc/1/comm)" = systemd
else
  check 'OpenRC runtime is present' test -d /run/openrc
  check 'systemd is absent' test ! -d /run/systemd/system
fi

dict --version >/dev/null || fail 'server version command'
dict --help >/dev/null || fail 'server help command'
mkdir -p "/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
printf '%s\n' 'server:' '  operator_token: "adm_00000000000000000000000000000000"' \
  > "/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/secrets.yml"
chmod 0600 "/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/secrets.yml"
dict --service --install
if ! wait_for 60 test -f "$config_file"; then
  fail 'initial server configuration appears after service installation'
  if [ "$INIT_MODE" = systemd ]; then
    systemctl show -p ActiveState -p SubState -p Result -p ExecMainCode -p ExecMainStatus dict >&2
    journalctl -u dict --no-pager -o cat -n 30 2>/dev/null \
      | sed -E 's/(token[^:=]*[=:][[:space:]]*)[^[:space:]\"]+/\1xxxxx/Ig; s/adm_[[:alnum:]_-]+/xxxxx/g; s/(password[=:][[:space:]]*)[^[:space:]\"]+/\1xxxxx/Ig' >&2 || true
  else
    rc-service dict status >&2 || true
  fi
  exit 1
fi
base="http://127.0.0.1:$(port)"
if [ "$INIT_MODE" = systemd ]; then unit=/etc/systemd/system/dict.service; else unit=/etc/init.d/dict; fi
check 'service file installed' test -f "$unit"
if [ "$INIT_MODE" = openrc ]; then
  check 'OpenRC script header' sh -c "head -1 '$unit' | grep -q '^#!/sbin/openrc-run'"
  check 'OpenRC script executable' test -x "$unit"
fi
check 'service enabled after install' service_enabled
check 'service active after install' wait_for 60 service_active
check 'health answers after install' wait_for 60 healthy
check 'service account exists' getent passwd dict
check 'server runs as service account' wait_for 60 service_runs_as_account
old_pid="$(service_pid)"
dict --service restart
check 'service active after restart' wait_for 60 service_active
check 'restart replaces process' test "$(service_pid)" != "$old_pid"
dict --service stop
check 'service stopped' wait_for 30 service_stopped
check 'health is down while stopped' sh -c "! curl -q -LSsf --max-time 2 '$base/api/v1/server/healthz' >/dev/null"
dict --service start
check 'service active after start' wait_for 60 service_active
check 'health answers after start' wait_for 60 healthy

operator_token='adm_00000000000000000000000000000000'
operator_status() {
  authorization=$1
  if [ -n "$authorization" ]; then
    curl -q --silent --max-time 10 --output /dev/null --write-out '%{http_code}' \
      -H "Authorization: Bearer $authorization" "$base/server/tor/status"
  else
    curl -q --silent --max-time 10 --output /dev/null --write-out '%{http_code}' "$base/server/tor/status"
  fi
}
missing_status="$(operator_status '')"
invalid_status="$(operator_status 'invalid-dict-operator-token')"
valid_status="$(operator_status "$operator_token")"
check 'missing operator token concealed' test "$missing_status" = 404
check 'invalid operator token concealed' test "$invalid_status" = 404
check 'valid operator token accepted' test "$valid_status" = 200

for path in / /search?q=to\&database=eng-fra /dictionaries /server/about /server/help /server/privacy /server/terms /server/contact /server/security /server/docs/swagger /server/docs/graphql; do
  check "GET $path" curl -q -LSsf --max-time 10 "$base$path"
done
for path in /api/v1/homepage /api/v1/dictionaries /api/v1/definitions?term=to\&database=eng-fra /api/v1/matches?term=to\&database=eng-fra /api/v1/entries?database=eng-fra\&headword=hello /api/v1/server/about /api/v1/server/help /api/v1/server/privacy /api/v1/server/terms; do
  check "GET $path" curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$base$path"
done
check 'health text representation' curl -q -LSsf --max-time 10 -H 'Accept: text/plain' "$base/api/v1/server/healthz"
check 'health JSON representation' curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$base/server/healthz"
check 'health .txt representation' curl -q -LSsf --max-time 10 "$base/api/v1/server/healthz.txt"
check 'server binary rename' sh -c 'cp /usr/local/bin/dict /tmp/renamed-server && chmod +x /tmp/renamed-server && /tmp/renamed-server --help 2>&1 | grep -q renamed-server'
dict-cli --version >/dev/null || fail 'client version command'
dict-cli --help >/dev/null || fail 'client help command'
check 'client dictionary request' dict-cli --server "$base" dictionaries
check 'client definition request' dict-cli --server "$base" --database eng-fra define to

mkdir -p /etc/apimgr/dict/server.d
cat > /etc/apimgr/dict/server.d/40-overlay-exposure.yml <<'YAML'
tor:
  publish_address: true
i2p:
  publish_address: true
YAML
chown dict:dict /etc/apimgr/dict/server.d /etc/apimgr/dict/server.d/40-overlay-exposure.yml
chmod 0700 /etc/apimgr/dict/server.d
chmod 0600 /etc/apimgr/dict/server.d/40-overlay-exposure.yml
dict --service restart
check 'health answers after overlay configuration' wait_for 60 healthy
check 'Tor executable installed' command -v tor
check 'I2P executable installed' command -v i2pd
overlay() { health | jq -r ".features.$1.$2"; }
overlay_has_status() { [ "$(overlay "$1" status)" = "$2" ]; }
overlay_is_enabled() { [ "$(overlay "$1" enabled)" = "$2" ]; }
check 'Tor enabled' test "$(overlay tor enabled)" = true
for ((n = 0; n < ${TOR_WAIT:-300}; n++)); do [ "$(overlay tor status)" = healthy ] && break; sleep 1; done
if [ "$(overlay tor status)" = healthy ]; then
  [[ "$(overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]] || fail 'Tor v3 address'
  check 'Tor health check' test "$(health | jq -r '.checks.tor')" = ok
else
  [ "${REQUIRE_OVERLAY:-0}" != 1 ] || fail 'Tor bootstrap timed out'
fi
tor_bins=()
for tor_bin in /usr/bin/tor /usr/sbin/tor /usr/local/bin/tor /opt/homebrew/bin/tor; do
  if [ -x "$tor_bin" ]; then
    mv "$tor_bin" "${tor_bin}.hidden"
    tor_bins+=("$tor_bin")
  fi
done
dict --service restart
check 'Tor is disabled without its binary' wait_for 60 overlay_has_status tor disabled
check 'Tor status is disabled without its binary' overlay_has_status tor disabled
check 'Tor health check is omitted without its binary' test "$(health | jq '(.checks | has("tor"))')" = false
for tor_bin in "${tor_bins[@]}"; do mv "${tor_bin}.hidden" "$tor_bin"; done
dict --service restart
check 'Tor is enabled after restoring its binary' wait_for 60 overlay_is_enabled tor true

check 'I2P is disabled by default in a system container' test "$(overlay i2p enabled)" = false
printf 'i2p:\n  enabled: true\n' > /etc/apimgr/dict/server.d/50-i2p.yml
chown dict:dict /etc/apimgr/dict/server.d/50-i2p.yml
chmod 0600 /etc/apimgr/dict/server.d/50-i2p.yml
dict --service restart
check 'health answers after enabling I2P' wait_for 60 healthy
check 'I2P enabled' test "$(overlay i2p enabled)" = true
for ((n = 0; n < ${I2P_WAIT:-600}; n++)); do [ "$(overlay i2p status)" = healthy ] && break; sleep 1; done
if [ "$(overlay i2p status)" = healthy ]; then
  [[ "$(overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]] || fail 'I2P address'
  check 'I2P health check' test "$(health | jq -r '.checks.i2p')" = ok
  check 'I2P destination persisted' sh -c 'find /var/lib/apimgr/dict/i2p/site -type f -size +0 | grep -q .'
else
  [ "${REQUIRE_OVERLAY:-0}" != 1 ] || fail 'I2P bootstrap timed out'
fi
i2pd_bins=()
for i2pd_bin in /usr/bin/i2pd /usr/sbin/i2pd /usr/local/bin/i2pd; do
  if [ -x "$i2pd_bin" ]; then
    mv "$i2pd_bin" "${i2pd_bin}.hidden"
    i2pd_bins+=("$i2pd_bin")
  fi
done
dict --service restart
check 'I2P is disabled without a provider binary' wait_for 60 overlay_has_status i2p disabled
check 'I2P status is disabled without a provider' overlay_has_status i2p disabled
check 'I2P provider is none without a binary' test "$(overlay i2p provider)" = none
check 'I2P health check is omitted without a provider binary' test "$(health | jq '(.checks | has("i2p"))')" = false
for i2pd_bin in "${i2pd_bins[@]}"; do mv "${i2pd_bin}.hidden" "$i2pd_bin"; done
rm /etc/apimgr/dict/server.d/50-i2p.yml
dict --service restart
check 'health answers after removing overlay configuration' wait_for 60 healthy
if health | grep -Eq '/(etc|var|home|config|data)/'; then fail 'health response exposes a filesystem path'; fi
[ "$failures" -eq 0 ] || exit 1
REMOTE
}

for init in "${modes[@]}"; do
  current_init="$init"
  if [ "$init" = systemd ]; then
    image=images:debian/trixie
    package_install='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bash curl jq file tor i2pd'
    disable_services='systemctl disable --now tor.service tor@default.service i2pd.service 2>/dev/null || true'
  else
    image=images:alpine/3.25
    package_install='apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates'
    disable_services='rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd'
  fi
  suffix="$(od -N4 -An -tx1 /dev/urandom | tr -d ' \n')"
  container_name="${project_name}-${suffix}"
  printf 'Launching %s container %s from %s\n' "$init" "$container_name" "$image"
  incus_call 300 launch "$image" "$container_name" -c limits.cpu="${INCUS_CPUS:-2}" \
    -c limits.memory="${INCUS_MEM:-6GiB}" -c limits.cpu.priority="${INCUS_CPU_PRIORITY:-2}"
  booted=0
  for _ in $(seq 1 90); do
    if incus_call "$operation_timeout" exec "$container_name" -- true >/dev/null 2>&1; then
      booted=1
      break
    fi
    sleep 1
  done
  if [ "$booted" -ne 1 ]; then
    printf 'Container did not boot: %s\n' "$container_name" >&2
    exit 1
  fi
  if [ "$init" = systemd ]; then
    install_shell="bash"
  else
    install_shell="sh"
  fi
  # The package command is evaluated inside the guest shell.
  # shellcheck disable=SC2016
  incus_call "$install_timeout" exec "$container_name" -- "$install_shell" -c '
    package_command="$1"
    for attempt in 1 2 3; do
      if sh -c "$package_command"; then
        exit 0
      fi
      [ "$attempt" -lt 3 ] || break
      sleep 5
    done
    exit 1
  ' sh "$package_install"
  incus_call "$operation_timeout" exec "$container_name" -- sh -c "$disable_services" || true
  incus_call "$operation_timeout" file push "$bin_dir/dict" "$container_name/usr/local/bin/dict"
  incus_call "$operation_timeout" file push "$bin_dir/dict-cli" "$container_name/usr/local/bin/dict-cli"
  incus_call "$operation_timeout" exec "$container_name" -- chmod 0755 /usr/local/bin/dict /usr/local/bin/dict-cli
  remote_test "$init"
  incus_call 180 restart "$container_name"
  booted=0
  if [ "$init" = systemd ]; then
    manager_ready='systemctl show-environment >/dev/null 2>&1'
  else
    manager_ready='rc-status >/dev/null 2>&1'
  fi
  for _ in $(seq 1 90); do
    if incus_call "$operation_timeout" exec "$container_name" -- sh -c "$manager_ready" >/dev/null 2>&1; then
      booted=1
      break
    fi
    sleep 1
  done
  if [ "$booted" -ne 1 ]; then
    printf 'Container did not return after restart: %s\n' "$container_name" >&2
    exit 1
  fi
  printf 'Checking %s service persistence after container restart\n' "$init"
  incus_call "$run_timeout" exec "$container_name" -- env INIT_MODE="$init" bash -s <<'REMOTE_AFTER'
set -Eeuo pipefail
if [ "$INIT_MODE" = systemd ]; then
  for _ in $(seq 1 60); do
    systemctl show-environment >/dev/null 2>&1 && break
    sleep 1
  done
  systemctl show-environment >/dev/null 2>&1
  printf 'PASS: systemd manager is responsive after reboot\n'
  for _ in $(seq 1 60); do
    systemctl is-enabled --quiet dict && systemctl is-active --quiet dict && break
    sleep 1
  done
  if ! systemctl is-enabled --quiet dict; then
    printf 'FAIL: service is not enabled after reboot\n' >&2
    systemctl show -p UnitFileState dict >&2
    exit 1
  fi
  if ! systemctl is-active --quiet dict; then
    printf 'FAIL: service is not active after reboot\n' >&2
    systemctl show -p ActiveState -p SubState -p Result -p ExecMainCode -p ExecMainStatus dict >&2
    exit 1
  fi
else
  for _ in $(seq 1 60); do
    rc-update show default | grep -qw dict && rc-service dict status 2>&1 | grep -q started && break
    sleep 1
  done
  rc-update show default | grep -qw dict
  rc-service dict status 2>&1 | grep -q started
fi
printf 'PASS: service is enabled and active after reboot\n'
port="$(awk '/^server:/ {inside=1; next} /^[^[:space:]#]/ {inside=0} inside && /^[[:space:]]+port:/ {value=$2; gsub(/[^0-9,]/, "", value); sub(/,.*/, "", value); print value; exit}' /etc/apimgr/dict/server.yml)"
for _ in $(seq 1 60); do
  curl -q -LSsf --max-time 10 -H 'Accept: application/json' "http://127.0.0.1:$port/api/v1/server/healthz" >/dev/null && break
  sleep 1
done
curl -q -LSsf --max-time 10 -H 'Accept: application/json' "http://127.0.0.1:$port/api/v1/server/healthz" >/dev/null
printf 'PASS: health answers after reboot\n'
dict --service --disable
printf 'PASS: service disable command completed\n'
if [ "$INIT_MODE" = systemd ]; then ! systemctl is-enabled --quiet dict; ! systemctl is-active --quiet dict; else ! rc-update show default | grep -qw dict; ! rc-service dict status 2>&1 | grep -q started; fi
test -f /etc/systemd/system/dict.service || test -f /etc/init.d/dict
printf 'PASS: service is disabled and its definition remains\n'
dict --service --install
printf 'PASS: service reinstall command completed\n'
printf 'y\n' | dict --service --uninstall
printf 'PASS: service uninstall command completed\n'
test ! -e /etc/systemd/system/dict.service
test ! -e /etc/init.d/dict
test ! -d /var/lib/apimgr/dict
printf 'PASS: uninstall removed the service and its data\n'
REMOTE_AFTER
  incus_call 120 delete "$container_name" --force
  container_name=''
done

printf 'Incus full-app tests passed: %s\n' "${modes[*]}"
