#!/usr/bin/env sh
# shellcheck shell=sh
# shellcheck disable=SC2016,SC2329
set -e

project_dir="$(CDPATH='' cd -P "$(dirname -- "$0")/.." && pwd)"
project_name="$(sed -n 's/^project_name:[[:space:]]*//p' "$project_dir/IDEA.md" | head -n 1 | tr -d '[:space:]')"
if [ -z "$project_name" ]; then
  printf '%s\n' 'Could not resolve project_name from IDEA.md.' >&2
  exit 78
fi
if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  printf 'Usage: %s IMAGE\n' "${0##*/}" >&2
  exit 64
fi
if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is required for the image check.' >&2
  exit 69
fi

image="$1"
resource_suffix() { od -N4 -An -tx1 /dev/urandom | tr -d ' \n'; }
command_container="$project_name-$(resource_suffix)"
health_container="$project_name-$(resource_suffix)"
health_container_started=0
require_overlay=0
health_json=''
tor_status=''
network_available=0
container_state=''

case "${REQUIRE_OVERLAY:-}" in
  '' | 0 | no | false | disable | disabled | off | nope | nah | nay | negative | nein | non | niet | iie | lie | noway | none | deny | block | revoke | n | f | never | nix | nee | disagree | decline | forbid | exclude | inactive | cancel) ;;
  1 | yes | true | enable | enabled | on | yep | yup | yeah | affirmative | aye | si | oui | da | hai | totally | sure | ok | okay | accept | allow | grant | y | t | always | ja | agree | approve | permit | include | active | confirm) require_overlay=1 ;;
  *)
    printf '%s\n' 'REQUIRE_OVERLAY must be a recognized boolean value.' >&2
    exit 64
    ;;
esac

cleanup() {
  if [ "$health_container_started" -eq 1 ]; then
    docker rm -f "$health_container" >/dev/null 2>&1 || true
  fi
}
trap cleanup 0
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

printf 'Checking required commands in %s\n' "$image"
docker run --rm --no-healthcheck --name "$command_container" --entrypoint sh "$image" \
  -c 'for c in bash curl tor i2pd tini; do command -v "$c" >/dev/null || exit 1; done'

printf 'Starting %s for the health check\n' "$image"
docker run --detach --rm --name "$health_container" "$image" >/dev/null
health_container_started=1

if docker exec "$health_container" curl --fail --silent --max-time 10 --output /dev/null https://check.torproject.org >/dev/null 2>&1; then
  network_available=1
fi

elapsed=0
while [ "$elapsed" -le 180 ]; do
  container_state="$(docker inspect --format '{{.State.Status}}' "$health_container" 2>/dev/null)" || container_state=''
  if [ "$container_state" != running ]; then
    printf 'The image container stopped before serving health (state: %s).\n' "${container_state:-unknown}" >&2
    exit 1
  fi
  health_json="$(docker exec "$health_container" curl --fail --silent --max-time 3 \
    --header 'Accept: application/json' http://127.0.0.1/api/v1/server/healthz 2>/dev/null)" || health_json=''
  tor_status="$(printf '%s\n' "$health_json" | awk '
    { json = json $0 " " }
    END {
      position = match(json, /"features"[[:space:]]*:/)
      if (!position) exit
      json = substr(json, position)
      position = match(json, /"tor"[[:space:]]*:/)
      if (!position) exit
      json = substr(json, position)
      brace = index(json, "{")
      if (!brace) exit
      json = substr(json, brace + 1)
      ending = index(json, "}")
      if (!ending) exit
      tor = substr(json, 1, ending - 1)
      position = match(tor, /"status"[[:space:]]*:/)
      if (!position) exit
      status = substr(tor, position)
      sub(/^[^:]*:[[:space:]]*"/, "", status)
      sub(/".*$/, "", status)
      print status
    }
  ')"
  case "$tor_status" in
    healthy)
      printf '%s\n' 'PASS: Tor is healthy in the shipped image.'
      exit 0
      ;;
    starting | unavailable | '') ;;
    *)
      printf 'Unexpected Tor health status: %s\n' "$tor_status" >&2
      exit 1
      ;;
  esac
  if [ "$network_available" -eq 0 ] && [ -n "$tor_status" ]; then
    if [ "$require_overlay" -eq 1 ]; then
      printf '%s\n' 'Tor did not become healthy and REQUIRE_OVERLAY is enabled.' >&2
      exit 1
    fi
    printf '%s\n' 'SKIP: no outbound network' >&2
    exit 0
  fi
  if [ "$elapsed" -lt 180 ]; then
    sleep 2
  fi
  elapsed=$((elapsed + 2))
done

printf 'Tor did not become healthy within 180 seconds (last status: %s).\n' "${tor_status:-unavailable}" >&2
exit 1
