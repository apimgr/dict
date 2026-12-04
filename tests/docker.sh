#!/usr/bin/env bash
set -Eeuo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
project_org="$(sed -n 's/^project_org:[[:space:]]*//p' "$project_dir/IDEA.md" | head -n1 | tr -d '[:space:]')"
internal_name="$(sed -n 's/^internal_name:[[:space:]]*//p' "$project_dir/IDEA.md" | head -n1 | tr -d '[:space:]')"
if [[ -z "$project_org" || -z "$internal_name" ]]; then
  printf '%s\n' 'Could not resolve project_org/internal_name from IDEA.md.' >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is required for the integration test.' >&2
  exit 1
fi

project_tmp_dir="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$project_org/$internal_name}"
server_binary="$project_tmp_dir/go/bin/dict"
if [[ ! -x "$server_binary" ]]; then
  printf 'Missing executable %s. Run make build before the basic Docker test.\n' "$server_binary" >&2
  exit 1
fi

docker run --rm --network bridge \
  --mount "type=bind,src=$server_binary,dst=/usr/local/bin/dict,readonly" \
  alpine:latest sh -eu -c '
    apk add --no-cache curl netcat-openbsd >/dev/null
    /usr/local/bin/dict --address "[::]" --port 80 --dict-address "[::]" --dict-port 2628 &
    server_pid=$!
    trap "kill \"$server_pid\" 2>/dev/null || true; wait \"$server_pid\" 2>/dev/null || true" EXIT INT TERM

    ready=false
    for attempt in $(seq 1 30); do
      if curl --fail --silent http://127.0.0.1/server/healthz >/dev/null; then
        ready=true
        break
      fi
      sleep 1
    done
    if [ "$ready" != true ]; then
      printf "%s\n" "HTTP service did not become ready."
      exit 1
    fi

    curl --fail --silent http://127.0.0.1/ | grep -q "Offline dictionary"
    curl --fail --silent http://127.0.0.1/dictionaries | grep -q "eng-fra"
    curl --fail --silent "http://127.0.0.1/api/v1/dictionaries?language=en" | grep -q "eng-fra"
    curl --fail --silent --get --data-urlencode "database=eng-fra" --data-urlencode "term=to" \
      http://127.0.0.1/api/v1/definitions | grep -q "headword"
    archive_type=$(curl --fail --silent --output /dev/null --write-out "%{content_type}" \
      http://127.0.0.1/api/v1/sources/freedict-eng-fra-0.1.6/archive)
    case "$archive_type" in application/x-xz*) ;; *) printf "Unexpected archive content type: %s\n" "$archive_type"; exit 1 ;; esac

    protocol=$(printf "SHOW DB\r\nQUIT\r\n" | nc -w 5 127.0.0.1 2628)
    printf "%s\n" "$protocol" | grep -q "^220 dict "
    printf "%s\n" "$protocol" | grep -q "^110 "
    printf "%s\n" "$protocol" | grep -q "^221 "
    /usr/local/bin/dict --port 80 --dict-port 2628 --status
    printf "%s\n" "Docker HTTP/API/DICT integration checks passed."
  '
