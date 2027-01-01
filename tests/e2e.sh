#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612290048-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  MIT
# @@ReadME           :  tests/e2e.sh
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Thursday, December 24, 2026 22:02 EST
# @@File             :  e2e.sh
# @@Description      :  Run the browser end-to-end test suite in Docker.
# @@Changelog        :  Added direct toolchain-container execution for CI sidecar browsers.
# @@TODO             :  None
# @@Other            :  Manual developer test runner.
# @@Resource         :  Docker and chromedp/headless-shell.
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2034,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612290048-git"
RUN_USER="${USER}"
SET_UID="${UID}"
SCRIPT_SRC_DIR="${BASH_SOURCE%/*}"

set -eo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
project_tmp_dir="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/apimgr/dict}"
go_mod_cache="$project_tmp_dir/go/mod"
go_build_cache="$project_tmp_dir/go/build"
artifact_host_dir="${DICT_E2E_ARTIFACT_DIR:-}"
artifact_container_dir=""
mkdir -p "$go_mod_cache" "$go_build_cache"
if [[ -n "$artifact_host_dir" ]]; then
  if [[ "${CI:-}" != true || "$artifact_host_dir" != binaries/e2e-failures ]]; then
    printf '%s\n' 'DICT_E2E_ARTIFACT_DIR is reserved for CI upload staging.' >&2
    exit 2
  fi
  if [[ -L "$project_dir/binaries" || -L "$project_dir/binaries/e2e-failures" ]]; then
    printf '%s\n' 'E2E artifact staging path must not contain symlinks.' >&2
    exit 2
  fi
  if [[ -e "$project_dir/binaries" && ! -d "$project_dir/binaries" ]] ||
    [[ -e "$project_dir/binaries/e2e-failures" && ! -d "$project_dir/binaries/e2e-failures" ]]; then
    printf '%s\n' 'E2E artifact staging path contains a non-directory.' >&2
    exit 2
  fi
  artifact_host_dir="$project_dir/binaries/e2e-failures"
  artifact_container_dir=/workspace/binaries/e2e-failures
  mkdir -p "$artifact_host_dir"
fi

create_e2e_run_dir() {
  e2e_run_root="$project_tmp_dir/runs"
  mkdir -p "$e2e_run_root"
  e2e_run_dir="$(mktemp -d "$e2e_run_root/dict-e2e-XXXXXX")"
}

cleanup_e2e_run_dir() {
  if [[ -n "${e2e_run_dir:-}" && -d "$e2e_run_dir" ]]; then
    rm -r -- "$e2e_run_dir"
  fi
}

test_filter_args=()
if [[ -n "${DICT_E2E_TEST_REGEX:-}" ]]; then
  test_filter_args=(-run "$DICT_E2E_TEST_REGEX")
fi
test_selection_env_args=()
if [[ -n "${DICT_E2E_VIEWPORT:-}" ]]; then
  test_selection_env_args+=(-e "DICT_E2E_VIEWPORT=$DICT_E2E_VIEWPORT")
fi
if [[ -n "${DICT_E2E_PAGE:-}" ]]; then
  test_selection_env_args+=(-e "DICT_E2E_PAGE=$DICT_E2E_PAGE")
fi

case "${DICT_E2E_EXECUTION_MODE:-docker}" in
  direct)
    if [[ -z "${CHROME_REMOTE_DEBUGGING_ADDRESS:-}" ]]; then
      printf '%s\n' 'Direct E2E mode requires CHROME_REMOTE_DEBUGGING_ADDRESS.' >&2
      exit 2
    fi
    create_e2e_run_dir
    trap 'cleanup_e2e_run_dir' EXIT INT TERM
    PROJECT_TMP_DIR="$project_tmp_dir" GOMODCACHE="$go_mod_cache" GOCACHE="$go_build_cache" GOFLAGS=-buildvcs=false TMPDIR="$e2e_run_dir" \
      go test -timeout="${DICT_E2E_TEST_TIMEOUT:-30m}" -tags=e2e "${test_filter_args[@]}" -count=1 ./tests/e2e/...
    exit 0
    ;;
  docker)
    ;;
  *)
    printf '%s\n' 'DICT_E2E_EXECUTION_MODE must be docker or direct.' >&2
    exit 2
    ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is required to start the headless browser.' >&2
  exit 69
fi

if [[ -n "${CHROME_REMOTE_DEBUGGING_ADDRESS:-}" ]]; then
  create_e2e_run_dir
  trap 'cleanup_e2e_run_dir' EXIT INT TERM
  artifact_args=()
  if [[ -n "$artifact_container_dir" ]]; then
    artifact_args=(-e "DICT_E2E_ARTIFACT_DIR=$artifact_container_dir")
  fi
  resource_suffix="$(od -N4 -An -tx1 /dev/urandom | tr -d ' \n')"
  docker run --rm --name "dict-${resource_suffix}" --network host \
    --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" \
    --mount "type=bind,src=$project_dir,dst=/workspace" \
    --mount "type=bind,src=$go_mod_cache,dst=/usr/local/share/go/pkg/mod" \
    --mount "type=bind,src=$go_build_cache,dst=/usr/local/share/go/cache" \
    --mount "type=bind,src=$e2e_run_dir,dst=/run" \
    --workdir /workspace -e GOMODCACHE=/usr/local/share/go/pkg/mod \
    -e GOCACHE=/usr/local/share/go/cache \
    -e GOFLAGS=-buildvcs=false \
    -e TMPDIR=/run \
    -e CHROME_REMOTE_DEBUGGING_ADDRESS="$CHROME_REMOTE_DEBUGGING_ADDRESS" \
    "${test_selection_env_args[@]}" \
    "${artifact_args[@]}" casjaysdev/go:latest go test -timeout="${DICT_E2E_TEST_TIMEOUT:-30m}" -tags=e2e "${test_filter_args[@]}" -count=1 ./tests/e2e/...
  exit 0
fi

resource_suffix="$(od -N4 -An -tx1 /dev/urandom | tr -d ' \n')"
workspace_mount="type=bind,src=$project_dir,dst=/workspace,readonly"
artifact_mount_args=()
if [[ -n "$artifact_host_dir" ]]; then
  artifact_mount_args=(--mount "type=bind,src=$artifact_host_dir,dst=$artifact_container_dir")
fi
network_name="dict-${resource_suffix}"
# The test server uses an ephemeral HTTPS certificate.
chrome_name="dict-browser-${resource_suffix}"
network_subnet="${DICT_E2E_NETWORK_SUBNET:-}"
chrome_image="${DICT_E2E_CHROME_IMAGE:-chromedp/headless-shell:stable@sha256:4e0b5aa7371da0f37d5aec4287254ee074753ad220a25206332a11459ae2e0b0}"
docker_mem="${DOCKER_MEM:-8g}"
docker_cpus="${DOCKER_CPUS:-2}"
docker_cpu_shares="${DOCKER_CPU_SHARES:-256}"
network_created=0
chrome_created=0
create_e2e_run_dir
mkdir -p "$go_mod_cache" "$go_build_cache"

__cleanup() {
  if [[ "$chrome_created" == 1 ]]; then
    docker rm -f "$chrome_name" >/dev/null 2>&1 || true
  fi
  if [[ "$network_created" == 1 ]]; then
    docker network rm "$network_name" >/dev/null 2>&1 || true
  fi
  cleanup_e2e_run_dir
}
trap '__cleanup' EXIT INT TERM
artifact_args=()
if [[ -n "$artifact_container_dir" ]]; then
  artifact_args=(-e "DICT_E2E_ARTIFACT_DIR=$artifact_container_dir")
fi

network_create_args=()
if [[ -n "$network_subnet" ]]; then
  network_create_args+=(--subnet "$network_subnet")
fi
docker network create "${network_create_args[@]}" "$network_name" >/dev/null
network_created=1
docker run --detach --name "$chrome_name" --network "$network_name" \
  --memory="$docker_mem" --cpus="$docker_cpus" --cpu-shares="$docker_cpu_shares" \
  --network-alias chrome --shm-size 2g "$chrome_image" \
  --ignore-certificate-errors >/dev/null
chrome_created=1
chrome_address="$(docker inspect --format '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$chrome_name")"
if [[ -z "$chrome_address" ]]; then
  printf '%s\n' 'Could not resolve the headless browser container address.' >&2
  exit 1
fi
docker run --rm --no-healthcheck --network "$network_name" --name "dict-${resource_suffix}" \
  --memory="$docker_mem" --cpus="$docker_cpus" --cpu-shares="$docker_cpu_shares" \
  --mount "$workspace_mount" \
  "${artifact_mount_args[@]}" \
  --mount "type=bind,src=$go_mod_cache,dst=/usr/local/share/go/pkg/mod" \
  --mount "type=bind,src=$go_build_cache,dst=/usr/local/share/go/cache" \
  --mount "type=bind,src=$e2e_run_dir,dst=/run" \
  --mount "type=bind,src=$project_tmp_dir/runs,dst=/project-tmp/runs" \
  --workdir /workspace -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache \
  -e PROJECT_TMP_DIR=/project-tmp \
  -e GOFLAGS=-buildvcs=false \
  -e TMPDIR=/run \
  -e CHROME_REMOTE_DEBUGGING_ADDRESS="ws://$chrome_address:9222" \
  "${test_selection_env_args[@]}" \
  "${artifact_args[@]}" casjaysdev/go:latest go test -timeout="${DICT_E2E_TEST_TIMEOUT:-30m}" -tags=e2e "${test_filter_args[@]}" -count=1 ./tests/e2e/...
# ex: ts=2 sw=2 et filetype=sh
