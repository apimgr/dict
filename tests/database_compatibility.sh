#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612281918-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  MIT
# @@ReadME           :  tests/database_compatibility.sh
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Monday, December 28, 2026 19:18 EST
# @@File             :  database_compatibility.sh
# @@Description      :  Run isolated SQL driver date and time compatibility checks.
# @@Changelog        :  Added local endpoint validation and safe skip reporting.
# @@TODO             :  None
# @@Other            :  Manual database compatibility test runner.
# @@Resource         :  Go and disposable local SQL databases.
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2034,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612281918-git"
RUN_USER="${USER}"
SET_UID="${UID}"
SCRIPT_SRC_DIR="${BASH_SOURCE%/*}"

set -eo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
drivers=(SQLITE LIBSQL POSTGRES MYSQL MARIADB MSSQL)
configured=0
for driver in "${drivers[@]}"; do
  endpoint_name="DICT_TEST_${driver}_URL"
  if [[ -z "${!endpoint_name:-}" ]]; then
    continue
  fi
  if [[ "$driver" == LIBSQL && -z "${DICT_TEST_LIBSQL_TOKEN:-}" ]]; then
    continue
  fi
  configured=$((configured + 1))
done

if [[ "$configured" -eq 0 ]]; then
  printf '%s\n' 'SKIP: no disposable local database test endpoints are configured.' >&2
  exit 0
fi

cd -- "$project_dir"
go test ./src/database -run '^TestDatabaseCompatibility$' -count=1

# ex: ts=2 sw=2 et filetype=sh
