#!/usr/bin/env bash
set -eo pipefail

APP_BIN=/usr/local/bin/dict
export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/dict}"
export DATA_DIR="${DATA_DIR:-/data/dict}"

exec "$APP_BIN" --address "${LISTEN:-[::]}" --port "${PORT:-80}" "$@"
