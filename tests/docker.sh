#!/usr/bin/env bash
# shellcheck disable=SC2016
set -Eeuo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
project_name="$(sed -n 's/^project_name:[[:space:]]*//p' "$project_dir/IDEA.md" | head -n1 | tr -d '[:space:]')"
project_org="$(sed -n 's/^project_org:[[:space:]]*//p' "$project_dir/IDEA.md" | head -n1 | tr -d '[:space:]')"
internal_name="$(sed -n 's/^internal_name:[[:space:]]*//p' "$project_dir/IDEA.md" | head -n1 | tr -d '[:space:]')"
internal_org="$(sed -n 's/^internal_org:[[:space:]]*//p' "$project_dir/IDEA.md" | head -n1 | tr -d '[:space:]')"
if [[ -z "$project_name" || -z "$project_org" || -z "$internal_name" || -z "$internal_org" ]]; then
  printf '%s\n' 'Could not resolve project identity from IDEA.md.' >&2
  exit 78
fi
if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is required for the basic integration test.' >&2
  exit 69
fi

tmp_root="${TMPDIR:-$HOME/.local/tmp}"
project_tmp_dir="${PROJECT_TMP_DIR:-$tmp_root/$project_org/$internal_name}"
go_mod_cache="$project_tmp_dir/go/mod"
go_build_cache="$project_tmp_dir/go/build"
bin_dir="$project_tmp_dir/go/bin"
mkdir -p "$project_tmp_dir/runs" "$go_mod_cache" "$go_build_cache" "$bin_dir"
run_dir="$(mktemp -d "$project_tmp_dir/runs/$internal_name-XXXXXX")"
__resource_suffix() { od -N4 -An -tx1 /dev/urandom | tr -d ' \n'; }
network_name="$project_name-$(__resource_suffix)"
build_container="$project_name-$(__resource_suffix)"
test_container="$project_name-$(__resource_suffix)"
network_created=0

__cleanup() {
  docker rm -f "$test_container" >/dev/null 2>&1 || true
  docker rm -f "$build_container" >/dev/null 2>&1 || true
  if [[ "$network_created" == 1 ]]; then
    docker network rm "$network_name" >/dev/null 2>&1 || true
  fi
  if [[ -d "$run_dir" ]]; then
    rm -r -- "$run_dir"
  fi
}
trap __cleanup EXIT INT TERM

printf '%s\n' 'Building server and client in the Go toolchain container.'
timeout -k 30 "${BUILD_TIMEOUT:-600}" docker run --rm --no-healthcheck \
  --name "$build_container" --memory=4g --cpus=2 --cpu-shares=256 \
  --mount "type=bind,src=$project_dir,dst=/app,readonly" \
  --mount "type=bind,src=$bin_dir,dst=/project-tmp/go/bin" \
  --mount "type=bind,src=$go_mod_cache,dst=/usr/local/share/go/pkg/mod" \
  --mount "type=bind,src=$go_build_cache,dst=/usr/local/share/go/cache" \
  --workdir /app -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e INTERNAL_NAME="$internal_name" -e INTERNAL_ORG="$internal_org" \
  -e BIN_OUT="/project-tmp/go/bin/$project_name" casjaysdev/go:latest \
  sh -eu -c '
    go build -buildvcs=false -gcflags "all=-N -l" \
      -ldflags "-X main.InternalName=$INTERNAL_NAME -X main.InternalOrg=$INTERNAL_ORG" \
      -o "$BIN_OUT" ./src
    go build -buildvcs=false -gcflags "all=-N -l" -o "$BIN_OUT-cli" ./src/client
  '

docker network create "$network_name" >/dev/null
network_created=1
printf '%s\n' 'Running the compiled binaries in an Alpine application container.'
timeout -k 30 "${TEST_TIMEOUT:-1200}" docker run --rm --no-healthcheck \
  --name "$test_container" --network "$network_name" \
  --memory=4g --cpus=2 --cpu-shares=256 \
  --mount "type=bind,src=$bin_dir,dst=/app,readonly" \
  -e TOR_WAIT="${TOR_WAIT:-300}" -e I2P_WAIT="${I2P_WAIT:-600}" \
  -e REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" alpine:latest sh -eu -c '
    apk add --no-cache curl bash file jq tor i2pd tzdata ca-certificates netcat-openbsd >/dev/null
    mkdir -p /tmp/dict-config/server.d
    chmod 0700 /tmp/dict-config /tmp/dict-config/server.d
    printf "%s\n" "tor:" "  publish_address: true" "i2p:" "  publish_address: true" > /tmp/dict-config/server.d/50-overlay.yml
    chmod 0600 /tmp/dict-config/server.d/50-overlay.yml

    server_pid=""
    __print_server_log() {
      sed -E \
        -e "s/(\\\"(token|password|api[_-]?key)\\\"[[:space:]]*:[[:space:]]*\\\")[^\\\"]*\\\"/\\1xxxxx\\\"/Ig" \
        -e "s/((token|password|api[_-]?key)[^:=]*[=:][[:space:]]*)[^[:space:]]+/\\1xxxxx/Ig" \
        -e "s/adm_[[:alnum:]_-]+/xxxxx/g" /tmp/dict-server.log
    }
    __cleanup_server() {
      command_status=$?
      if [ "$command_status" -ne 0 ] && [ -s /tmp/dict-server.log ]; then
        __print_server_log >&2
      fi
      if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
      fi
    }
    trap __cleanup_server EXIT INT TERM
    /app/dict --debug --config /tmp/dict-config --data /tmp/dict-data --log /tmp/dict-log \
      --address "[::]" --port 64580 --dict-address "[::]" --dict-port 2628 \
      >/tmp/dict-server.log 2>&1 &
    server_pid=$!

    failures=0
    __fail() { printf "FAIL: %s\n" "$*" >&2; failures=$((failures + 1)); }
    __check_contains() {
      value=$1
      pattern=$2
      description=$3
      case "$value" in *"$pattern"*) printf "PASS: %s\n" "$description" ;; *) __fail "$description" ;; esac
    }
    for attempt in $(seq 1 30); do
      if curl --fail --silent --max-time 2 --header "Accept: application/json" \
        http://127.0.0.1:64580/api/v1/server/healthz >/tmp/dict-health.json; then
        break
      fi
      sleep 1
    done
    if [ ! -s /tmp/dict-health.json ]; then
      __print_server_log >&2
      printf "%s\n" "FAIL: HTTP health did not become ready." >&2
      exit 1
    fi

    operator_token=$(sed -n "/^token: /{s/^token: //;s/ (shown once)//;p;q;}" /tmp/dict-server.log)
    if [ -z "$operator_token" ]; then
      __fail "server token was not disclosed in the startup log"
    elif ! grep -Fq -- "$operator_token" /tmp/dict-config/secrets.yml; then
      __fail "server token was not persisted in secrets.yml"
    else
      mcp_unauthorized=$(curl --silent --show-error --max-time 10 --output /tmp/dict-mcp-unauthorized.json --write-out "%{http_code}" \
        --header "Content-Type: application/json" --header "MCP-Protocol-Version: 2026-07-28" \
        --header "Mcp-Method: tools/list" \
        --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}" \
        http://127.0.0.1:64580/api/v1/server/mcp)
      [ "$mcp_unauthorized" = 401 ] || __fail "MCP missing bearer status: $mcp_unauthorized"
      mcp_status=$(curl --silent --show-error --max-time 10 --output /tmp/dict-mcp-tools.json --write-out "%{http_code}" \
        --header "Authorization: Bearer $operator_token" --header "Content-Type: application/json" \
        --header "Accept: application/json, text/event-stream" --header "MCP-Protocol-Version: 2026-07-28" \
        --header "Mcp-Method: tools/list" \
        --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}" \
        http://127.0.0.1:64580/api/v1/server/mcp)
      [ "$mcp_status" = 200 ] || __fail "MCP tools/list status: $mcp_status"
      jq -e ".jsonrpc == \"2.0\" and (.result.tools | type == \"array\")" /tmp/dict-mcp-tools.json >/dev/null 2>&1 || __fail "MCP tools/list response is invalid"
      __auth_status() {
        path=$1
        authorization=$2
        query_token=$3
        if [ "$query_token" = yes ]; then
          curl --silent --show-error --max-time 5 --output /dev/null --write-out "%{http_code}" \
            --get --data-urlencode "token=$operator_token" "http://127.0.0.1:64580$path"
        elif [ -n "$authorization" ]; then
          curl --silent --show-error --max-time 5 --output /dev/null --write-out "%{http_code}" \
            --header "Authorization: Bearer $authorization" "http://127.0.0.1:64580$path"
        else
          curl --silent --show-error --max-time 5 --output /dev/null --write-out "%{http_code}" \
            "http://127.0.0.1:64580$path"
        fi
      }
      for route in /debug/error500 /server/tor/status; do
        missing_status=$(__auth_status "$route" "" no)
        invalid_status=$(__auth_status "$route" "invalid-dict-operator-token" no)
        valid_status=$(__auth_status "$route" "$operator_token" no)
        query_status=$(__auth_status "$route" "" yes)
        if [ "$route" = /debug/error500 ]; then
          expected_missing=401
          expected_invalid=401
          expected_valid=500
          expected_query=401
        else
          expected_missing=404
          expected_invalid=404
          expected_valid=200
          expected_query=404
        fi
        [ "$missing_status" = "$expected_missing" ] && echo "PASS: $route missing bearer status" || __fail "$route missing bearer status: $missing_status"
        [ "$invalid_status" = "$expected_invalid" ] && echo "PASS: $route invalid bearer status" || __fail "$route invalid bearer status: $invalid_status"
        [ "$valid_status" = "$expected_valid" ] && echo "PASS: $route valid bearer status" || __fail "$route valid bearer status: $valid_status"
        [ "$query_status" = "$expected_query" ] && echo "PASS: $route query credential rejected" || __fail "$route query credential status: $query_status"
      done
    fi

    /app/dict --version >/tmp/dict-version.txt
    /app/dict --help >/tmp/dict-help.txt
    /app/dict-cli --version >/tmp/dict-cli-version.txt
    /app/dict-cli --help >/tmp/dict-cli-help.txt
    __check_contains "$(cat /tmp/dict-help.txt)" "Usage:" "server help"
    __check_contains "$(cat /tmp/dict-cli-help.txt)" "Usage:" "client help"
    __check_contains "$(file /app/dict)" "ELF" "server binary format"
    cp /app/dict /tmp/dict-renamed
    __check_contains "$(/tmp/dict-renamed --help)" "dict-renamed" "binary rename help"

    __check_api_route() {
      path=$1
      base_path=${path%%\?*}
      query_string=""
      case "$path" in *\?*) query_string="?${path#*\?}" ;; esac
      for accept in application/json text/plain; do
        response_file=/tmp/dict-api-response
        response_meta=$(curl --silent --show-error --max-time 10 --output "$response_file" --write-out "%{http_code} %{content_type}" \
          --header "Accept: $accept" "http://127.0.0.1:64580$path") || {
          __fail "API request failed for $path with Accept $accept"
          continue
        }
        status=${response_meta%% *}
        content_type=${response_meta#* }
        [ "$status" = 200 ] || __fail "API $path status for $accept: $status"
        case "$content_type" in
          application/json*) [ "$accept" = application/json ] || __fail "API $path returned JSON for text/plain" ;;
          text/plain*) [ "$accept" = text/plain ] || __fail "API $path returned text for application/json" ;;
          *) __fail "API $path returned content type $content_type for $accept" ;;
        esac
        if [ "$accept" = application/json ]; then
          jq -e . "$response_file" >/dev/null 2>&1 || __fail "API $path returned invalid JSON"
        elif [ ! -s "$response_file" ]; then
          __fail "API $path returned empty plain text"
        fi
      done
      response_meta=$(curl --silent --show-error --max-time 10 --output /tmp/dict-api-text \
        --write-out "%{http_code} %{content_type}" "http://127.0.0.1:64580${base_path}.txt${query_string}") || {
        __fail "API .txt request failed for $path"
        return
      }
      status=${response_meta%% *}
      content_type=${response_meta#* }
      [ "$status" = 200 ] || __fail "API $path.txt status: $status"
      case "$content_type" in text/plain*) ;; *) __fail "API $path.txt returned content type $content_type" ;; esac
      [ -s /tmp/dict-api-text ] || __fail "API $path.txt returned empty text"
      case "$path" in
        /api/v1/server/contact*) ;;
        *)
          response_meta=$(curl --silent --show-error --max-time 10 --output /tmp/dict-api-smart --write-out "%{http_code} %{content_type}" \
            "http://127.0.0.1:64580$path") || response_meta="000 application/octet-stream"
          status=${response_meta%% *}
          smart_type=${response_meta#* }
          [ "$status" = 200 ] || __fail "API $path smart detection status: $status"
          case "$smart_type" in text/plain*) ;; *) __fail "API $path HTTP-tool smart detection content type: $smart_type" ;; esac
          [ -s /tmp/dict-api-smart ] || __fail "API $path HTTP-tool smart detection returned empty text"
          ;;
      esac
    }
    for path in \
      /api/v1/homepage \
      /api/v1/server/about \
      /api/v1/server/help \
      /api/v1/server/help/mcp \
      /api/v1/server/privacy \
      /api/v1/server/terms \
      /api/v1/server/healthz \
      "/api/v1/server/contact?type=privacy" \
      "/api/v1/dictionaries?language=en" \
      "/api/v1/definitions?database=eng-fra&term=to" \
      "/api/v1/matches?database=eng-fra&term=to" \
      "/api/v1/entries?database=eng-fra&headword=to"; do
      __check_api_route "$path"
    done
    discover_type=$(curl --silent --show-error --max-time 10 --output /tmp/dict-autodiscover.json --write-out "%{content_type}" \
      --header "Accept: application/json" http://127.0.0.1:64580/api/autodiscover)
    case "$discover_type" in application/json*) ;; *) __fail "autodiscover content type: $discover_type" ;; esac
    jq -e ".ok == true and .data.name == \"dict\"" /tmp/dict-autodiscover.json >/dev/null 2>&1 || __fail "autodiscover response did not identify dict"
    archive_file=/tmp/dict-source.tar.xz
    archive_type=$(curl --fail --silent --max-time 10 --output "$archive_file" --write-out "%{content_type}" \
      http://127.0.0.1:64580/api/v1/sources/freedict-eng-fra-0.1.6/archive)
    case "$archive_type" in application/x-xz*) [ -s "$archive_file" ] || __fail "source archive is empty" ;; *) __fail "source archive content type: $archive_type" ;; esac

    __check_page_route() {
      path=$1
      for accept in text/html text/plain; do
        response_file=/tmp/dict-page-response
        response_meta=$(curl --silent --show-error --max-time 10 --output "$response_file" --write-out "%{http_code} %{content_type}" \
          --header "Accept: $accept" "http://127.0.0.1:64580$path") || {
          __fail "page request failed for $path with Accept $accept"
          continue
        }
        status=${response_meta%% *}
        content_type=${response_meta#* }
        [ "$status" = 200 ] || __fail "page $path status for $accept: $status"
        case "$content_type" in
          text/html*) [ "$accept" = text/html ] || __fail "page $path returned HTML for text/plain" ;;
          text/plain*) [ "$accept" = text/plain ] || __fail "page $path returned text for text/html" ;;
          *) __fail "page $path returned content type $content_type for $accept" ;;
        esac
        [ -s "$response_file" ] || __fail "page $path returned empty content for $accept"
      done
    }
    for path in \
      / \
      "/search?q=to&database=eng-fra" \
      "/dictionaries?language=en" \
      "/entry?database=eng-fra&headword=to" \
      /dictionaries/freedict-eng-fra-0.1.6/source \
      /server/about \
      /server/help \
      /server/privacy \
      /server/terms \
      "/server/contact?type=privacy"; do
      __check_page_route "$path"
    done
    for path in /feed.xml /rss.xml; do
      page_status=$(curl --silent --show-error --max-time 10 --output "/tmp/dict-${path#/}" --write-out "%{http_code}" \
        --header "Accept: application/xml" "http://127.0.0.1:64580$path") || page_status=000
      [ "$page_status" = 200 ] || __fail "$path status: $page_status"
    done
    if ! grep -q -- "<feed" /tmp/dict-feed.xml; then __fail "/feed.xml is not an Atom feed"; fi
    if ! grep -q -- "<rss" /tmp/dict-rss.xml; then __fail "/rss.xml is not an RSS feed"; fi
    favicon_status=$(curl --silent --show-error --max-time 10 --output /tmp/dict-favicon --write-out "%{http_code}" \
      http://127.0.0.1:64580/favicon.ico) || favicon_status=000
    [ "$favicon_status" = 200 ] || __fail "/favicon.ico status: $favicon_status"
    [ -s /tmp/dict-favicon ] || __fail "/favicon.ico returned an empty asset"
    for path in \
      / \
      "/search?q=to&database=eng-fra" \
      "/dictionaries?language=en" \
      "/entry?database=eng-fra&headword=to" \
      /server/about \
      /server/help \
      /server/privacy \
      /server/terms \
      "/server/contact?type=privacy"; do
      response_meta=$(curl --silent --show-error --max-time 10 --output /tmp/dict-page-json --write-out "%{http_code} %{content_type}" \
        --header "Accept: application/json" "http://127.0.0.1:64580$path") || {
        __fail "page JSON request failed for $path"
        continue
      }
      status=${response_meta%% *}
      content_type=${response_meta#* }
      [ "$status" = 200 ] || __fail "page JSON status for $path: $status"
      case "$content_type" in application/json*) ;; *) __fail "page $path returned content type $content_type for application/json" ;; esac
      jq -e . /tmp/dict-page-json >/dev/null 2>&1 || __fail "page $path returned invalid JSON"
    done
    curl --silent --show-error --max-time 10 --output /tmp/dict-page-cli --write-out "%{content_type}" \
      http://127.0.0.1:64580/ | grep -q -- "^text/plain" || __fail "HTTP-tool smart detection did not return plain text"
    curl --silent --show-error --max-time 10 --output /tmp/dict-page-browser --write-out "%{content_type}" \
      --user-agent "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36" \
      http://127.0.0.1:64580/ | grep -q -- "^text/html" || __fail "browser smart detection did not return HTML"

    for form_path in /search /dictionaries; do
      form_file=/tmp/dict-form.html
      curl --silent --show-error --max-time 10 --cookie-jar /tmp/dict-form-cookies \
        --header "Accept: text/html" "http://127.0.0.1:64580$form_path" --output "$form_file" || {
        __fail "could not load $form_path form"
        continue
      }
      csrf_token=$(sed -n "s/.*name=\"csrf_token\" value=\"\\([^\"]*\\)\".*/\\1/p" "$form_file" | head -n 1)
      if [ -z "$csrf_token" ]; then
        __fail "$form_path form omitted CSRF token"
        continue
      fi
      if [ "$form_path" = /search ]; then
        form_status=$(curl --silent --show-error --max-time 10 --cookie /tmp/dict-form-cookies \
          --output /dev/null --write-out "%{http_code}" --header "Accept: text/html" \
          --header "Content-Type: application/x-www-form-urlencoded" --data-urlencode "csrf_token=$csrf_token" \
          --data-urlencode "q=to" --data-urlencode "database=eng-fra" --data-urlencode "strategy=exact" \
          http://127.0.0.1:64580/search)
      else
        form_status=$(curl --silent --show-error --max-time 10 --cookie /tmp/dict-form-cookies \
          --output /dev/null --write-out "%{http_code}" --header "Accept: text/html" \
          --header "Content-Type: application/x-www-form-urlencoded" --data-urlencode "csrf_token=$csrf_token" \
          --data-urlencode "language=en" \
          http://127.0.0.1:64580/dictionaries)
      fi
      [ "$form_status" = 303 ] || __fail "$form_path submission status: $form_status"
    done
    contact_status=$(curl --silent --show-error --max-time 10 --output /tmp/dict-contact-invalid.json --write-out "%{http_code}" \
      --header "Content-Type: application/json" --data "{}" http://127.0.0.1:64580/api/v1/server/contact)
    [ "$contact_status" = 422 ] || __fail "contact POST invalid request status: $contact_status"
    for accept in application/json text/plain; do
      contact_status=$(curl --silent --show-error --max-time 10 --output /tmp/dict-contact-invalid.json --write-out "%{http_code}" \
        --header "Accept: $accept" --header "Content-Type: application/json" \
        --data "{}" http://127.0.0.1:64580/api/v1/server/contact)
      [ "$contact_status" = 422 ] || __fail "contact POST status for Accept $accept: $contact_status"
    done
    page_contact_status=$(curl --silent --show-error --max-time 10 --output /tmp/dict-contact-page-invalid --write-out "%{http_code}" \
      --header "Content-Type: application/x-www-form-urlencoded" --data "type=privacy" \
      http://127.0.0.1:64580/server/contact)
    case "$page_contact_status" in 400|403) ;; *) __fail "contact page POST invalid request status: $page_contact_status" ;; esac
    archive_type=$(curl --fail --silent --max-time 10 --output /dev/null --write-out "%{content_type}" \
      http://127.0.0.1:64580/api/v1/sources/freedict-eng-fra-0.1.6/archive)
    case "$archive_type" in application/x-xz*) printf "%s\n" "PASS: source archive" ;; *) __fail "source archive content type: $archive_type" ;; esac
    text_type=$(curl --fail --silent --max-time 10 --output /dev/null --write-out "%{content_type}" \
      http://127.0.0.1:64580/api/v1/server/healthz.txt)
    case "$text_type" in text/plain*) printf "%s\n" "PASS: health text alias" ;; *) __fail "health text content type: $text_type" ;; esac
    json_type=$(curl --fail --silent --max-time 10 --header "Accept: application/json" --output /dev/null --write-out "%{content_type}" \
      http://127.0.0.1:64580/api/v1/server/healthz)
    case "$json_type" in application/json*) printf "%s\n" "PASS: health JSON negotiation" ;; *) __fail "health JSON content type: $json_type" ;; esac

    protocol=$(printf "SHOW DB\r\nQUIT\r\n" | nc -w 5 127.0.0.1 2628)
    __check_contains "$protocol" "220 dict" "DICT greeting"
    __check_contains "$protocol" "110 " "DICT database listing"
    __check_contains "$protocol" "221 " "DICT quit"
    cli_output=$(/app/dict-cli --server http://127.0.0.1:64580 dictionaries)
    __check_contains "$cli_output" "eng-fra" "client dictionary request"
    cli_output=$(/app/dict-cli --server http://127.0.0.1:64580 --database eng-fra define to)
    __check_contains "$cli_output" "to" "client definition request"
    if /app/dict-cli --server http://127.0.0.1:64580 unknown-resource >/tmp/dict-cli-error.txt 2>&1; then
      __fail "unknown client command returned success"
    else
      __check_contains "$(cat /tmp/dict-cli-error.txt)" "Unknown command" "client unknown-command error"
    fi

    network_available=1
    if ! curl --fail --silent --show-error --connect-timeout 5 --max-time 10 \
      --output /dev/null https://geti2p.net 2>/dev/null; then
      network_available=0
    fi
    __wait_feature() {
      feature=$1
      wait_seconds=$2
      elapsed=0
      while [ "$elapsed" -lt "$wait_seconds" ]; do
        curl --fail --silent --max-time 5 --header "Accept: application/json" \
          http://127.0.0.1:64580/api/v1/server/healthz >/tmp/dict-health.json || true
        status=$(jq -r ".features.$feature.status // \"\"" /tmp/dict-health.json 2>/dev/null || printf "")
        if [ "$status" = healthy ]; then
          return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
      done
      return 1
    }
    __check_overlay() {
      feature=$1
      wait_seconds=$2
      address_suffix=$3
      address_length=$4
      if ! jq -e .status /tmp/dict-health.json >/dev/null 2>&1; then
        __fail "$feature health response is not JSON"
        return
      fi
      enabled=$(jq -r ".features.$feature.enabled // false" /tmp/dict-health.json 2>/dev/null || printf "false")
      provider=$(jq -r ".features.$feature.provider // \"none\"" /tmp/dict-health.json 2>/dev/null || printf "none")
      status=$(jq -r ".features.$feature.status // \"\"" /tmp/dict-health.json 2>/dev/null || printf "")
      case "$status" in disabled|starting|healthy|unavailable) ;; *) __fail "$feature status contract: $status" ;; esac
      if [ "$enabled" != true ]; then
        __fail "$feature is not enabled"
        return
      fi
      if [ "$feature" = i2p ] && [ "$provider" != i2pd ]; then
        __fail "I2P provider is $provider, expected i2pd"
        return
      fi
      if [ "$status" != healthy ] && [ "$network_available" = 0 ] && [ "$REQUIRE_OVERLAY" != 1 ]; then
        printf "SKIP: no outbound network for %s bootstrap\n" "$feature" >&2
        return
      fi
      if __wait_feature "$feature" "$wait_seconds"; then
        address=$(jq -r ".features.$feature.hostname // \"\"" /tmp/dict-health.json)
        address_body=${address%"$address_suffix"}
        address_body_length=${#address_body}
        if [ "$address_length" -eq "$address_body_length" ] && [ "$address" != "$address_body" ] && ! printf "%s\n" "$address_body" | grep -Eq -- "^[a-z2-7]+$"; then
          __fail "$feature address format: $address"
        elif [ "$address_length" -ne "$address_body_length" ] || [ "$address" = "$address_body" ]; then
          __fail "$feature address format: $address"
        fi
        check_status=$(jq -r ".checks.$feature // \"\"" /tmp/dict-health.json)
        if [ "$check_status" != ok ]; then
          __fail "$feature health check is $check_status"
        else
          printf "PASS: %s healthy with address\n" "$feature"
        fi
      elif [ "$network_available" = 0 ] && [ "$REQUIRE_OVERLAY" != 1 ]; then
        printf "SKIP: no outbound network for %s bootstrap\n" "$feature" >&2
      else
        __fail "$feature did not become healthy within ${wait_seconds}s"
      fi
    }

    __check_overlay tor "${TOR_WAIT:-300}" .onion 56
    __check_overlay i2p "${I2P_WAIT:-600}" .b32.i2p 52
    if [ -s /tmp/dict-data/i2p/site/site-keys.dat ]; then
      printf "%s\n" "PASS: persisted I2P destination key"
    else
      __fail "I2P destination key was not persisted"
    fi
    if [ -f /tmp/dict-config/i2p/i2pd.conf ]; then
      if grep -E -- "^[[:space:]]*port[[:space:]]*=[[:space:]]*(7070|4444|4447|7654|7656)[[:space:]]*$" /tmp/dict-config/i2p/i2pd.conf >/dev/null; then
        __fail "generated i2pd.conf enables a forbidden service port"
      fi
      if [ -s /tmp/dict-config/i2p/tunnels.conf ]; then
        __fail "generated tunnels.conf is not empty"
      fi
      if [ -d /tmp/dict-config/i2p/tunnels.d ] && [ -n "$(find /tmp/dict-config/i2p/tunnels.d -mindepth 1 -print -quit)" ]; then
        __fail "generated tunnels.d is not empty"
      fi
    else
      __fail "generated i2pd.conf is missing"
    fi
    if grep -F -- "PRIV=" /tmp/dict-server.log >/dev/null; then
      __fail "server log contains a SAM private-key label"
    fi
    __check_mode() {
      path=$1
      expected=$2
      actual=$(stat -c "%a" "$path" 2>/dev/null || true)
      if [ "$actual" != "$expected" ]; then
        __fail "mode on $path is $actual, expected $expected"
      fi
    }
    __check_mode /tmp/dict-config/i2p 700
    __check_mode /tmp/dict-config/i2p/i2pd.conf 600
    __check_mode /tmp/dict-data/i2p 700
    __check_mode /tmp/dict-data/i2p/site 700
    __check_mode /tmp/dict-data/i2p/site/site-keys.dat 600
    if jq -e ".. | strings | select(test(\"/(tmp|root|home)/\"))" /tmp/dict-health.json >/dev/null; then
      __fail "health response contains a filesystem path"
    fi
    /app/dict --port 64580 --status >/tmp/dict-status.txt
    __check_contains "$(cat /tmp/dict-status.txt)" "I2P Eepsite:" "operator I2P status line"
    if [ "$failures" -gt 0 ]; then
      __print_server_log >&2
      printf "FAIL: %s basic integration checks failed\n" "$failures" >&2
      exit 1
    fi
    printf "%s\n" "Docker HTTP/API/DICT/CLI/Tor/I2P integration checks passed."
  '
