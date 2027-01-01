PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
INTERNAL_ORG := $(shell sed -n 's/^internal_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
BUILD_EPOCH := $(shell date -u +%s)
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
OFFICIAL_SITE := $(shell [ -f site.txt ] && cat site.txt || echo "$${OFFICIAL_SITE:-}")
SPEC_VERSION := $(shell sed -n '1s/.*\.//p' AI.md)
TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR := $(PROJECT_TMP_DIR)/go/bin
RELDIR := $(PROJECT_TMP_DIR)/go/release
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
PLATFORMS ?= linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64,windows/arm64,freebsd/amd64,freebsd/arm64
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(INTERNAL_NAME)
DOCKER_MEM ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
TEST_NETWORK := $(PROJECT_NAME)-$(shell head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)
LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)' -X 'github.com/apimgr/dict/src/client.clientSpecVersion=$(SPEC_VERSION)'
DEBUG_LDFLAGS := -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)' -X 'github.com/apimgr/dict/src/client.clientSpecVersion=$(SPEC_VERSION)'
SERVER_LDFLAGS := $(LDFLAGS) -X 'main.InternalName=$(INTERNAL_NAME)' -X 'main.InternalOrg=$(INTERNAL_ORG)' -X 'github.com/apimgr/dict/src/app.SpecVersion=$(SPEC_VERSION)'
DEBUG_SERVER_LDFLAGS := $(DEBUG_LDFLAGS) -X 'main.InternalName=$(INTERNAL_NAME)' -X 'main.InternalOrg=$(INTERNAL_ORG)' -X 'github.com/apimgr/dict/src/app.SpecVersion=$(SPEC_VERSION)'
TEST_LDFLAGS := -X 'github.com/apimgr/dict/src/app.SpecVersion=$(SPEC_VERSION)' -X 'github.com/apimgr/dict/src/client.clientSpecVersion=$(SPEC_VERSION)'
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v $(PWD):/app:ro -v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod -v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app -e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
	-e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build test lint release docker clean help

build: clean
	@mkdir -p "$(BINDIR)" "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e SERVER_LDFLAGS="$(DEBUG_SERVER_LDFLAGS)" casjaysdev/go:latest sh -c 'set -eu; go mod tidy -diff; go mod download; go test -run '\''^TestAPISnapshotDrift$$'\'' ./src/server; go build -buildvcs=false -ldflags "$$SERVER_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)" ./src; go build -buildvcs=false -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli" ./src/client; for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do os=$${platform%/*}; arch=$${platform#*/}; ext=""; [ "$$os" != windows ] || ext=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -ldflags "$$SERVER_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-$$os-$$arch$$ext" ./src; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli-$$os-$$arch$$ext" ./src/client; done'

test:
	@set -eu; docker network create --driver bridge "$(TEST_NETWORK)"; trap 'docker network rm -- "$(TEST_NETWORK)" >/dev/null' EXIT INT TERM; mkdir -p "$(GO_CACHE)" "$(GO_BUILD)" "$(BINDIR)"; $(GO_DOCKER_RUN) --network "$(TEST_NETWORK)" casjaysdev/go:latest sh -c 'set -eu; go mod tidy -diff; go mod download; go vet ./...; staticcheck ./...; GOMEMLIMIT=4GiB govulncheck ./...; if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi; go test -run '\''^TestAPISnapshotDrift$$'\'' ./src/server; go build -buildvcs=false -trimpath -ldflags "$(SERVER_LDFLAGS)" -o "$(BINDIR)/$(PROJECT_NAME)" ./src; go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o "$(BINDIR)/$(PROJECT_NAME)-cli" ./src/client; mkdir -p "$(PROJECT_TMP_DIR)/runs"; covdir=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); trap '\''rm -r -- "$$covdir"'\'' EXIT; mkdir -p "$$covdir/data"; TMPDIR="$$covdir" go test -v -ldflags "$(TEST_LDFLAGS)" -coverpkg=./... -cover ./... -args -test.gocoverdir="$$covdir/data"; go tool covdata textfmt -i="$$covdir/data" -o="$$covdir/coverage.out"; report=$$(go tool cover -func="$$covdir/coverage.out"); printf "%s\n" "$$report"; coverage=$$(printf "%s\n" "$$report" | awk "/^total:/ {gsub(/%/, \"\", \$$3); print \$$3}"); awk -v coverage="$$coverage" '\''BEGIN { if (coverage + 0 < 60) { printf "coverage %.1f%% is below the required 60%%\\n", coverage; exit 1 } }'\'''
	@./tests/run_tests.sh

lint:
	@mkdir -p "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER) sh -c 'set -eu; go mod download; go vet ./...; staticcheck ./...; if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi'

release:
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi
	@mkdir -p "$(RELDIR)" "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" -e SERVER_LDFLAGS="$(SERVER_LDFLAGS)" casjaysdev/go:latest sh -c 'set -eu; go mod tidy -diff; go mod download; go test -run '\''^TestAPISnapshotDrift$$'\'' ./src/server; for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do os=$${platform%/*}; arch=$${platform#*/}; ext=""; [ "$$os" != windows ] || ext=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -trimpath -ldflags "$$SERVER_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-$$os-$$arch$$ext" ./src; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-cli-$$os-$$arch$$ext" ./src/client; done'
	@printf '%s\n' "$(VERSION)" > "$(RELDIR)/version.txt"
	@tar --exclude=.git --exclude=binaries --exclude=releases -czf "$(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz" .
	@cd "$(RELDIR)" && files="$$(find . -mindepth 1 -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -printf '%f\n' | sort)" && printf '%s\n' "$$files" | xargs -r sha256sum > sha256.txt && printf '%s\n' "$$files" | xargs -r sha512sum > sha512.txt

docker:
	@$(GO_DOCKER) sh -c 'set -eu; go mod download; go test -run '\''^TestAPISnapshotDrift$$'\'' ./src/server'
	@docker buildx build --load -f docker/Dockerfile \
		--build-arg VERSION="$(VERSION)" --build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" --build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		--build-arg INTERNAL_NAME="$(INTERNAL_NAME)" --build-arg INTERNAL_ORG="$(INTERNAL_ORG)" \
		-t "$(REGISTRY):$(VERSION)" -t "$(REGISTRY):latest" .
	@./tests/docker_image.sh "$(REGISTRY):$(VERSION)"

clean:
	@if [ -d "$(BINDIR)" ]; then rm -r -- "$(BINDIR)"; fi
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi

help:
	@printf '%s\n' 'Targets:' '  build    Debug binaries for all platforms' '  test     Lint, scan, test, and check binaries' '  lint     Static analysis and format checks, no tests' '  release  Production binaries, source archive, and checksums' '  docker   Build the container image locally' '  clean    Remove project build output' '  help     Show this list'
