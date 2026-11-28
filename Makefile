# fr0ntier - build helpers
# Author: dap <mail@davidalvarezp.com> - AGPL-3.0-only

VERSION ?= $(shell cat VERSION)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%d)
PKG     := github.com/davidalvarezp/fr0ntier/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
GOFLAGS := -trimpath
DIST    := dist

.PHONY: all build build-arm64 build-amd64 test vet fmt lint check-js dev docs docs-ref docs-serve release release-notes clean help

all: vet test build ## vet, test and build for the host

help: ## show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[32m%-14s\033[0m %s\n",$$1,$$2}'

build: ## build for the host architecture
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/fr0ntier ./cmd/fr0ntier

build-arm64: ## cross-compile for Raspberry Pi / ARM64
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/fr0ntier-linux-arm64 ./cmd/fr0ntier

build-amd64: ## cross-compile for x86-64 (development VMs)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/fr0ntier-linux-amd64 ./cmd/fr0ntier

test: ## run unit tests
	go test ./...

vet: ## go vet (host and arm64)
	go vet ./...
	GOARCH=arm64 go vet ./...

fmt: ## format Go code
	gofmt -s -w cmd internal tools

lint: vet check-js ## static checks (Go, JS, shell)
	@command -v shellcheck >/dev/null && shellcheck -x install.sh uninstall.sh scripts/lib/*.sh scripts/install.d/*.sh || echo "shellcheck not installed - skipped"

check-js: ## syntax-check the web UI modules
	@for f in internal/web/static/js/*.js internal/web/static/js/pages/*.js; do cp $$f /tmp/fr0ntier-check.mjs; node --check /tmp/fr0ntier-check.mjs || exit 1; done; echo "JS OK"

dev: ## run the daemon in dry-run development mode on https://127.0.0.1:8443
	go run ./cmd/fr0ntier serve --dev --listen 127.0.0.1:8443

docs-ref: ## regenerate the reference pages (configuration, API, CLI sections)
	go run ./tools/docgen

docs: ## build the documentation site
	mkdocs build --strict

docs-serve: ## serve the documentation locally
	mkdocs serve

release: ## build release tarballs + checksums into dist/
	rm -rf $(DIST) && mkdir -p $(DIST)
	for arch in arm64 amd64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/fr0ntier ./cmd/fr0ntier && \
		tar -C $(DIST) -czf $(DIST)/fr0ntier_$(VERSION)_linux_$$arch.tar.gz fr0ntier && rm $(DIST)/fr0ntier; \
	done
	cd $(DIST) && sha256sum *.tar.gz > checksums.txt

release-notes: ## extract the notes of $(VERSION) from CHANGELOG.md into dist/notes.md
	@mkdir -p $(DIST)
	@awk -v v="$(VERSION)" '/^## \[/{p = index($$0, "[" v "]") > 0; next} p' CHANGELOG.md > $(DIST)/notes.md
	@test -s $(DIST)/notes.md || { echo "no CHANGELOG entry for $(VERSION)"; exit 1; }

clean: ## remove build output
	rm -rf bin $(DIST) site .fr0ntier-dev
