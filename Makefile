# fr0ntier - build helpers
# Author: dap <mail@davidalvarezp.com> - AGPL-3.0-only

VERSION ?= $(shell cat VERSION)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%d)
PKG     := github.com/davidalvarezp/fr0ntier/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
GOFLAGS := -trimpath
DIST    := dist

# Release editions: <edition>:<GOARCH>. Same source, one static binary each.
EDITIONS := arm:arm64 x64:amd64

.PHONY: all build build-arm build-x64 test vet fmt lint check-js dev docs docs-ref docs-serve release release-notes clean help

all: vet test build ## vet, test and build for the host

help: ## show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[32m%-14s\033[0m %s\n",$$1,$$2}'

build: ## build for the host architecture
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/fr0ntier ./cmd/fr0ntier

build-arm: ## ARM edition: arm64 / aarch64 (Raspberry Pi, ARM boards and servers)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/fr0ntier-arm ./cmd/fr0ntier

build-x64: ## x64 edition: x86-64 / amd64 (PCs, mini-PCs, virtual machines)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/fr0ntier-x64 ./cmd/fr0ntier

test: ## run unit tests
	go test ./...

vet: ## go vet for both editions (x64 and ARM)
	GOARCH=amd64 go vet ./...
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

release: ## build the ARM and x64 release tarballs + checksums into dist/
	rm -rf $(DIST) && mkdir -p $(DIST)
	set -e; for e in $(EDITIONS); do \
		ed=$${e%%:*}; arch=$${e##*:}; d=fr0ntier-v$(VERSION)-$$ed; \
		mkdir -p $(DIST)/$$d; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$$d/fr0ntier ./cmd/fr0ntier; \
		cp LICENSE NOTICE README.md CHANGELOG.md $(DIST)/$$d/; \
		tar -C $(DIST) --owner=0 --group=0 --numeric-owner -czf $(DIST)/$$d.tar.gz $$d; \
		rm -rf $(DIST)/$$d; \
	done
	cd $(DIST) && sha256sum *.tar.gz > checksums.txt

release-notes: ## extract the notes of $(VERSION) from CHANGELOG.md into dist/notes.md
	@mkdir -p $(DIST)
	@awk -v v="$(VERSION)" '/^## \[/{p = index($$0, "[" v "]") > 0; next} p' CHANGELOG.md > $(DIST)/changes.md
	@test -s $(DIST)/changes.md || { echo "no CHANGELOG entry for $(VERSION)"; exit 1; }
	@{ printf '## Downloads\n\n'; \
	   printf '| Edition | File | For |\n|---|---|---|\n'; \
	   printf '| **ARM** | `fr0ntier-v$(VERSION)-arm.tar.gz` | arm64 / aarch64: Raspberry Pi 3, 4 and 5, ARM boards and ARM servers |\n'; \
	   printf '| **x64** | `fr0ntier-v$(VERSION)-x64.tar.gz` | x86-64 / amd64: PCs, mini-PCs, appliances and virtual machines |\n\n'; \
	   printf 'Both editions are built from the same source and have the same features. The installer picks the right one automatically:\n\n'; \
	   printf '```bash\ngit clone https://github.com/davidalvarezp/fr0ntier.git\ncd fr0ntier && sudo ./install.sh\n```\n\n'; \
	   printf 'Verify a manual download with `sha256sum -c checksums.txt --ignore-missing`. Documentation: https://davidalvarezp.com/fr0ntier/docs\n\n'; \
	   cat $(DIST)/changes.md; } > $(DIST)/notes.md
	@rm -f $(DIST)/changes.md

clean: ## remove build output
	rm -rf bin $(DIST) site .fr0ntier-dev
