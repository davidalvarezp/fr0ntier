# fr0ntier - build helpers
# Author: dap <mail@davidalvarezp.com> - AGPL-3.0-only

VERSION ?= $(shell cat VERSION)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%d)
PKG     := github.com/davidalvarezp/fr0ntier/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
GOFLAGS := -trimpath
DIST    := dist
PUBKEY  := packaging/keys/release-signing.pub
# Files of a self-contained release bundle besides the binary: the same
# installer that is used from a git clone, so a bundle can install, upgrade
# (used by the built-in updater) and roll back on its own.
BUNDLE_FILES := VERSION LICENSE NOTICE README.md CHANGELOG.md install.sh uninstall.sh scripts packaging

# Release editions: <edition>:<GOARCH>. Same source, one static binary each.
EDITIONS := arm:arm64 x64:amd64

.PHONY: sign-key checksums image-x64 image-rpi all build build-arm build-x64 test vet fmt lint check-js dev docs docs-ref docs-serve release release-notes sign verify-release clean help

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

release: ## build the self-contained ARM and x64 bundles + checksums into dist/
	rm -rf $(DIST) && mkdir -p $(DIST)
	set -e; for e in $(EDITIONS); do \
		ed=$${e%%:*}; arch=$${e##*:}; d=fr0ntier-v$(VERSION)-$$ed; \
		mkdir -p $(DIST)/$$d; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$$d/fr0ntier ./cmd/fr0ntier; \
		cp -r $(BUNDLE_FILES) $(DIST)/$$d/; \
		rm -f $(DIST)/$$d/packaging/keys/*.go; \
		find $(DIST)/$$d -name '*.sh' -exec chmod 0755 {} +; \
		tar -C $(DIST) --owner=0 --group=0 --numeric-owner --sort=name --mtime="$(DATE) 00:00Z" -czf $(DIST)/$$d.tar.gz $$d; \
		rm -rf $(DIST)/$$d; \
	done
	@$(MAKE) --no-print-directory checksums

checksums: ## write dist/checksums.txt for every release file in dist/
	cd $(DIST) && sha256sum $$(ls *.tar.gz *.iso *.img.xz *.qcow2 2>/dev/null) > checksums.txt

image-x64: ## build the x64 ISO, IMG and qcow2 into dist/ (root, docker; after make release)
	image/build.sh x64 $(DIST)/fr0ntier-v$(VERSION)-x64.tar.gz $(DIST)

image-rpi: ## build the Raspberry Pi image into dist/ (root, docker, arm64 host; after make release)
	image/build.sh rpi $(DIST)/fr0ntier-v$(VERSION)-arm.tar.gz $(DIST)

sign: ## sign dist/checksums.txt with the Ed25519 key in $$FR0NTIER_SIGNING_KEY (PEM), if there is one
	@if [ -z "$$FR0NTIER_SIGNING_KEY" ]; then \
		if grep -q 'BEGIN PUBLIC KEY' $(PUBKEY); then echo "$(PUBKEY) is configured but FR0NTIER_SIGNING_KEY is not set (GitHub secret)"; exit 1; fi; \
		echo "no release signing key: dist/checksums.txt is published unsigned"; exit 0; \
	fi; \
	$(MAKE) --no-print-directory sign-key

sign-key:
	@test -n "$$FR0NTIER_SIGNING_KEY" || { echo "FR0NTIER_SIGNING_KEY is not set (GitHub secret)"; exit 1; }
	@grep -q 'BEGIN PUBLIC KEY' $(PUBKEY) || { echo "$(PUBKEY) is not configured: see docs/development/releasing.md"; exit 1; }
	@set -e; k=$$(mktemp); trap 'rm -f $$k' EXIT; chmod 600 $$k; printf '%s\n' "$$FR0NTIER_SIGNING_KEY" > $$k; \
		cd $(DIST) && sha256sum -c --quiet checksums.txt && \
		openssl pkeyutl -sign -inkey $$k -rawin -in checksums.txt | base64 -w0 > checksums.txt.sig
	@$(MAKE) --no-print-directory verify-release
	@echo "dist/checksums.txt signed"

verify-release: ## verify dist/checksums.txt.sig against packaging/keys/release-signing.pub
	@set -e; s=$$(mktemp); trap 'rm -f $$s' EXIT; base64 -d $(DIST)/checksums.txt.sig > $$s; \
		openssl pkeyutl -verify -pubin -inkey $(PUBKEY) -rawin -in $(DIST)/checksums.txt -sigfile $$s

release-notes: ## extract the notes of $(VERSION) from CHANGELOG.md into dist/notes.md
	@mkdir -p $(DIST)
	@awk -v v="$(VERSION)" '/^## \[/{p = index($$0, "[" v "]") > 0; next} p' CHANGELOG.md > $(DIST)/changes.md
	@test -s $(DIST)/changes.md || { echo "no CHANGELOG entry for $(VERSION)"; exit 1; }
	@{ printf '## Downloads\n\n'; \
	   printf '**Images** (recommended): a complete system with Debian 13, ready to boot.\n\n'; \
	   printf '| File | For |\n|---|---|\n'; \
	   printf '| `fr0ntier-v$(VERSION)-x64.iso` | Installer for PCs, mini-PCs and appliances (BIOS and UEFI, screen or serial console): write it to a USB stick |\n'; \
	   printf '| `fr0ntier-v$(VERSION)-x64.img.xz` | Ready-to-boot disk: write it to a USB stick, SSD or disk |\n'; \
	   printf '| `fr0ntier-v$(VERSION)-x64.qcow2` | Virtual machines (Proxmox, KVM, libvirt) |\n'; \
	   printf '| `fr0ntier-v$(VERSION)-arm-rpi.img.xz` | Raspberry Pi 3, 4, 400 and CM4: write it to the SD card (Raspberry Pi 5: use the script on Raspberry Pi OS Lite) |\n\n'; \
	   printf '**Bundles** for the script installation on Debian 13 (also used by the built-in updater):\n\n'; \
	   printf '| Edition | File | For |\n|---|---|---|\n'; \
	   printf '| **ARM** | `fr0ntier-v$(VERSION)-arm.tar.gz` | arm64 / aarch64: Raspberry Pi 3, 4 and 5, ARM boards and ARM servers |\n'; \
	   printf '| **x64** | `fr0ntier-v$(VERSION)-x64.tar.gz` | x86-64 / amd64: PCs, mini-PCs, appliances and virtual machines |\n\n'; \
	   printf '```bash\ngit clone https://github.com/davidalvarezp/fr0ntier.git\ncd fr0ntier && sudo ./install.sh\n```\n\n'; \
	   printf '`checksums.txt` lists the SHA-256 of every file. Verify a download with `sha256sum -c checksums.txt --ignore-missing`. Documentation: https://davidalvarezp.com/fr0ntier/docs\n\n'; \
	   cat $(DIST)/changes.md; } > $(DIST)/notes.md
	@rm -f $(DIST)/changes.md

clean: ## remove build output
	rm -rf bin $(DIST) site .fr0ntier-dev
