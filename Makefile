# Vixia - build helpers
# Author: dap <mail@davidalvarezp.com> - AGPL-3.0-only

VERSION ?= $(shell cat VERSION)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%d)
PKG     := github.com/davidalvarezp/vixia/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
GOFLAGS := -trimpath
DIST    := dist

.PHONY: all build build-arm64 build-amd64 test vet fmt lint check-js dev docs docs-serve release clean help

all: vet test build ## vet, test and build for the host

help: ## show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[32m%-14s\033[0m %s\n",$$1,$$2}'

build: ## build for the host architecture
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/vixia ./cmd/vixia

build-arm64: ## cross-compile for Raspberry Pi / ARM64
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/vixia-linux-arm64 ./cmd/vixia

build-amd64: ## cross-compile for x86-64 (development VMs)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/vixia-linux-amd64 ./cmd/vixia

test: ## run unit tests
	go test ./...
