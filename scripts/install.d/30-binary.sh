#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# 30 - obtain the vixia binary: explicit file > GitHub release > local build.
step "Installing the Vixia binary"

tmpd="$(mktemp -d)"
got=""

if [[ -n "$VIXIA_BINARY" ]]; then
  [[ -x "$VIXIA_BINARY" ]] || die "--binary $VIXIA_BINARY is not executable"
  cp "$VIXIA_BINARY" "$tmpd/vixia"; got="file"
fi

if [[ -z "$got" && "$VIXIA_FROM_SOURCE" == 0 && "$VIXIA_VERSION" != "dev" ]]; then
  base="https://github.com/${VIXIA_REPO}/releases/download/v${VIXIA_VERSION}"
  tarball="vixia_${VIXIA_VERSION}_linux_${VIXIA_ARCH}.tar.gz"
  info "downloading release v${VIXIA_VERSION} (${VIXIA_ARCH})"
  if curl -fsSL --retry 3 -o "$tmpd/$tarball" "$base/$tarball" 2>>"$VIXIA_LOG" &&
     curl -fsSL --retry 3 -o "$tmpd/checksums.txt" "$base/checksums.txt" 2>>"$VIXIA_LOG"; then
    (cd "$tmpd" && grep " ${tarball}\$" checksums.txt | sha256sum -c --status) || die "checksum mismatch for $tarball"
    tar -xzf "$tmpd/$tarball" -C "$tmpd" vixia
    got="release"
    ok "release verified (sha256)"
  else
    warn "no published release for v${VIXIA_VERSION} - building from source"
  fi
fi

if [[ -z "$got" ]]; then
  if ! has go || ! go version | grep -qE 'go1\.(2[4-9]|[3-9][0-9])'; then
    [[ "$VIXIA_SKIP_PKGS" == 1 ]] && die "Go >= 1.24 is required to build from source"
    info "installing the Go toolchain (golang-go)"
    run apt-get install -y -q --no-install-recommends golang-go
  fi
  go version | grep -qE 'go1\.(2[4-9]|[3-9][0-9])' || die "Go >= 1.24 required, found: $(go version)"
  commit="$(git -C "$VIXIA_SRC" rev-parse --short HEAD 2>/dev/null || echo source)"
  info "compiling (this takes a few minutes on a Raspberry Pi)…"
  (
    cd "$VIXIA_SRC"
    export CGO_ENABLED=0 GOFLAGS=-trimpath GOCACHE="$tmpd/gocache" GOPATH="$tmpd/gopath"
    go build -ldflags "-s -w -X github.com/davidalvarezp/vixia/internal/version.Version=${VIXIA_VERSION} -X github.com/davidalvarezp/vixia/internal/version.Commit=${commit} -X github.com/davidalvarezp/vixia/internal/version.Date=$(date -u +%Y-%m-%d)" \
      -o "$tmpd/vixia" ./cmd/vixia
  ) >>"$VIXIA_LOG" 2>&1 || die "build failed (see $VIXIA_LOG)"
  got="source"
  ok "built from source ($commit)"
fi

if systemctl is-active --quiet vixia 2>/dev/null; then
  cp -a "$VIXIA_BIN" "$VIXIA_STATE/backups/vixia.previous" 2>/dev/null || true
fi
install -m 0755 "$tmpd/vixia" "$VIXIA_BIN"
ln -sf "$VIXIA_BIN" /usr/local/sbin/vixia 2>/dev/null || true
ok "installed $("$VIXIA_BIN" version | head -1) → $VIXIA_BIN"
rm -rf "$tmpd"
