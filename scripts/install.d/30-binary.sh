#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 30 - obtain the fr0ntier binary: explicit file > GitHub release > local build.
step "Installing the fr0ntier binary"

tmpd="$(mktemp -d)"
got=""

if [[ -n "$FR0NTIER_BINARY" ]]; then
  [[ -x "$FR0NTIER_BINARY" ]] || die "--binary $FR0NTIER_BINARY is not executable"
  cp "$FR0NTIER_BINARY" "$tmpd/fr0ntier"; got="file"
fi

if [[ -z "$got" && "$FR0NTIER_FROM_SOURCE" == 0 && "$FR0NTIER_VERSION" != "dev" ]]; then
  base="https://github.com/${FR0NTIER_REPO}/releases/download/v${FR0NTIER_VERSION}"
  tarball="fr0ntier-v${FR0NTIER_VERSION}-${FR0NTIER_EDITION}.tar.gz"
  info "downloading release v${FR0NTIER_VERSION} (${FR0NTIER_EDITION} edition)"
  if curl -fsSL --retry 3 -o "$tmpd/$tarball" "$base/$tarball" 2>>"$FR0NTIER_LOG" &&
     curl -fsSL --retry 3 -o "$tmpd/checksums.txt" "$base/checksums.txt" 2>>"$FR0NTIER_LOG"; then
    (cd "$tmpd" && grep " ${tarball}\$" checksums.txt | sha256sum -c --status) || die "checksum mismatch for $tarball"
    tar -xzf "$tmpd/$tarball" -C "$tmpd" --strip-components=1 "fr0ntier-v${FR0NTIER_VERSION}-${FR0NTIER_EDITION}/fr0ntier"
    got="release"
    ok "release verified (sha256)"
  else
    warn "no published release for v${FR0NTIER_VERSION} - building from source"
  fi
fi

if [[ -z "$got" ]]; then
  if ! has go || ! go version | grep -qE 'go1\.(2[4-9]|[3-9][0-9])'; then
    [[ "$FR0NTIER_SKIP_PKGS" == 1 ]] && die "Go >= 1.24 is required to build from source"
    info "installing the Go toolchain (golang-go)"
    run apt-get install -y -q --no-install-recommends golang-go
  fi
  go version | grep -qE 'go1\.(2[4-9]|[3-9][0-9])' || die "Go >= 1.24 required, found: $(go version)"
  commit="$(git -C "$FR0NTIER_SRC" rev-parse --short HEAD 2>/dev/null || echo source)"
  info "compiling (a minute on x64, a few minutes on a Raspberry Pi)…"
  (
    cd "$FR0NTIER_SRC"
    export CGO_ENABLED=0 GOFLAGS=-trimpath GOCACHE="$tmpd/gocache" GOPATH="$tmpd/gopath"
    go build -ldflags "-s -w -X github.com/davidalvarezp/fr0ntier/internal/version.Version=${FR0NTIER_VERSION} -X github.com/davidalvarezp/fr0ntier/internal/version.Commit=${commit} -X github.com/davidalvarezp/fr0ntier/internal/version.Date=$(date -u +%Y-%m-%d)" \
      -o "$tmpd/fr0ntier" ./cmd/fr0ntier
  ) >>"$FR0NTIER_LOG" 2>&1 || die "build failed (see $FR0NTIER_LOG)"
  got="source"
  ok "built from source ($commit)"
fi

if systemctl is-active --quiet fr0ntier 2>/dev/null; then
  cp -a "$FR0NTIER_BIN" "$FR0NTIER_STATE/backups/fr0ntier.previous" 2>/dev/null || true
fi
install -m 0755 "$tmpd/fr0ntier" "$FR0NTIER_BIN"
ln -sf "$FR0NTIER_BIN" /usr/local/sbin/fr0ntier 2>/dev/null || true
ok "installed $("$FR0NTIER_BIN" version | head -1) → $FR0NTIER_BIN"
rm -rf "$tmpd"
