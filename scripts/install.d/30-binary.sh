#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 30 - obtain the fr0ntier binary: explicit file > release bundle > verified GitHub release > local build.
step "Installing the fr0ntier binary"

tmpd="$(mktemp -d)"
got=""

# Release signature: mandatory when the release key is configured in
# packaging/keys (a release without checksums.txt.sig is refused); otherwise
# the download is checked against the SHA-256 of checksums.txt only.
pub="$FR0NTIER_SRC/packaging/keys/release-signing.pub"
signed=0
grep -q 'BEGIN PUBLIC KEY' "$pub" 2>/dev/null && signed=1

# verify_release DIR: checksums.txt.sig must be a valid Ed25519 signature of
# checksums.txt made with the release key.
verify_release() {
  local dir="$1"
  has openssl || die "openssl is required to verify the release signature"
  base64 -d "$dir/checksums.txt.sig" >"$dir/checksums.sig.bin" 2>/dev/null || die "malformed release signature"
  openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$dir/checksums.txt" -sigfile "$dir/checksums.sig.bin" >>"$FR0NTIER_LOG" 2>&1 ||
    die "INVALID release signature - refusing to install (possible tampering)"
}

if [[ -n "$FR0NTIER_BINARY" ]]; then
  [[ -x "$FR0NTIER_BINARY" ]] || die "--binary $FR0NTIER_BINARY is not executable"
  cp "$FR0NTIER_BINARY" "$tmpd/fr0ntier"; got="file"
elif [[ "$FR0NTIER_FROM_SOURCE" == 0 && -x "$FR0NTIER_SRC/fr0ntier" && ! -d "$FR0NTIER_SRC/cmd" ]]; then
  # running from an extracted release bundle: the binary sits next to install.sh
  cp "$FR0NTIER_SRC/fr0ntier" "$tmpd/fr0ntier"; got="bundle"
fi

if [[ -z "$got" && "$FR0NTIER_FROM_SOURCE" == 0 && "$FR0NTIER_VERSION" != "dev" ]]; then
  base="https://github.com/${FR0NTIER_REPO}/releases/download/v${FR0NTIER_VERSION}"
  tarball="fr0ntier-v${FR0NTIER_VERSION}-${FR0NTIER_EDITION}.tar.gz"
  info "downloading release v${FR0NTIER_VERSION} (${FR0NTIER_EDITION} edition)"
  if curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$tmpd/$tarball" "$base/$tarball" 2>>"$FR0NTIER_LOG" &&
     curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$tmpd/checksums.txt" "$base/checksums.txt" 2>>"$FR0NTIER_LOG"; then
    if [[ "$signed" == 1 ]]; then
      curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$tmpd/checksums.txt.sig" "$base/checksums.txt.sig" 2>>"$FR0NTIER_LOG" ||
        die "release v${FR0NTIER_VERSION} has no signature (checksums.txt.sig) - refusing to install"
      verify_release "$tmpd"
    fi
    (cd "$tmpd" && grep " ${tarball}\$" checksums.txt | sha256sum -c --status) || die "checksum mismatch for $tarball"
    tar -xzf "$tmpd/$tarball" -C "$tmpd" --strip-components=1 "fr0ntier-v${FR0NTIER_VERSION}-${FR0NTIER_EDITION}/fr0ntier"
    got="release"
    if [[ "$signed" == 1 ]]; then ok "release verified (Ed25519 signature + sha256)"; else ok "release verified (sha256)"; fi
  else
    warn "no published release for v${FR0NTIER_VERSION} - building from source"
  fi
fi

if [[ -z "$got" ]]; then
  [[ -d "$FR0NTIER_SRC/cmd" ]] || die "no binary and no source code to build (use a git clone or a release bundle)"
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

"$tmpd/fr0ntier" version >/dev/null 2>&1 || die "the new fr0ntier binary does not run on this system"
if [[ -x "$FR0NTIER_BIN" ]]; then
  cp -a "$FR0NTIER_BIN" "$FR0NTIER_STATE/backups/fr0ntier.previous" 2>/dev/null || true
fi
install -m 0755 "$tmpd/fr0ntier" "$FR0NTIER_BIN.new"
mv -f "$FR0NTIER_BIN.new" "$FR0NTIER_BIN"
ln -sf "$FR0NTIER_BIN" /usr/local/sbin/fr0ntier 2>/dev/null || true
ok "installed $("$FR0NTIER_BIN" version | head -1) → $FR0NTIER_BIN ($got)"
rm -rf "$tmpd"
