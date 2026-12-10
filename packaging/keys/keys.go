// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package keys embeds the public key that signs fr0ntier releases.
//
// release-signing.pub is an Ed25519 public key in PEM (SubjectPublicKeyInfo)
// format. Every release publishes checksums.txt together with
// checksums.txt.sig (base64 of the raw Ed25519 signature of checksums.txt).
// The installer verifies it with openssl and the built-in updater with Go,
// so a release can only be installed if it was signed with the matching
// private key, which is kept outside the repository.
package keys

import _ "embed"

//go:embed release-signing.pub
var ReleaseSigning []byte
