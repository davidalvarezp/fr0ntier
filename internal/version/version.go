// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package version exposes build metadata injected at link time.
package version

// Values are overridden with -ldflags "-X github.com/davidalvarezp/fr0ntier/internal/version.Version=...".
var (
	Version = "0.1.0-beta.1"
	Commit  = "dev"
	Date    = "unknown"
)

// Project identity. The author attribution ("fr0ntier | By dap") is required by
// the additional terms of the license (AGPL-3.0 section 7, see NOTICE).
const (
	Name       = "fr0ntier"
	Tagline    = "Lightweight next-generation firewall for ARM"
	Author     = "dap"
	AuthorURL  = "https://davidalvarezp.com"
	AuthorHost = "davidalvarezp.com" // plain-text form used by text interfaces
	Email      = "mail@davidalvarezp.com"
	Website    = "https://davidalvarezp.com/fr0ntier"
	Docs       = "https://davidalvarezp.github.io/fr0ntier"
	Repo       = "https://github.com/davidalvarezp/fr0ntier"
	License    = "AGPL-3.0-only"
)

// Attribution is the plain-text author credit shown by text interfaces.
const Attribution = "By " + Author + " (" + AuthorHost + ")"
