// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package version exposes build metadata injected at link time.
package version

// Values are overridden with -ldflags "-X github.com/davidalvarezp/vixia/internal/version.Version=...".
var (
	Version = "0.1.0-beta.1"
	Commit  = "dev"
	Date    = "unknown"
)

const (
	Name      = "Vixia"
	Author    = "dap"
	AuthorURL = "https://davidalvarezp.com"
	Email     = "mail@davidalvarezp.com"
	Repo      = "https://github.com/davidalvarezp/vixia"
	License   = "AGPL-3.0-only"
)
