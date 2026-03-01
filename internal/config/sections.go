// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// Section describes an addressable part of the configuration. The same
// registry drives the REST API, the web UI and the FortiOS-style CLI.
type Section struct {
	Path       string `json:"path"`
	CLI        string `json:"cli"`
	Key        string `json:"key"`
	Collection bool   `json:"collection"`
	AutoID     bool   `json:"auto_id"`
	Title      string `json:"title"`
}
