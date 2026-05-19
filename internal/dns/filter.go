// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package dns

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ListInfo describes a loaded blocklist.
type ListInfo struct {
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Domains int       `json:"domains"`
	Updated time.Time `json:"updated"`
	Error   string    `json:"error,omitempty"`
}

// Filter decides whether a name is blocked.
type Filter struct {
	mu      sync.RWMutex
	blocked map[string]uint16 // domain -> list index (+1); 0xffff = custom deny
	names   []string
	allow   map[string]bool
	allowW  []string
	deny    map[string]bool
	denyW   []string
	denyRe  []*regexp.Regexp
	allowRe []*regexp.Regexp
	info    []ListInfo
}
