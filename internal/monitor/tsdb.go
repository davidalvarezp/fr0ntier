// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package monitor implements Vixia's local observability stack: metric
// collectors, an embedded multi-resolution time-series store, firewall and
// flow logging, alerting and exporters to external systems.
package monitor

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/vixia/internal/sysx"
)

// Labels are metric dimensions.
type Labels map[string]string

func (l Labels) String() string {
	if len(l) == 0 {
		return ""
	}
	var k []string
	for x := range l {
		k = append(k, x)
	}
	sort.Strings(k)
	var p []string
	for _, x := range k {
		p = append(p, x+"="+l[x])
	}
	return strings.Join(p, ",")
}
