// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package dns

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// LogEntry is one query log line (also the format exported to SIEMs).
type LogEntry struct {
	TS       time.Time `json:"ts"`
	Stream   string    `json:"stream"`
	Client   string    `json:"client"`
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Status   string    `json:"status"` // forwarded cached local blocked refused failed
	Reason   string    `json:"reason,omitempty"`
	Rcode    string    `json:"rcode"`
	Upstream string    `json:"upstream,omitempty"`
	Ms       float64   `json:"ms"`
	Answer   string    `json:"answer,omitempty"`
	Proto    string    `json:"proto"`
}
