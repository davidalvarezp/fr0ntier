// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/render"
)

// Monitor wires collectors, storage, logging, alerting and exporters.
type Monitor struct {
	Bus    *Bus
	DB     *DB
	Logs   *LogStore
	Coll   *Collector
	GW     *GatewayMonitor
	Alerts *Alerter
	Exp    *Exporters
	Talk   *Talkers

	p    *paths.Paths
	log  *slog.Logger
	dry  bool
	mu   sync.RWMutex
	cfg  *config.Config
	last []Sample
	sess []Session

	fwCancel   context.CancelFunc
	fwBackend  string
	flowCancel context.CancelFunc
	reconf     chan struct{}
}
