// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
)

// ActiveAlert is a firing or pending alert instance.
type ActiveAlert struct {
	Rule      string    `json:"rule"`
	Series    string    `json:"series"`
	Labels    Labels    `json:"labels"`
	Severity  string    `json:"severity"`
	State     string    `json:"state"` // pending, firing
	Value     float64   `json:"value"`
	Threshold float64   `json:"threshold"`
	Operator  string    `json:"operator"`
	Since     time.Time `json:"since"`
	FiredAt   time.Time `json:"fired_at,omitempty"`
}

type Alerter struct {
	mu        sync.Mutex
	rules     []config.Alert
	notifiers map[string]config.Notifier
	active    map[string]*ActiveAlert
	history   []ActiveAlert
	events    func(Event)
	log       *slog.Logger
	host      string
}

func NewAlerter(log *slog.Logger, events func(Event)) *Alerter {
	h, _ := os.Hostname()
	return &Alerter{active: map[string]*ActiveAlert{}, notifiers: map[string]config.Notifier{}, events: events, log: log, host: h}
}

func (a *Alerter) Configure(c *config.Config) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rules = c.Monitoring.Alerts
	a.notifiers = map[string]config.Notifier{}
	for _, n := range c.Monitoring.Notifiers {
		a.notifiers[n.Name] = n
	}
	keep := map[string]bool{}
	for _, r := range a.rules {
		keep[r.Name] = r.Enabled
	}
	for k, v := range a.active {
		if !keep[v.Rule] {
			delete(a.active, k)
		}
	}
}
