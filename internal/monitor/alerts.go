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
