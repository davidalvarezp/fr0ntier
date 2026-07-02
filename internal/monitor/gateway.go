// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
)

// GatewayStatus is the health of a monitored WAN link.
type GatewayStatus struct {
	Iface    string  `json:"iface"`
	Target   string  `json:"target"`
	Up       bool    `json:"up"`
	RTT      float64 `json:"rtt_ms"`
	Loss     float64 `json:"loss_percent"`
	Failover bool    `json:"failover"`
	Demoted  bool    `json:"demoted"`
	Changed  int64   `json:"changed"`
}

type gwProbe struct {
	cfg     config.Interface
	results []float64 // rtt ms, -1 = lost
	status  GatewayStatus
	cancel  context.CancelFunc
}
