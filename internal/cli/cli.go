// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/davidalvarezp/vixia/internal/analyze"
	"github.com/davidalvarezp/vixia/internal/auth"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/engine"
	"github.com/davidalvarezp/vixia/internal/hw"
	"github.com/davidalvarezp/vixia/internal/monitor"
	"github.com/davidalvarezp/vixia/internal/version"
)

// Env gives the CLI access to the firewall.
type Env struct {
	Store   *config.Store
	Engine  *engine.Engine
	Mon     *monitor.Monitor
	User    string
	Role    string
	Audit   func(user, cmd string)
	Backup  func() (string, error)
	Factory func(user string) error
}
