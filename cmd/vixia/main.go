// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Command vixia is the single binary of the Vixia firewall.
//
//	vixia serve     management daemon (API, web UI, commit engine, monitoring)
//	vixia dns       DNS server (runs as its own unprivileged service)
//	vixia init      create the first configuration (used by install.sh)
//	vixia cli       FortiOS-style CLI on the local console / SSH
//	vixia console   rescue menu for HDMI / serial console
//	vixia passwd    reset an administrator password
//	vixia render    render a configuration into a directory (debug)
//	vixia version
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/davidalvarezp/vixia/internal/auth"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/dns"
	"github.com/davidalvarezp/vixia/internal/engine"
	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/pty"
	"github.com/davidalvarezp/vixia/internal/render"
	"github.com/davidalvarezp/vixia/internal/sysx"
	"github.com/davidalvarezp/vixia/internal/version"
)
