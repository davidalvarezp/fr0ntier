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

// frame is one level of the config editing stack.
type frame struct {
	label  string
	typ    reflect.Type // struct type of the object being edited
	coll   bool         // collection level (edit/delete)
	key    string       // key field for collections
	autoID bool
	get    func() []any   // collection accessor
	set    func([]any)    // collection mutator
	obj    map[string]any // object being edited (item or singleton)
	path   string         // section path (top level)
	cfg    bool           // created by a "config" command
}

type Session struct {
	env   Env
	t     *Term
	hist  []string
	stack []*frame
	work  map[string]any // working copy of the candidate during `config`
	host  string
}

func NewSession(env Env, t *Term) *Session {
	h, _ := os.Hostname()
	if c := env.Store.Running(); c != nil {
		h = c.System.Hostname
	}
	return &Session{env: env, t: t, host: h}
}

func (s *Session) prompt() string {
	if len(s.stack) == 0 {
		return s.host + " # "
	}
	return fmt.Sprintf("%s (%s) # ", s.host, s.stack[len(s.stack)-1].label)
}
