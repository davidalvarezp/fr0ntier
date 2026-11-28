// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package monitor

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
)

// ParseProxyLog decodes a syslog datagram sent by nginx ("<PRI>TIMESTAMP
// nginx: {json}") into an event of the "proxy" stream.
func ParseProxyLog(line string) (Event, bool) {
	i := strings.Index(line, "{")
	if i < 0 {
		return nil, false
	}
	var f map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(line[i:])), &f) != nil {
		return nil, false
	}
	sev := "info"
	if st, ok := f["status"].(float64); ok {
		switch {
		case st >= 500:
			sev = "error"
		case st >= 400:
			sev = "notice"
		}
	}
	f["severity"] = sev
	return NewEvent("proxy", f), true
}

// runProxyLog receives the reverse proxy access log over a unix datagram
// socket (nginx "access_log syslog:server=unix:...").
func (m *Monitor) runProxyLog(ctx context.Context, path string) {
	_ = os.Remove(path)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		m.log.Warn("reverse proxy log socket", "err", err)
		return
	}
	_ = os.Chmod(path, 0o666) // nginx workers run as www-data
	go func() { <-ctx.Done(); conn.Close() }()
	buf := make([]byte, 64*1024)
	for {
		n, _, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		if ev, ok := ParseProxyLog(string(buf[:n])); ok {
			m.Publish(ev)
		}
	}
}
