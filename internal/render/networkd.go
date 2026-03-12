// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package render

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/davidalvarezp/vixia/internal/config"
)

const netDir = "/etc/systemd/network"

type netFile struct {
	sections []string
}

func (n *netFile) sec(name string, kv ...string) {
	var s strings.Builder
	fmt.Fprintf(&s, "[%s]\n", name)
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			continue
		}
		fmt.Fprintf(&s, "%s=%s\n", kv[i], kv[i+1])
	}
	n.sections = append(n.sections, s.String())
}

func (n *netFile) String() string {
	return "# " + header + "\n\n" + strings.Join(n.sections, "\n")
}

func itoa0(v int) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprint(v)
}
