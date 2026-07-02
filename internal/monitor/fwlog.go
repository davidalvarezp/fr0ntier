// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Netlink / nfnetlink_log constants (linux/netfilter/nfnetlink_log.h).
const (
	nfnlSubsysULOG     = 4
	nfulnlMsgPacket    = 0
	nfulnlMsgConfig    = 1
	nfulaCfgCmd        = 1
	nfulaCfgMode       = 2
	nfulnlCfgCmdBind   = 1
	nfulnlCfgCmdUnbind = 2
	nfulnlCopyPacket   = 2
	nfulaPacketHdr     = 1
	nfulaIfIndev       = 4
	nfulaIfOutdev      = 5
	nfulaPayload       = 9
	nfulaPrefix        = 10
)

// ifName caches ifindex -> name lookups.
type ifName struct {
	mu sync.Mutex
	m  map[int]string
	at time.Time
}

func (c *ifName) get(i int) string {
	if i == 0 {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || time.Since(c.at) > time.Minute {
		c.m, c.at = map[int]string{}, time.Now()
	}
	if n, ok := c.m[i]; ok {
		return n
	}
	n := strconv.Itoa(i)
	if ifc, err := net.InterfaceByIndex(i); err == nil {
		n = ifc.Name
	}
	c.m[i] = n
	return n
}

var ifNames = &ifName{}

func nlAttr(typ uint16, data []byte) []byte {
	l := 4 + len(data)
	b := make([]byte, (l+3)&^3)
	binary.LittleEndian.PutUint16(b[0:], uint16(l))
	binary.LittleEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}
