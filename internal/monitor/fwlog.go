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

func nfulCfgMsg(group uint16, family uint8, attrs ...[]byte) []byte {
	body := []byte{family, 0, 0, 0}
	binary.BigEndian.PutUint16(body[2:], group)
	for _, a := range attrs {
		body = append(body, a...)
	}
	h := make([]byte, 16)
	binary.LittleEndian.PutUint32(h[0:], uint32(16+len(body)))
	binary.LittleEndian.PutUint16(h[4:], nfnlSubsysULOG<<8|nfulnlMsgConfig)
	binary.LittleEndian.PutUint16(h[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	binary.LittleEndian.PutUint32(h[8:], uint32(time.Now().UnixNano()))
	return append(h, body...)
}

// ParsePrefix decodes "vx:<chain>:<id>:<action>".
func ParsePrefix(p string) (chain, id, action string, ok bool) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "vx:") {
		return "", "", "", false
	}
	f := strings.Split(p[3:], ":")
	if len(f) != 3 {
		return "", "", "", false
	}
	return f[0], f[1], f[2], true
}

// PacketFields decodes the L3/L4 header of a logged packet.
func PacketFields(pkt []byte, ev Event) {
	if len(pkt) < 1 {
		return
	}
	var proto int
	var l4 []byte
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return
		}
		ihl := int(pkt[0]&0xf) * 4
		ev["src"] = netip.AddrFrom4([4]byte(pkt[12:16])).String()
		ev["dst"] = netip.AddrFrom4([4]byte(pkt[16:20])).String()
		ev["len"] = int(binary.BigEndian.Uint16(pkt[2:]))
		ev["ttl"] = int(pkt[8])
		ev["family"] = "ipv4"
		proto = int(pkt[9])
		if len(pkt) > ihl {
			l4 = pkt[ihl:]
		}
	case 6:
		if len(pkt) < 40 {
			return
		}
		ev["src"] = netip.AddrFrom16([16]byte(pkt[8:24])).String()
		ev["dst"] = netip.AddrFrom16([16]byte(pkt[24:40])).String()
		ev["len"] = int(binary.BigEndian.Uint16(pkt[4:])) + 40
		ev["family"] = "ipv6"
		proto = int(pkt[6])
		l4 = pkt[40:]
	default:
		return
	}
	switch proto {
	case 6:
		ev["proto"] = "tcp"
		if len(l4) >= 14 {
			ev["sport"] = int(binary.BigEndian.Uint16(l4[0:]))
			ev["dport"] = int(binary.BigEndian.Uint16(l4[2:]))
			fl := l4[13]
			var s []string
			for i, n := range []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG"} {
				if fl&(1<<i) != 0 {
					s = append(s, n)
				}
			}
			ev["tcp_flags"] = strings.Join(s, ",")
		}
	case 17:
		ev["proto"] = "udp"
		if len(l4) >= 4 {
			ev["sport"] = int(binary.BigEndian.Uint16(l4[0:]))
			ev["dport"] = int(binary.BigEndian.Uint16(l4[2:]))
		}
	case 1, 58:
		ev["proto"] = map[int]string{1: "icmp", 58: "icmpv6"}[proto]
		if len(l4) >= 2 {
			ev["icmp_type"] = int(l4[0])
			ev["icmp_code"] = int(l4[1])
		}
	default:
		ev["proto"] = strconv.Itoa(proto)
	}
}

func firewallEvent(prefix string) Event {
	chain, id, action, ok := ParsePrefix(prefix)
	if !ok {
		return nil
	}
	ev := NewEvent("firewall", map[string]any{"chain": chain, "action": action})
	switch chain {
	case "fwd":
		if id == "default" {
			ev["policy"] = "implicit-deny"
		} else {
			ev["policy_id"], _ = strconv.Atoi(id)
		}
	case "in":
		ev["policy"] = "local-in-" + id
	case "dnat":
		ev["dnat_id"], _ = strconv.Atoi(id)
	}
	if action == "deny" || action == "reject" {
		ev["severity"] = "warning"
	} else {
		ev["severity"] = "info"
	}
	return ev
}
