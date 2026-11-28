// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

// ParsePrefix decodes "fr:<chain>:<id>:<action>".
func ParsePrefix(p string) (chain, id, action string, ok bool) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "fr:") {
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

// RunNFLOG reads firewall log packets from an NFLOG netlink group.
func RunNFLOG(ctx context.Context, group uint16, out func(Event)) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	send := func(m []byte) error {
		return syscall.Sendto(fd, m, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
	}
	_ = send(nfulCfgMsg(group, syscall.AF_UNSPEC, nlAttr(nfulaCfgCmd, []byte{nfulnlCfgCmdUnbind})))
	if err := send(nfulCfgMsg(group, syscall.AF_UNSPEC, nlAttr(nfulaCfgCmd, []byte{nfulnlCfgCmdBind}))); err != nil {
		return err
	}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode[0:], 160)
	mode[4] = nfulnlCopyPacket
	if err := send(nfulCfgMsg(group, syscall.AF_UNSPEC, nlAttr(nfulaCfgMode, mode))); err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		syscall.Shutdown(fd, syscall.SHUT_RDWR)
	}()
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 1<<16)
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR || err == syscall.ENOBUFS {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if m.Header.Type == syscall.NLMSG_ERROR {
				if len(m.Data) >= 4 {
					if code := int32(binary.LittleEndian.Uint32(m.Data)); code != 0 && code != -int32(syscall.ENODEV) {
						return fmt.Errorf("nflog config error %d", -code)
					}
				}
				continue
			}
			if m.Header.Type != nfnlSubsysULOG<<8|nfulnlMsgPacket || len(m.Data) < 4 {
				continue
			}
			var prefix string
			var payload []byte
			var in, outIf int
			d := m.Data[4:]
			for len(d) >= 4 {
				l := int(*(*uint16)(unsafe.Pointer(&d[0])))
				t := *(*uint16)(unsafe.Pointer(&d[2])) & 0x3fff
				if l < 4 || l > len(d) {
					break
				}
				v := d[4:l]
				switch t {
				case nfulaPrefix:
					prefix = strings.TrimRight(string(v), "\x00")
				case nfulaPayload:
					payload = v
				case nfulaIfIndev:
					if len(v) >= 4 {
						in = int(binary.BigEndian.Uint32(v))
					}
				case nfulaIfOutdev:
					if len(v) >= 4 {
						outIf = int(binary.BigEndian.Uint32(v))
					}
				}
				al := (l + 3) &^ 3
				if al > len(d) {
					break
				}
				d = d[al:]
			}
			ev := firewallEvent(prefix)
			if ev == nil {
				continue
			}
			ev["in"], ev["out"] = ifNames.get(in), ifNames.get(outIf)
			PacketFields(payload, ev)
			out(ev)
		}
	}
	return nil
}

// ParseKmsgLine parses an iptables-style LOG line from /dev/kmsg.
func ParseKmsgLine(line string) Event {
	i := strings.Index(line, ";")
	if i < 0 {
		return nil
	}
	msg := line[i+1:]
	j := strings.Index(msg, "fr:")
	if j < 0 {
		return nil
	}
	msg = msg[j:]
	sp := strings.IndexByte(msg, ' ')
	if sp < 0 {
		return nil
	}
	ev := firewallEvent(msg[:sp])
	if ev == nil {
		return nil
	}
	for _, kv := range strings.Fields(msg[sp:]) {
		p := strings.SplitN(kv, "=", 2)
		if len(p) != 2 {
			continue
		}
		switch p[0] {
		case "IN":
			ev["in"] = p[1]
		case "OUT":
			ev["out"] = p[1]
		case "SRC":
			ev["src"] = p[1]
		case "DST":
			ev["dst"] = p[1]
		case "LEN":
			ev["len"], _ = strconv.Atoi(p[1])
		case "PROTO":
			ev["proto"] = strings.ToLower(p[1])
		case "SPT":
			ev["sport"], _ = strconv.Atoi(p[1])
		case "DPT":
			ev["dport"], _ = strconv.Atoi(p[1])
		case "TTL":
			ev["ttl"], _ = strconv.Atoi(p[1])
		}
	}
	return ev
}

// RunKmsg tails /dev/kmsg for kernel log based firewall logging.
func RunKmsg(ctx context.Context, out func(Event)) error {
	fh, err := os.Open("/dev/kmsg")
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); fh.Close() }()
	if _, err := fh.Seek(0, 2); err != nil {
		_ = err // seek to end is best effort
	}
	r := bufio.NewReaderSize(fh, 8192)
	for ctx.Err() == nil {
		line, err := r.ReadString('\n')
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if strings.Contains(err.Error(), "broken pipe") {
				continue
			}
			return err
		}
		if ev := ParseKmsgLine(line); ev != nil {
			out(ev)
		}
	}
	return nil
}
