// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Wire constants.
const (
	TypeA     = 1
	TypeNS    = 2
	TypeCNAME = 5
	TypeSOA   = 6
	TypePTR   = 12
	TypeMX    = 15
	TypeTXT   = 16
	TypeAAAA  = 28
	TypeSRV   = 33
	TypeOPT   = 41
	TypeHTTPS = 65
	TypeANY   = 255

	ClassIN = 1

	RcodeSuccess  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeNotImpl  = 4
	RcodeRefused  = 5
)

var typeNames = map[uint16]string{TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypePTR: "PTR", TypeMX: "MX",
	TypeTXT: "TXT", TypeAAAA: "AAAA", TypeSRV: "SRV", TypeOPT: "OPT", TypeHTTPS: "HTTPS", TypeANY: "ANY", 64: "SVCB", 43: "DS", 46: "RRSIG", 48: "DNSKEY"}

func TypeString(t uint16) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func TypeFromString(s string) uint16 {
	for k, v := range typeNames {
		if strings.EqualFold(v, s) {
			return k
		}
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(s), "TYPE"))
	return uint16(n)
}

var ErrShort = errors.New("dns: short message")

// Msg is a lightly parsed DNS message. Raw keeps the wire format so that
// forwarded answers are relayed byte-for-byte.
type Msg struct {
	Raw     []byte
	ID      uint16
	Flags   uint16
	QD, AN  uint16
	NS, AR  uint16
	QName   string // lowercase, no trailing dot
	QType   uint16
	QClass  uint16
	qEnd    int
	EDNS    uint16 // advertised UDP size (0 = no EDNS)
	DO      bool
	ttlOffs []int
	MinTTL  uint32
	Answers []RR
}

// RR is a decoded answer record (only the data we need).
type RR struct {
	Name string
	Type uint16
	TTL  uint32
	Data string
}

func (m *Msg) Rcode() int       { return int(m.Flags & 0xf) }
func (m *Msg) IsResponse() bool { return m.Flags&0x8000 != 0 }
func (m *Msg) Truncated() bool  { return m.Flags&0x0200 != 0 }

func readName(b []byte, off int) (string, int, error) {
	var labels []string
	ptr := 0
	end := -1
	for jumps := 0; ; {
		if off >= len(b) {
			return "", 0, ErrShort
		}
		l := int(b[off])
		switch {
		case l == 0:
			off++
			if end < 0 {
				end = off
			}
			return strings.ToLower(strings.Join(labels, ".")), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) {
				return "", 0, ErrShort
			}
			if end < 0 {
				end = off + 2
			}
			ptr = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			off = ptr
			jumps++
			if jumps > 20 {
				return "", 0, errors.New("dns: pointer loop")
			}
		default:
			off++
			if off+l > len(b) {
				return "", 0, ErrShort
			}
			labels = append(labels, string(b[off:off+l]))
			off += l
			if len(labels) > 127 {
				return "", 0, errors.New("dns: name too long")
			}
		}
	}
}

// Parse decodes the header, the first question, answers TTLs and EDNS.
func Parse(b []byte) (*Msg, error) {
	if len(b) < 12 {
		return nil, ErrShort
	}
	m := &Msg{Raw: b}
	m.ID = binary.BigEndian.Uint16(b[0:])
	m.Flags = binary.BigEndian.Uint16(b[2:])
	m.QD = binary.BigEndian.Uint16(b[4:])
	m.AN = binary.BigEndian.Uint16(b[6:])
	m.NS = binary.BigEndian.Uint16(b[8:])
	m.AR = binary.BigEndian.Uint16(b[10:])
	off := 12
	if m.QD > 0 {
		name, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		if n+4 > len(b) {
			return nil, ErrShort
		}
		m.QName = name
		m.QType = binary.BigEndian.Uint16(b[n:])
		m.QClass = binary.BigEndian.Uint16(b[n+2:])
		off = n + 4
		for i := 1; i < int(m.QD); i++ { // skip extra questions
			_, n, err := readName(b, off)
			if err != nil {
				return nil, err
			}
			off = n + 4
		}
	}
	m.qEnd = off
	m.MinTTL = 1 << 31
	total := int(m.AN) + int(m.NS) + int(m.AR)
	for i := 0; i < total; i++ {
		name, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		if n+10 > len(b) {
			return nil, ErrShort
		}
		t := binary.BigEndian.Uint16(b[n:])
		class := binary.BigEndian.Uint16(b[n+2:])
		ttl := binary.BigEndian.Uint32(b[n+4:])
		rdl := int(binary.BigEndian.Uint16(b[n+8:]))
		rd := n + 10
		if rd+rdl > len(b) {
			return nil, ErrShort
		}
		if t == TypeOPT {
			m.EDNS = class
			m.DO = ttl&0x8000 != 0
		} else {
			m.ttlOffs = append(m.ttlOffs, n+4)
			if ttl < m.MinTTL {
				m.MinTTL = ttl
			}
			if i < int(m.AN) {
				rr := RR{Name: name, Type: t, TTL: ttl}
				switch t {
				case TypeA:
					if rdl == 4 {
						rr.Data = netip.AddrFrom4([4]byte(b[rd : rd+4])).String()
					}
				case TypeAAAA:
					if rdl == 16 {
						rr.Data = netip.AddrFrom16([16]byte(b[rd : rd+16])).String()
					}
				case TypeCNAME, TypePTR, TypeNS:
					rr.Data, _, _ = readName(b, rd)
				}
				m.Answers = append(m.Answers, rr)
			}
		}
		off = rd + rdl
	}
	if m.MinTTL == 1<<31 {
		m.MinTTL = 0
	}
	return m, nil
}

// SetTTLs rewrites every TTL (except OPT) to ttl.
func (m *Msg) SetTTLs(ttl uint32) {
	for _, o := range m.ttlOffs {
		binary.BigEndian.PutUint32(m.Raw[o:], ttl)
	}
}

// AdjustTTLs subtracts age from all TTLs (floor 0).
func (m *Msg) AdjustTTLs(age uint32) {
	for _, o := range m.ttlOffs {
		t := binary.BigEndian.Uint32(m.Raw[o:])
		if t > age {
			t -= age
		} else {
			t = 0
		}
		binary.BigEndian.PutUint32(m.Raw[o:], t)
	}
}

func (m *Msg) SetID(id uint16) {
	m.ID = id
	binary.BigEndian.PutUint16(m.Raw[0:], id)
}

// ---------------------------------------------------------------- builder

func appendName(b []byte, name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return append(b, 0)
	}
	for _, l := range strings.Split(name, ".") {
		if len(l) > 63 {
			l = l[:63]
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// Answer is a record to synthesise.
type Answer struct {
	Name string
	Type uint16
	TTL  uint32
	Data string // textual rdata
}

func encodeRData(a Answer) ([]byte, error) {
	switch a.Type {
	case TypeA:
		ip, err := netip.ParseAddr(a.Data)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("bad A %q", a.Data)
		}
		v := ip.As4()
		return v[:], nil
	case TypeAAAA:
		ip, err := netip.ParseAddr(a.Data)
		if err != nil || !ip.Is6() {
			return nil, fmt.Errorf("bad AAAA %q", a.Data)
		}
		v := ip.As16()
		return v[:], nil
	case TypeCNAME, TypePTR, TypeNS:
		return appendName(nil, a.Data), nil
	case TypeMX:
		f := strings.Fields(a.Data)
		if len(f) != 2 {
			return nil, fmt.Errorf("bad MX")
		}
		p, _ := strconv.Atoi(f[0])
		return appendName(binary.BigEndian.AppendUint16(nil, uint16(p)), f[1]), nil
	case TypeSRV:
		f := strings.Fields(a.Data)
		if len(f) != 4 {
			return nil, fmt.Errorf("bad SRV")
		}
		var b []byte
		for _, x := range f[:3] {
			n, _ := strconv.Atoi(x)
			b = binary.BigEndian.AppendUint16(b, uint16(n))
		}
		return appendName(b, f[3]), nil
	case TypeTXT:
		var b []byte
		s := a.Data
		for len(s) > 0 {
			n := len(s)
			if n > 255 {
				n = 255
			}
			b = append(b, byte(n))
			b = append(b, s[:n]...)
			s = s[n:]
		}
		if len(b) == 0 {
			b = []byte{0}
		}
		return b, nil
	case TypeSOA:
		// Data: "mname rname serial refresh retry expire minimum"
		f := strings.Fields(a.Data)
		if len(f) != 7 {
			return nil, fmt.Errorf("bad SOA")
		}
		b := appendName(nil, f[0])
		b = appendName(b, f[1])
		for _, x := range f[2:] {
			n, _ := strconv.ParseUint(x, 10, 32)
			b = binary.BigEndian.AppendUint32(b, uint32(n))
		}
		return b, nil
	}
	return nil, fmt.Errorf("unsupported type %d", a.Type)
}

// Reply builds a response to q with the given rcode and records.
func Reply(q *Msg, rcode int, answers []Answer, authority []Answer) []byte {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], q.ID)
	flags := uint16(0x8000) | (q.Flags & 0x7800) | (q.Flags & 0x0100) | 0x0080 | uint16(rcode&0xf)
	if len(answers) > 0 && rcode == RcodeSuccess {
		flags |= 0x0400 // authoritative for local data
	}
	binary.BigEndian.PutUint16(b[2:], flags)
	qd := uint16(0)
	if q.QD > 0 && q.qEnd > 12 {
		b = append(b, q.Raw[12:q.qEnd]...)
		qd = 1
	}
	var an, ns uint16
	for li, list := range [][]Answer{answers, authority} {
		for _, a := range list {
			rd, err := encodeRData(a)
			if err != nil {
				continue
			}
			b = appendName(b, a.Name)
			b = binary.BigEndian.AppendUint16(b, a.Type)
			b = binary.BigEndian.AppendUint16(b, ClassIN)
			b = binary.BigEndian.AppendUint32(b, a.TTL)
			b = binary.BigEndian.AppendUint16(b, uint16(len(rd)))
			b = append(b, rd...)
			if li == 1 {
				ns++
			} else {
				an++
			}
		}
	}
	var ar uint16
	if q.EDNS > 0 {
		b = append(b, 0, 0, TypeOPT, 0x04, 0xd0, 0, 0, 0, 0, 0, 0) // OPT, udp 1232
		ar = 1
	}
	binary.BigEndian.PutUint16(b[4:], qd)
	binary.BigEndian.PutUint16(b[6:], an)
	binary.BigEndian.PutUint16(b[8:], ns)
	binary.BigEndian.PutUint16(b[10:], ar)
	return b
}

// Truncate returns a header+question response with TC set.
func Truncate(resp []byte, q *Msg) []byte {
	m, err := Parse(resp)
	if err != nil {
		return Reply(q, RcodeServFail, nil, nil)
	}
	out := append([]byte{}, resp[:m.qEnd]...)
	binary.BigEndian.PutUint16(out[2:], m.Flags|0x0200)
	binary.BigEndian.PutUint16(out[6:], 0)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}

// NewQuery builds a recursive query.
func NewQuery(id uint16, name string, qtype uint16, edns bool) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100)
	binary.BigEndian.PutUint16(b[4:], 1)
	b = appendName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, ClassIN)
	if edns {
		binary.BigEndian.PutUint16(b[10:], 1)
		b = append(b, 0, 0, TypeOPT, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	}
	return b
}

// ReverseName converts an IP into its in-addr.arpa / ip6.arpa name.
func ReverseName(ip netip.Addr) string {
	if ip.Is4() {
		v := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", v[3], v[2], v[1], v[0])
	}
	v := ip.As16()
	var s []string
	for i := 15; i >= 0; i-- {
		s = append(s, fmt.Sprintf("%x", v[i]&0xf), fmt.Sprintf("%x", v[i]>>4))
	}
	return strings.Join(s, ".") + ".ip6.arpa"
}
