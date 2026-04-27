// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package render

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/davidalvarezp/vixia/internal/config"
)

// NFLogGroup is the netlink log group used by every logging rule.
const NFLogGroup = 7310

var dayNames = map[string]string{"mon": "Monday", "tue": "Tuesday", "wed": "Wednesday", "thu": "Thursday", "fri": "Friday", "sat": "Saturday", "sun": "Sunday"}

type nftCtx struct {
	c    *config.Config
	b    *Bundle
	sets []string // set declarations
}

// MergeAddrs merges overlapping/adjacent items and returns nft elements.
func MergeAddrs(items []config.AddrItem) []string {
	type rng struct{ lo, hi netip.Addr }
	var rs []rng
	for _, it := range items {
		lo, hi := it.Bounds()
		rs = append(rs, rng{lo, hi})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo.Less(rs[j].lo) })
	var merged []rng
	for _, r := range rs {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			if !last.hi.Less(r.lo) || last.hi.Next() == r.lo {
				if last.hi.Less(r.hi) {
					last.hi = r.hi
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	var out []string
	for _, r := range merged {
		out = append(out, rangeString(r.lo, r.hi))
	}
	return out
}

func rangeString(lo, hi netip.Addr) string {
	if lo == hi {
		return lo.String()
	}
	for bits := 0; bits <= lo.BitLen(); bits++ {
		p := netip.PrefixFrom(lo, bits)
		if p.Masked().Addr() != lo {
			continue
		}
		_, h := config.AddrItem{Prefix: p}.Bounds()
		if h == hi {
			return p.String()
		}
	}
	return lo.String() + "-" + hi.String()
}

func mergePorts(ps []config.PortRange) []string {
	sort.Slice(ps, func(i, j int) bool { return ps[i].Lo < ps[j].Lo })
	var m []config.PortRange
	for _, p := range ps {
		if n := len(m); n > 0 && p.Lo <= m[n-1].Hi+1 {
			if p.Hi > m[n-1].Hi {
				m[n-1].Hi = p.Hi
			}
			continue
		}
		m = append(m, p)
	}
	var out []string
	for _, p := range m {
		out = append(out, p.String())
	}
	return out
}

func setExpr(elems []string) string {
	if len(elems) == 1 {
		return elems[0]
	}
	return "{ " + strings.Join(elems, ", ") + " }"
}

func ifaceMatch(dir string, devs []string, any bool) string {
	if any {
		return ""
	}
	if len(devs) == 1 {
		return dir + "name " + q(devs[0]) + " "
	}
	return dir + "name { " + quoteList(devs) + " } "
}
