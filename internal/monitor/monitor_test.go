// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package monitor

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestParseConntrack(t *testing.T) {
	l := "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.10.20 dst=1.1.1.1 sport=51234 dport=443 packets=10 bytes=2000 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51234 packets=12 bytes=8000 [ASSURED] mark=0 zone=0 use=2"
	s, ok := ParseConntrack(l)
	if !ok || s.Src != "192.168.10.20" || s.RDst != "203.0.113.2" || !s.SNAT || s.TxBytes != 2000 || s.RxBytes != 8000 || s.State != "ESTABLISHED" || !s.Assured {
		t.Fatalf("%+v", s)
	}
	s2, ok := ParseConntrack("udp      17 25 src=10.0.0.2 dst=9.9.9.9 sport=4000 dport=53 packets=1 bytes=60 src=9.9.9.9 dst=10.0.0.2 sport=53 dport=4000 packets=1 bytes=120 mark=0 use=1")
	if !ok || s2.Proto != "udp" || s2.DPort != 53 || s2.SNAT {
		t.Fatalf("%+v", s2)
	}
}

func TestKmsg(t *testing.T) {
	e := ParseKmsgLine("4,1234,5678,-;fr:fwd:12:accept IN=port2 OUT=port1 MAC=aa SRC=192.168.10.5 DST=8.8.8.8 LEN=60 TTL=63 PROTO=TCP SPT=40000 DPT=443 WINDOW=1")
	if e == nil || e["policy_id"] != 12 || e["dport"] != 443 || e["in"] != "port2" {
		t.Fatalf("%v", e)
	}
}

func TestTSDB(t *testing.T) {
	db := OpenDB(t.TempDir(), Retention{RawRes: 10, RawHours: 1, MinuteDays: 1, FiveMinDays: 1, HourDays: 1})
	now := time.Now().Truncate(10 * time.Second)
	for i := 0; i < 100; i++ {
		db.Add("x", Labels{"a": "b"}, now.Add(time.Duration(i-100)*10*time.Second), float64(i))
	}
	res, pts := db.Query(SeriesKey("x", Labels{"a": "b"}), now.Add(-500*time.Second), now, 600)
	if res != 10 || len(pts) == 0 || pts[len(pts)-2].V == nil || *pts[len(pts)-2].V != 99 {
		t.Fatalf("res=%d pts=%d", res, len(pts))
	}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	db2 := OpenDB(db.dir, db.ret)
	if db2.Count() != 1 {
		t.Fatal("reload failed")
	}
}

func TestNFLOG(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required")
	}
	rules := "table inet frtest {\n chain output {\n  type filter hook output priority 0; policy accept;\n  udp dport 9 log prefix \"fr:fwd:7:accept\" group 7399\n }\n}\n"
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("nft not usable: %s", out)
	}
	defer exec.Command("nft", "delete", "table", "inet", "frtest").Run()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := make(chan Event, 1)
	go func() {
		if err := RunNFLOG(ctx, 7399, func(e Event) { got <- e }); err != nil {
			t.Logf("nflog: %v", err)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	c, _ := net.Dial("udp", "127.0.0.1:9")
	c.Write([]byte("hello"))
	c.Close()
	select {
	case e := <-got:
		if e["policy_id"] != 7 || e["dport"] != 9 || e["proto"] != "udp" || e["dst"] != "127.0.0.1" {
			t.Fatalf("bad event %v", e)
		}
		t.Logf("NFLOG event: %v", e)
	case <-ctx.Done():
		t.Skip("no NFLOG event received (kernel module unavailable?)")
	}
}

func TestSyslogCEF(t *testing.T) {
	e := NewEvent("firewall", map[string]any{"action": "deny", "src": "1.2.3.4", "dst": "5.6.7.8", "dport": 22, "severity": "warning"})
	l := SyslogLine("cef", "fw", e)
	if !strings.Contains(l, "CEF:0|fr0ntier|fr0ntier Firewall|") || !strings.Contains(l, "dpt=22") || !strings.Contains(l, "act=deny") {
		t.Fatal(l)
	}
}

func TestParseProxyLog(t *testing.T) {
	ev, ok := ParseProxyLog(`<190>Nov 29 00:21:00 nginx: {"site":"nas","host":"nas.example.org","client":"203.0.113.9","status":502,"bytes":0}`)
	if !ok || ev.Stream() != "proxy" || ev["site"] != "nas" || ev["severity"] != "error" {
		t.Fatalf("%v %v", ok, ev)
	}
}
