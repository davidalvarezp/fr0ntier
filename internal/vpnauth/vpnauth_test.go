// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package vpnauth

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/mail/mailtest"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

// fakeOVPN plays the OpenVPN side of the management interface.
type fakeOVPN struct {
	t     *testing.T
	conn  net.Conn
	lines chan string
	cid   int
}

// read drains the commands sent by the daemon (net.Pipe has no buffer).
func (f *fakeOVPN) read() {
	rd := bufio.NewReader(f.conn)
	for {
		l, err := rd.ReadString('\n')
		if err != nil {
			close(f.lines)
			return
		}
		f.lines <- l
	}
}

func (f *fakeOVPN) event(kind string, cid int, env map[string]string) {
	var b strings.Builder
	if kind == "ESTABLISHED" || kind == "DISCONNECT" {
		fmt.Fprintf(&b, ">CLIENT:%s,%d\r\n", kind, cid)
	} else {
		fmt.Fprintf(&b, ">CLIENT:%s,%d,1\r\n", kind, cid)
	}
	for k, v := range env {
		fmt.Fprintf(&b, ">CLIENT:ENV,%s=%s\r\n", k, v)
	}
	b.WriteString(">CLIENT:ENV,END\r\n")
	if _, err := f.conn.Write([]byte(b.String())); err != nil {
		f.t.Fatal(err)
	}
}

// reply reads the next authorisation command (skipping bytecount).
func (f *fakeOVPN) next() string {
	select {
	case l, ok := <-f.lines:
		if !ok {
			f.t.Fatal("management connection closed")
		}
		return l
	case <-time.After(5 * time.Second):
		f.t.Fatal("no reply from the authenticator")
	}
	return ""
}

func (f *fakeOVPN) reply() string {
	for {
		l := f.next()
		if strings.HasPrefix(l, "bytecount") {
			continue
		}
		if strings.HasPrefix(l, "client-auth ") {
			for {
				x := f.next()
				l += x
				if strings.TrimSpace(x) == "END" {
					break
				}
			}
		}
		return strings.TrimSpace(l)
	}
}

func (f *fakeOVPN) connect(user, pass string, extra map[string]string) string {
	f.cid++
	env := map[string]string{"username": user, "password": pass, "untrusted_ip": "203.0.113.7", "common_name": user, "IV_PLAT": "linux"}
	for k, v := range extra {
		env[k] = v
	}
	f.event("CONNECT", f.cid, env)
	return f.reply()
}

func setup(t *testing.T, mutate func(c *config.Config)) (*Manager, *fakeOVPN, *sysx.Dry) {
	t.Helper()
	c := config.Default()
	c.UserGroups = []config.UserGroup{{Name: "sales"}, {Name: "it-admins"}}
	c.OpenVPN = []config.OpenVPN{{Name: "ovpn1", Enabled: true, Mode: "server", Proto: "udp", Port: 1194, Network: "10.8.0.0/24",
		Auth: "password", SessionHours: 8, UserGroups: []string{"sales", "it-admins"}}}
	c.Users = []config.User{
		{Name: "ana", Enabled: true, Password: auth.HashPassword("Secret-123"), TwoFactor: "none", Groups: []string{"sales"}},
		{Name: "bob", Enabled: true, Password: auth.HashPassword("Secret-123"), TwoFactor: "totp", TOTPSecret: auth.NewTOTPSecret(), Groups: []string{"it-admins"}},
		{Name: "eve", Enabled: true, Password: auth.HashPassword("Secret-123"), TwoFactor: "none", Groups: []string{}},
		{Name: "old", Enabled: true, Password: auth.HashPassword("Secret-123"), TwoFactor: "none", Groups: []string{"sales"}, Expires: "2020-01-01"},
		{Name: "carl", Enabled: true, Password: auth.HashPassword("Secret-123"), TwoFactor: "email", Email: "carl@example.org", Groups: []string{"sales"},
			VPNAddress: "10.8.0.50"},
	}
	if mutate != nil {
		mutate(c)
	}
	p := paths.New(t.TempDir())
	_ = p.Ensure()
	dry := &sysx.Dry{}
	m := New(p, dry, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a, b := net.Pipe()
	used := false
	m.Dial = func(string) (net.Conn, error) {
		if used {
			return nil, io.EOF
		}
		used = true
		return a, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	m.Start(ctx)
	m.Configure(c)
	f := &fakeOVPN{t: t, conn: b, lines: make(chan string, 64)}
	go f.read()
	return m, f, dry
}

func TestPasswordLogin(t *testing.T) {
	m, f, dry := setup(t, nil)
	if r := f.connect("ana", "Secret-123", nil); r != "client-auth-nt 1 1" {
		t.Fatalf("got %q", r)
	}
	f.event("ESTABLISHED", 1, map[string]string{"ifconfig_pool_remote_ip": "10.8.0.2", "common_name": "ana"})
	time.Sleep(50 * time.Millisecond)
	ss := m.Sessions()
	if len(ss) != 1 || ss[0].User != "ana" || ss[0].VPNIP != "10.8.0.2" || !ss[0].Up {
		t.Fatalf("sessions %+v", ss)
	}
	if !strings.Contains(strings.Join(dry.Commands(), "\n"), "nft add element inet fr0ntier ug_sales { 10.8.0.2 }") {
		t.Fatalf("group set not updated: %v", dry.Commands())
	}
	f.event("DISCONNECT", 1, map[string]string{"bytes_received": "100", "bytes_sent": "200"})
	time.Sleep(50 * time.Millisecond)
	if len(m.Sessions()) != 0 || !strings.Contains(strings.Join(dry.Commands(), "\n"), "nft delete element inet fr0ntier ug_sales { 10.8.0.2 }") {
		t.Fatal("session not removed")
	}
}

func TestRejectionsAndLockout(t *testing.T) {
	m, f, _ := setup(t, func(c *config.Config) { c.Auth.LockoutAttempts = 3 })
	for _, tc := range []struct{ user, pass, why string }{
		{"nobody", "x", "unknown user"}, {"eve", "Secret-123", "allowed groups"}, {"old", "Secret-123", "expired"},
	} {
		if r := f.connect(tc.user, tc.pass, nil); !strings.HasPrefix(r, "client-deny") || !strings.Contains(r, tc.why) {
			t.Fatalf("%s: %q", tc.user, r)
		}
	}
	for i := 0; i < 3; i++ {
		f.connect("ana", "wrong", nil)
	}
	if r := f.connect("ana", "Secret-123", nil); !strings.Contains(r, "locked") {
		t.Fatalf("expected lockout, got %q", r)
	}
	m.Unlock("ana")
	if r := f.connect("ana", "Secret-123", nil); r != fmt.Sprintf("client-auth-nt %d 1", f.cid) {
		t.Fatalf("after unlock: %q", r)
	}
}

var reCRV1 = regexp.MustCompile(`CRV1:R,E:([0-9a-f]+):([A-Za-z0-9+/=]+):`)

func TestTOTPDynamicAndStaticChallenge(t *testing.T) {
	m, f, _ := setup(t, nil)
	secret := m.config().User("bob").TOTPSecret
	r := f.connect("bob", "Secret-123", nil)
	mm := reCRV1.FindStringSubmatch(r)
	if mm == nil {
		t.Fatalf("expected a dynamic challenge, got %q", r)
	}
	if u, _ := base64.StdEncoding.DecodeString(mm[2]); string(u) != "bob" {
		t.Fatalf("challenge user %q", u)
	}
	code, _ := auth.TOTPCode(secret, time.Now())
	if r := f.connect("bob", "CRV1::"+mm[1]+"::"+code, nil); !strings.HasPrefix(r, "client-auth") {
		t.Fatalf("challenge answer refused: %q", r)
	}
	// the same code cannot be used twice
	sc := "SCRV1:" + base64.StdEncoding.EncodeToString([]byte("Secret-123")) + ":" + base64.StdEncoding.EncodeToString([]byte(code))
	if r := f.connect("bob", sc, nil); !strings.HasPrefix(r, "client-deny") {
		t.Fatalf("replayed code accepted: %q", r)
	}
	// next time step via static challenge
	m.Now = func() time.Time { return time.Now().Add(30 * time.Second) }
	code2, _ := auth.TOTPCode(secret, time.Now().Add(30*time.Second))
	sc = "SCRV1:" + base64.StdEncoding.EncodeToString([]byte("Secret-123")) + ":" + base64.StdEncoding.EncodeToString([]byte(code2))
	if r := f.connect("bob", sc, nil); !strings.HasPrefix(r, "client-auth") {
		t.Fatalf("static challenge refused: %q", r)
	}
	// token re-authentication skips the password and the code
	if r := f.connect("bob", "SESS_ID_whatever", map[string]string{"session_state": "Authenticated"}); !strings.HasPrefix(r, "client-auth") {
		t.Fatalf("token refused: %q", r)
	}
	if r := f.connect("bob", "SESS_ID_whatever", map[string]string{"session_state": "Expired"}); !strings.HasPrefix(r, "client-deny") {
		t.Fatalf("expired token accepted: %q", r)
	}
}

func TestEmailCodeAndFixedAddress(t *testing.T) {
	smtp := mailtest.StartFake(t)
	host, port, _ := net.SplitHostPort(smtp.Addr)
	pn, _ := strconv.Atoi(port)
	_, f, _ := setup(t, func(c *config.Config) {
		c.Email = config.EmailServer{Enabled: true, Host: host, Port: pn, Security: "none", From: "fw@example.org"}
	})
	r := f.connect("carl", "Secret-123", nil)
	mm := reCRV1.FindStringSubmatch(r)
	if mm == nil || !strings.Contains(r, "c***@example.org") {
		t.Fatalf("expected e-mail challenge, got %q", r)
	}
	msg := <-smtp.Messages
	code := regexp.MustCompile(`code: (\d{6})`).FindStringSubmatch(strings.ReplaceAll(msg, "=\r\n", ""))
	if code == nil {
		t.Fatalf("no code in e-mail:\n%s", msg)
	}
	if r := f.connect("carl", "CRV1::"+mm[1]+"::000000", nil); !strings.HasPrefix(r, "client-deny") {
		t.Fatalf("wrong code accepted: %q", r)
	}
	r = f.connect("carl", "CRV1::"+mm[1]+"::"+code[1], nil)
	if !strings.HasPrefix(r, "client-auth") || !strings.Contains(r, "ifconfig-push 10.8.0.50 255.255.255.0") {
		t.Fatalf("expected acceptance with a fixed address, got %q", r)
	}
}

func TestCertificateMustMatchUser(t *testing.T) {
	_, f, _ := setup(t, func(c *config.Config) { c.OpenVPN[0].Auth = "certificate+password" })
	if r := f.connect("ana", "Secret-123", map[string]string{"common_name": "bob"}); !strings.Contains(r, "certificate does not belong") {
		t.Fatalf("got %q", r)
	}
	if r := f.connect("ana", "Secret-123", nil); !strings.HasPrefix(r, "client-auth") {
		t.Fatalf("got %q", r)
	}
}
