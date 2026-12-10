// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

type tarEntry struct {
	name, body string
	mode       int64
	typ        byte
}

func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body)), Typeflag: e.typ}
		if e.typ == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if h.Typeflag == tar.TypeSymlink {
			h.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func bundle(t *testing.T, ver, ed string) []byte {
	top := fmt.Sprintf("fr0ntier-v%s-%s/", ver, ed)
	return makeTarGz(t, []tarEntry{
		{name: top, typ: tar.TypeDir, mode: 0o755},
		{name: top + "VERSION", body: ver + "\n", mode: 0o644},
		{name: top + "fr0ntier", body: "#!/bin/sh\necho fr0ntier " + ver + "\n", mode: 0o755},
		{name: top + "install.sh", body: "#!/bin/bash\nexit 0\n", mode: 0o755},
		{name: top + "scripts/lib/common.sh", body: "# lib\n", mode: 0o644},
	})
}

func keypair(t *testing.T) (ed25519.PrivateKey, []byte) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// fakeGitHub serves a release list and its assets over TLS.
type fakeGitHub struct {
	srv   *httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	rels  []map[string]any
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	f := &fakeGitHub{files: map[string][]byte{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path == "/releases" {
			if r.Header.Get("User-Agent") == "" {
				http.Error(w, "no UA", 403)
				return
			}
			json.NewEncoder(w).Encode(f.rels)
			return
		}
		b, ok := f.files[strings.TrimPrefix(r.URL.Path, "/dl/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// publish adds a signed release with the bundles of both editions.
func (f *fakeGitHub) publish(t *testing.T, ver string, pre bool, priv ed25519.PrivateKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var sums strings.Builder
	assets := []map[string]any{}
	for _, ed := range []string{"arm", "x64"} {
		name := BundleName(ver, ed)
		b := bundle(t, ver, ed)
		f.files[ver+"/"+name] = b
		s := sha256.Sum256(b)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(s[:]), name)
		assets = append(assets, map[string]any{"name": name, "browser_download_url": f.srv.URL + "/dl/" + ver + "/" + name})
	}
	f.files[ver+"/checksums.txt"] = []byte(sums.String())
	f.files[ver+"/checksums.txt.sig"] = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sums.String()))) + "\n")
	for _, a := range []string{"checksums.txt", "checksums.txt.sig"} {
		assets = append(assets, map[string]any{"name": a, "browser_download_url": f.srv.URL + "/dl/" + ver + "/" + a})
	}
	f.rels = append(f.rels, map[string]any{"tag_name": "v" + ver, "name": "fr0ntier v" + ver, "body": "notes " + ver,
		"html_url": "https://example.org/v" + ver, "prerelease": pre, "draft": false, "published_at": time.Now().Format(time.RFC3339), "assets": assets})
}

// dropAsset removes a file from every published release.
func (f *fakeGitHub) dropAsset(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rels {
		var keep []map[string]any
		for _, a := range r["assets"].([]map[string]any) {
			if a["name"] != name {
				keep = append(keep, a)
			}
		}
		r["assets"] = keep
	}
}

func newTestManager(t *testing.T, gh *fakeGitHub, pub []byte, current string) (*Manager, *[]map[string]any) {
	p := paths.New(t.TempDir())
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	m := New(p, sysx.Exec{}, nil, current, "x64", pub)
	m.API, m.Client = gh.srv.URL, gh.srv.Client()
	var mu sync.Mutex
	events := &[]map[string]any{}
	m.Publish = func(f map[string]any) { mu.Lock(); *events = append(*events, f); mu.Unlock() }
	return m, events
}

func TestCheckPicksNewestOfTheChannel(t *testing.T) {
	priv, pub := keypair(t)
	gh := newFakeGitHub(t)
	gh.publish(t, "1.0.1", false, priv)
	gh.publish(t, "1.0.3", false, priv)
	gh.publish(t, "1.1.0-beta.1", true, priv)
	gh.rels = append(gh.rels, map[string]any{"tag_name": "v9.9.9", "draft": true}, map[string]any{"tag_name": "nightly"})
	m, events := newTestManager(t, gh, pub, "1.0.2")
	st, err := m.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Available || st.Latest.Version != "1.0.3" || st.Latest.Notes != "notes 1.0.3" {
		t.Fatalf("stable channel: %+v", st.Latest)
	}
	m.Configure(&config.Config{System: config.System{Update: config.UpdateSettings{AutoCheck: true, Channel: "beta"}}})
	st, _ = m.Check(context.Background())
	if st.Latest.Version != "1.1.0-beta.1" || !st.Latest.Prerelease {
		t.Fatalf("beta channel: %+v", st.Latest)
	}
	if len(*events) != 2 || (*events)[0]["event"] != "update-available" {
		t.Fatalf("events: %v", *events)
	}
	// up to date: nothing available, no new event
	m2, ev2 := newTestManager(t, gh, pub, "1.0.3")
	st, _ = m2.Check(context.Background())
	if st.Available || len(*ev2) != 0 {
		t.Fatalf("up to date reported as available: %+v %v", st, *ev2)
	}
}

func TestDownloadVerifiesSignatureAndChecksum(t *testing.T) {
	priv, pub := keypair(t)
	gh := newFakeGitHub(t)
	gh.publish(t, "1.0.3", false, priv)
	m, _ := newTestManager(t, gh, pub, "1.0.2")
	if _, err := m.Download(context.Background()); err == nil {
		t.Fatal("download without a check must fail")
	}
	m.Check(context.Background())
	st, err := m.Download(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Phase != PhaseDownloaded || st.Downloaded != "1.0.3" {
		t.Fatalf("state %+v", st.State)
	}
	fi, err := os.Stat(m.P.StateFile("update", "1.0.3", "bundle", "fr0ntier"))
	if err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("binary not extracted executable: %v", err)
	}
	if b, _ := os.ReadFile(m.P.StateFile("update", "state.json")); !strings.Contains(string(b), `"downloaded": "1.0.3"`) {
		t.Fatalf("state not persisted: %s", b)
	}

	// tampered bundle: signature is fine but the sha256 does not match
	gh.files["1.0.3/"+BundleName("1.0.3", "x64")] = bundle(t, "1.0.3-evil", "x64")
	m2, _ := newTestManager(t, gh, pub, "1.0.2")
	m2.Check(context.Background())
	if _, err := m2.Download(context.Background()); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("tampered bundle accepted: %v", err)
	}

	// checksums signed by somebody else
	other, _ := keypair(t)
	gh2 := newFakeGitHub(t)
	gh2.publish(t, "1.0.3", false, other)
	m3, _ := newTestManager(t, gh2, pub, "1.0.2")
	m3.Check(context.Background())
	if _, err := m3.Download(context.Background()); err == nil || !strings.Contains(err.Error(), "INVALID release signature") {
		t.Fatalf("foreign signature accepted: %v", err)
	}

	// a build without a key still checks the sha256 (gh serves the tampered bundle)
	m4, _ := newTestManager(t, gh, []byte("# not configured"), "1.0.2")
	m4.Check(context.Background())
	if _, err := m4.Download(context.Background()); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("unsigned build accepted a tampered bundle: %v", err)
	}
	if m4.Status().SigningKey {
		t.Fatal("status reports a key")
	}
}

func TestUnsignedReleases(t *testing.T) {
	priv, pub := keypair(t)
	gh := newFakeGitHub(t)
	gh.publish(t, "1.0.3", false, priv)
	gh.dropAsset("checksums.txt.sig")

	// a build without a key installs unsigned releases (sha256 only)
	m, _ := newTestManager(t, gh, []byte("# not configured"), "1.0.2")
	m.Check(context.Background())
	st, err := m.Download(context.Background())
	if err != nil || st.Downloaded != "1.0.3" {
		t.Fatalf("unsigned download: %v %+v", err, st.State)
	}

	// a build with a key refuses a release without signature
	m2, _ := newTestManager(t, gh, pub, "1.0.2")
	m2.Check(context.Background())
	if _, err := m2.Download(context.Background()); err == nil || !strings.Contains(err.Error(), "checksums.txt.sig") {
		t.Fatalf("signed build accepted an unsigned release: %v", err)
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	top := "fr0ntier-v1.0.3-x64/"
	cases := map[string][]tarEntry{
		"traversal": {{name: top + "../../etc/cron.d/x", body: "x", mode: 0o644}},
		"absolute":  {{name: "/etc/passwd", body: "x", mode: 0o644}},
		"other top": {{name: "evil/VERSION", body: "x", mode: 0o644}},
		"symlink":   {{name: top + "link", typ: tar.TypeSymlink}},
	}
	for name, ents := range cases {
		dst := t.TempDir()
		if err := Extract(bytes.NewReader(makeTarGz(t, ents)), strings.TrimSuffix(top, "/"), dst); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fakeOps records installer runs and fails on demand.
type fakeOps struct {
	runs          []string
	failInstall   bool
	unhealthy     map[string]bool
	breakEtcOnRun bool
	p             *paths.Paths
}

func (o *fakeOps) Installer(ctx context.Context, dir string, args []string, logPath string) error {
	o.runs = append(o.runs, filepath.Base(dir)+" "+strings.Join(args, " "))
	os.WriteFile(logPath, []byte("log"), 0o600)
	if o.breakEtcOnRun && filepath.Base(dir) == "bundle" {
		os.WriteFile(o.p.EtcFile("running.json"), []byte(`{"schema":99}`), 0o600)
	}
	if o.failInstall && filepath.Base(dir) == "bundle" {
		return errors.New("apt failed")
	}
	return nil
}
func (o *fakeOps) Healthy(ctx context.Context, v string) error {
	if o.unhealthy[v] {
		return errors.New("not healthy")
	}
	return nil
}
func (o *fakeOps) Restart(ctx context.Context) error { o.runs = append(o.runs, "restart"); return nil }

func setupInstalled(t *testing.T) *paths.Paths {
	p := paths.New(t.TempDir())
	p.Ensure()
	os.MkdirAll(filepath.Dir(p.Real(BinPath)), 0o755)
	os.WriteFile(p.Real(BinPath), []byte("old binary"), 0o755)
	os.MkdirAll(p.Real(InstallerCopy+"/scripts/lib"), 0o755)
	os.WriteFile(p.Real(InstallerCopy+"/install.sh"), []byte("#!/bin/bash\n"), 0o755)
	os.WriteFile(p.EtcFile("running.json"), []byte(`{"schema":3}`), 0o600)
	os.MkdirAll(p.EtcFile("wireguard"), 0o750)
	os.WriteFile(p.EtcFile("wireguard", "wg0.key"), []byte("secret"), 0o600)
	// a downloaded, extracted 1.0.3 bundle
	b := bundle(t, "1.0.3", "x64")
	if err := Extract(bytes.NewReader(b), "fr0ntier-v1.0.3-x64", p.StateFile("update", "1.0.3", "bundle")); err != nil {
		t.Fatal(err)
	}
	SaveState(p, State{Phase: PhaseDownloaded, Downloaded: "1.0.3"})
	return p
}

func TestApplySuccess(t *testing.T) {
	p := setupInstalled(t)
	ops := &fakeOps{p: p}
	a := &Applier{P: p, Ops: ops, Current: "1.0.2", Now: time.Now}
	res, err := a.Apply(context.Background(), "1.0.3", "admin")
	if err != nil || !res.OK || res.RolledBack {
		t.Fatalf("apply: %+v %v", res, err)
	}
	if len(ops.runs) != 1 || ops.runs[0] != "bundle --upgrade --yes --no-reboot" {
		t.Fatalf("runs %v", ops.runs)
	}
	st := LoadState(p)
	if st.Phase != PhaseIdle || st.Last == nil || !st.Last.OK || st.Downloaded != "" {
		t.Fatalf("state %+v", st)
	}
	if b, _ := os.ReadFile(p.StateFile("update", "rollback", "VERSION")); strings.TrimSpace(string(b)) != "1.0.2" {
		t.Fatal("rollback copy missing")
	}
	if _, err := os.Stat(p.StateFile("update", "1.0.3", "bundle")); !os.IsNotExist(err) {
		t.Fatal("bundle not cleaned up")
	}
	// the daemon reports the result once
	m := New(p, sysx.Exec{}, nil, "1.0.3", "x64", nil)
	var ev []map[string]any
	m.Publish = func(f map[string]any) { ev = append(ev, f) }
	m.ReportLast()
	m.ReportLast()
	if len(ev) != 1 || ev[0]["severity"] != "info" {
		t.Fatalf("report %v", ev)
	}
}

func TestApplyFailureRollsBackConfigurationAndVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		ops  *fakeOps
	}{
		{"installer fails", &fakeOps{failInstall: true, breakEtcOnRun: true}},
		{"new version unhealthy", &fakeOps{unhealthy: map[string]bool{"1.0.3": true}, breakEtcOnRun: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := setupInstalled(t)
			tc.ops.p = p
			a := &Applier{P: p, Ops: tc.ops, Current: "1.0.2", Now: time.Now}
			res, err := a.Apply(context.Background(), "1.0.3", "admin")
			if err == nil || res.OK || !res.RolledBack {
				t.Fatalf("result %+v err %v", res, err)
			}
			want := "installer --upgrade --yes --no-reboot --skip-packages --binary " + p.StateFile("update", "rollback", "fr0ntier")
			if len(tc.ops.runs) != 2 || tc.ops.runs[1] != want {
				t.Fatalf("runs %v", tc.ops.runs)
			}
			if b, _ := os.ReadFile(p.EtcFile("running.json")); string(b) != `{"schema":3}` {
				t.Fatalf("configuration not restored: %s", b)
			}
			fi, err := os.Stat(p.EtcFile("wireguard", "wg0.key"))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("secret file not restored with its mode: %v %v", err, fi)
			}
			st := LoadState(p)
			if st.Last == nil || st.Last.OK || !st.Last.RolledBack || st.Phase != PhaseDownloaded {
				t.Fatalf("state %+v", st)
			}
		})
	}
}

func TestRollbackWithoutInstallerCopyRestoresBinary(t *testing.T) {
	p := setupInstalled(t)
	os.RemoveAll(p.Real(InstallerCopy))
	ops := &fakeOps{p: p, unhealthy: map[string]bool{"1.0.3": true}}
	a := &Applier{P: p, Ops: ops, Current: "1.0.2", Now: time.Now}
	os.WriteFile(p.Real(BinPath), []byte("old binary"), 0o755)
	if _, err := a.Apply(context.Background(), "1.0.3", "admin"); err == nil {
		t.Fatal("expected failure")
	}
	if b, _ := os.ReadFile(p.Real(BinPath)); string(b) != "old binary" || ops.runs[len(ops.runs)-1] != "restart" {
		t.Fatalf("binary %q runs %v", b, ops.runs)
	}
}

func TestOnlyOneApplyAtATime(t *testing.T) {
	p := setupInstalled(t)
	a := &Applier{P: p, Ops: &fakeOps{p: p}, Current: "1.0.2", Now: time.Now}
	unlock, err := a.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := a.Apply(context.Background(), "1.0.3", "x"); err == nil {
		t.Fatal("second apply was not refused")
	}
}

func TestInstallDryRunSimulates(t *testing.T) {
	priv, pub := keypair(t)
	gh := newFakeGitHub(t)
	gh.publish(t, "1.0.3", false, priv)
	m, _ := newTestManager(t, gh, pub, "1.0.2")
	m.Run = &sysx.Dry{}
	if _, err := m.Install(context.Background(), "admin"); err == nil {
		t.Fatal("install before download accepted")
	}
	m.Check(context.Background())
	if _, err := m.Download(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := m.Install(context.Background(), "admin")
	if err != nil || st.Phase != PhaseInstalling {
		t.Fatalf("%+v %v", st.State, err)
	}
	if _, err := m.Check(context.Background()); err == nil {
		t.Fatal("check accepted while installing")
	}
}
