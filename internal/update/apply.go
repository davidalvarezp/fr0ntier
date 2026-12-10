// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package update

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/paths"
)

// BinPath is where the installer puts the fr0ntier binary.
const BinPath = "/usr/local/bin/fr0ntier"

// InstallerCopy is the copy of the installed version's installer
// (written by install.sh), used to roll back.
const InstallerCopy = "/usr/share/fr0ntier/installer"

// Ops are the system operations of an installation (replaced in tests).
type Ops interface {
	// Installer runs `bash <dir>/install.sh args...`, logging to logPath.
	Installer(ctx context.Context, dir string, args []string, logPath string) error
	// Healthy waits until fr0ntier answers and reports the given version.
	Healthy(ctx context.Context, version string) error
	// Restart restarts the fr0ntier services (fallback rollback path).
	Restart(ctx context.Context) error
}

// Applier installs a downloaded bundle and rolls back on failure. It runs as
// root in its own systemd unit (`fr0ntier update apply`).
type Applier struct {
	P       *paths.Paths
	Ops     Ops
	Current string // version installed now
	Out     io.Writer
	Now     func() time.Time
}

func (a *Applier) logf(format string, args ...any) {
	if a.Out != nil {
		fmt.Fprintf(a.Out, format+"\n", args...)
	}
}

func (a *Applier) dir(name ...string) string {
	return a.P.StateFile(append([]string{"update"}, name...)...)
}

// lock takes an exclusive lock so only one installation runs at a time.
func (a *Applier) lock() (func(), error) {
	if err := os.MkdirAll(a.dir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(a.dir("apply.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another update is already running")
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// Apply installs version (downloaded into update/<version>/bundle).
func (a *Applier) Apply(ctx context.Context, version, user string) (*Result, error) {
	unlock, err := a.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	res := &Result{From: a.Current, To: version, User: user, Started: a.Now()}
	bundle := a.dir(version, "bundle")
	finish := func(err error) (*Result, error) {
		res.Finished = a.Now()
		res.OK = err == nil
		if err != nil {
			res.Error = err.Error()
		}
		st := LoadState(a.P)
		st.Last, st.Phase, st.Message = res, PhaseIdle, ""
		if res.OK {
			st.Downloaded = ""
			st.Message = fmt.Sprintf("updated from %s to %s", res.From, res.To)
			a.cleanup(version)
		} else if st.Downloaded == version {
			st.Phase = PhaseDownloaded
		}
		if serr := SaveState(a.P, st); serr != nil {
			a.logf("warning: cannot save the update state: %v", serr)
		}
		return res, err
	}
	if err := CheckBundle(bundle, version); err != nil {
		return finish(err)
	}
	a.logf("preparing the rollback copy of %s", a.Current)
	if err := a.snapshot(); err != nil {
		return finish(fmt.Errorf("cannot prepare the rollback copy: %w", err))
	}
	res.Log = a.dir("install-" + version + ".log")
	a.logf("installing %s (log: %s)", version, res.Log)
	err = a.Ops.Installer(ctx, bundle, []string{"--upgrade", "--yes", "--no-reboot"}, res.Log)
	if err == nil {
		a.logf("waiting for fr0ntier %s to come up", version)
		err = a.Ops.Healthy(ctx, version)
	}
	if err == nil {
		a.logf("fr0ntier %s is running", version)
		return finish(nil)
	}
	a.logf("installation failed: %v - rolling back to %s", err, a.Current)
	if rerr := a.restore(ctx); rerr != nil {
		a.logf("ROLLBACK FAILED: %v", rerr)
		return finish(fmt.Errorf("%v; rollback failed too: %v (see %s)", err, rerr, res.Log))
	}
	res.RolledBack = true
	a.logf("%s restored", a.Current)
	return finish(err)
}

// Rollback restores the version saved before the last update (manual).
func (a *Applier) Rollback(ctx context.Context, user string) (*Result, error) {
	unlock, err := a.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	b, err := os.ReadFile(a.dir("rollback", "VERSION"))
	if err != nil {
		return nil, errors.New("no previous version saved")
	}
	prev := strings.TrimSpace(string(b))
	res := &Result{From: a.Current, To: prev, User: user, Started: a.Now()}
	err = a.restore(ctx)
	res.Finished, res.OK, res.RolledBack = a.Now(), err == nil, err == nil
	if err != nil {
		res.Error = err.Error()
	}
	st := LoadState(a.P)
	st.Last, st.Phase = res, PhaseIdle
	st.Message = "manual rollback to " + prev
	_ = SaveState(a.P, st)
	return res, err
}

// snapshot saves what is needed to bring the current version back: the
// binary, its installer and the whole configuration directory.
func (a *Applier) snapshot() error {
	rb := a.dir("rollback")
	tmp := rb + ".new"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	if err := copyFile(a.P.Real(BinPath), filepath.Join(tmp, "fr0ntier"), 0o755); err != nil {
		return err
	}
	if st, err := os.Stat(a.P.Real(InstallerCopy)); err == nil && st.IsDir() {
		if err := copyTree(a.P.Real(InstallerCopy), filepath.Join(tmp, "installer")); err != nil {
			return err
		}
	}
	if err := tarDir(a.P.EtcFile(), filepath.Join(tmp, "etc.tar.gz")); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "VERSION"), []byte(a.Current+"\n"), 0o600); err != nil {
		return err
	}
	_ = os.RemoveAll(rb)
	return os.Rename(tmp, rb)
}

// restore brings back the snapshot: configuration first (a newer version may
// have migrated it), then binary, units and services through the saved
// installer, and finally checks that the old version answers.
func (a *Applier) restore(ctx context.Context) error {
	rb := a.dir("rollback")
	b, err := os.ReadFile(filepath.Join(rb, "VERSION"))
	if err != nil {
		return errors.New("no rollback copy")
	}
	prev := strings.TrimSpace(string(b))
	if err := untarDir(filepath.Join(rb, "etc.tar.gz"), a.P.EtcFile()); err != nil {
		return fmt.Errorf("restoring the configuration: %w", err)
	}
	logPath := a.dir("rollback-" + prev + ".log")
	if st, err := os.Stat(filepath.Join(rb, "installer", "install.sh")); err == nil && st.Mode().IsRegular() {
		if err := a.Ops.Installer(ctx, filepath.Join(rb, "installer"),
			[]string{"--upgrade", "--yes", "--no-reboot", "--skip-packages", "--binary", filepath.Join(rb, "fr0ntier")}, logPath); err != nil {
			return fmt.Errorf("re-installing %s: %w", prev, err)
		}
	} else {
		bin := a.P.Real(BinPath)
		if err := copyFile(filepath.Join(rb, "fr0ntier"), bin+".rollback", 0o755); err != nil {
			return err
		}
		if err := os.Rename(bin+".rollback", bin); err != nil {
			return err
		}
		if err := a.Ops.Restart(ctx); err != nil {
			return err
		}
	}
	return a.Ops.Healthy(ctx, prev)
}

// cleanup removes downloads of other versions after a successful update.
func (a *Applier) cleanup(keep string) {
	ents, _ := os.ReadDir(a.dir())
	for _, e := range ents {
		if e.IsDir() && ValidVersion(e.Name()) && e.Name() != keep {
			_ = os.RemoveAll(a.dir(e.Name()))
		}
	}
	_ = os.RemoveAll(a.dir(keep, "bundle"))
}

// ---------------------------------------------------------------- file helpers

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		t := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(t, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(p, t, info.Mode().Perm())
	})
}

// tarDir archives a directory (regular files, directories, symlinks) with
// owners and permissions, so the configuration comes back exactly.
func tarDir(src, dst string) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&os.ModeSymlink != 0 {
			if link, err = os.Readlink(p); err != nil {
				return err
			}
		} else if !info.Mode().IsRegular() && !info.IsDir() {
			return nil
		}
		h, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, in)
			in.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Sync()
}

// untarDir replaces the contents of dst with the archive made by tarDir.
func untarDir(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tmp := dst + ".restore"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	type owner struct {
		path     string
		uid, gid int
		mode     os.FileMode
	}
	var owners []owner
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe path %q in configuration backup", h.Name)
		}
		t := filepath.Join(tmp, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(t, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(t), 0o750); err != nil {
				return err
			}
			out, err := os.OpenFile(t, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.Symlink(h.Linkname, t); err != nil {
				return err
			}
			continue
		default:
			continue
		}
		owners = append(owners, owner{t, h.Uid, h.Gid, os.FileMode(h.Mode).Perm()})
	}
	for _, o := range owners {
		_ = os.Lchown(o.path, o.uid, o.gid)
		_ = os.Chmod(o.path, o.mode)
	}
	if st, err := os.Stat(dst); err == nil {
		_ = os.Chmod(tmp, st.Mode().Perm())
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			_ = os.Lchown(tmp, int(sys.Uid), int(sys.Gid))
		}
	}
	old := dst + ".old"
	_ = os.RemoveAll(old)
	if err := os.Rename(dst, old); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	return os.RemoveAll(old)
}
