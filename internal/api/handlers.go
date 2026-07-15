// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/davidalvarezp/vixia/internal/analyze"
	"github.com/davidalvarezp/vixia/internal/auth"
	"github.com/davidalvarezp/vixia/internal/cli"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/engine"
	"github.com/davidalvarezp/vixia/internal/hw"
	"github.com/davidalvarezp/vixia/internal/qr"
	"github.com/davidalvarezp/vixia/internal/render"
	"github.com/davidalvarezp/vixia/internal/version"
)

// ---------------------------------------------------------------- auth

func (s *Server) authRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "version": version.Version})
	})
	mux.HandleFunc("GET /api/v1/meta/public", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Running()
		writeJSON(w, 200, map[string]any{"name": version.Name, "version": version.Version, "banner": c.System.LoginBanner,
			"repo": version.Repo, "license": version.License, "author": version.Author, "author_url": version.AuthorURL})
	})
	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if !s.isTrusted(r) {
			fail(w, http.StatusForbidden, errors.New("administrative access is not allowed from this address"))
			return
		}
		var req struct{ Username, Password, TOTP string }
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
		sess, err := s.Auth.Login(strings.ToLower(strings.TrimSpace(req.Username)), req.Password, req.TOTP, remoteIP(r))
		if err != nil {
			code := http.StatusUnauthorized
			if errors.Is(err, auth.ErrTOTP) {
				writeJSON(w, 401, map[string]any{"error": err.Error(), "totp_required": true})
				return
			}
			if errors.Is(err, auth.ErrLocked) {
				code = http.StatusTooManyRequests
			}
			s.Mon.Publish(newAudit("login-failed", req.Username, remoteIP(r), "warning"))
			fail(w, code, err)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "vixia_sid", Value: sess.ID, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		s.Mon.Publish(newAudit("login", sess.User, remoteIP(r), "info"))
		writeJSON(w, 200, map[string]any{"user": sess.User, "role": sess.Role, "csrf": sess.CSRF, "must_change": s.Auth.MustChange(sess.User)})
	})
	mux.HandleFunc("POST /api/v1/auth/logout", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("vixia_sid"); err == nil {
			s.Auth.Logout(c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: "vixia_sid", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true})
		writeJSON(w, 200, map[string]string{"status": "bye"})
	}))
	mux.HandleFunc("GET /api/v1/auth/me", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		ss := sessionOf(r)
		u, _ := s.Auth.User(ss.User)
		writeJSON(w, 200, map[string]any{"user": ss.User, "role": ss.Role, "csrf": ss.CSRF, "must_change": u.MustChange,
			"totp_enabled": u.TOTPEnabled, "timeout_min": int(s.Auth.Timeout.Minutes()), "hostname": s.Store.Running().System.Hostname,
			"version": version.Version})
	}))
	mux.HandleFunc("POST /api/v1/auth/password", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Old, New string }
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
		ss := sessionOf(r)
		if ss.Token {
			fail(w, 400, errors.New("tokens cannot change passwords"))
			return
		}
		if err := s.Auth.SetPassword(ss.User, req.Old, req.New, false); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "password-changed", nil)
		writeJSON(w, 200, map[string]string{"status": "changed"})
	}))
	mux.HandleFunc("POST /api/v1/auth/totp/setup", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		secret, uri, err := s.Auth.TOTPBegin(sessionOf(r).User)
		if err != nil {
			fail(w, 400, err)
			return
		}
		svg, _ := qr.SVG(uri)
		writeJSON(w, 200, map[string]string{"secret": secret, "uri": uri, "qr_svg": svg})
	}))
	mux.HandleFunc("POST /api/v1/auth/totp/confirm", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Code string }
		_ = readJSON(r, &req)
		if err := s.Auth.TOTPConfirm(sessionOf(r).User, req.Code); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "totp-enabled", nil)
		writeJSON(w, 200, map[string]string{"status": "enabled"})
	}))
	mux.HandleFunc("POST /api/v1/auth/totp/disable", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Auth.TOTPDisable(sessionOf(r).User); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "totp-disabled", nil)
		writeJSON(w, 200, map[string]string{"status": "disabled"})
	}))
	// administrators
	mux.HandleFunc("GET /api/v1/users", s.authed("read", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Auth.Users()) }))
	mux.HandleFunc("POST /api/v1/users", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Username, Role, Password, Comment string }
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
		if err := s.Auth.CreateUser(req.Username, req.Role, req.Password, req.Comment, true, false); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "user-created", map[string]any{"target": req.Username, "role": req.Role})
		writeJSON(w, 201, map[string]string{"status": "created"})
	}))
	mux.HandleFunc("PUT /api/v1/users/{name}", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Role     string
			Comment  string
			Disabled bool
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
		if err := s.Auth.UpdateUser(r.PathValue("name"), req.Role, req.Comment, req.Disabled); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "user-updated", map[string]any{"target": r.PathValue("name")})
		writeJSON(w, 200, map[string]string{"status": "updated"})
	}))
	mux.HandleFunc("DELETE /api/v1/users/{name}", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("name") == sessionOf(r).User {
			fail(w, 400, errors.New("you cannot delete yourself"))
			return
		}
		if err := s.Auth.DeleteUser(r.PathValue("name")); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "user-deleted", map[string]any{"target": r.PathValue("name")})
		writeJSON(w, 200, map[string]string{"status": "deleted"})
	}))
	mux.HandleFunc("POST /api/v1/users/{name}/password", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Password string }
		_ = readJSON(r, &req)
		if err := s.Auth.SetPassword(r.PathValue("name"), "", req.Password, true); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "password-reset", map[string]any{"target": r.PathValue("name")})
		writeJSON(w, 200, map[string]string{"status": "reset"})
	}))
	mux.HandleFunc("POST /api/v1/users/{name}/totp/disable", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Auth.TOTPDisable(r.PathValue("name")); err != nil {
			fail(w, 400, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "disabled"})
	}))
	mux.HandleFunc("GET /api/v1/tokens", s.authed("super", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Auth.Tokens()) }))
	mux.HandleFunc("POST /api/v1/tokens", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string
			Role string
			Days int
		}
		_ = readJSON(r, &req)
		clear, t, err := s.Auth.CreateToken(sessionOf(r).User, req.Name, req.Role, req.Days)
		if err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(r, "token-created", map[string]any{"name": req.Name, "role": req.Role})
		writeJSON(w, 201, map[string]any{"token": clear, "info": t})
	}))
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Auth.DeleteToken(r.PathValue("id")); err != nil {
			fail(w, 404, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "deleted"})
	}))
	mux.HandleFunc("GET /api/v1/sessions", s.authed("super", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Auth.Sessions()) }))
}

// ---------------------------------------------------------------- configuration

func (s *Server) configRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/meta/sections", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, config.Sections)
	}))
	mux.HandleFunc("GET /api/v1/meta/template", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, config.Template(r.URL.Query().Get("path")))
	}))
	mux.HandleFunc("GET /api/v1/meta/options", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Candidate()
		names := func(f func(add func(string))) []string {
			out := []string{}
			f(func(n string) { out = append(out, n) })
			return out
		}
		writeJSON(w, 200, map[string]any{
			"interfaces": c.AllInterfaces(),
			"physical": names(func(a func(string)) {
				for _, i := range c.Interfaces {
					a(i.Name)
				}
			}),
			"zones": names(func(a func(string)) {
				for _, z := range c.Zones {
					a(z.Name)
				}
			}),
			"addresses": names(func(a func(string)) {
				for _, x := range c.Addresses {
					a(x.Name)
				}
				for _, x := range c.AddressGroups {
					a(x.Name)
				}
			}),
			"services": names(func(a func(string)) {
				for _, x := range c.Services {
					a(x.Name)
				}
				for _, x := range c.ServiceGroups {
					a(x.Name)
				}
			}),
			"schedules": names(func(a func(string)) {
				a("always")
				for _, x := range c.Schedules {
					a(x.Name)
				}
			}),
			"notifiers": names(func(a func(string)) {
				for _, x := range c.Monitoring.Notifiers {
					a(x.Name)
				}
			}),
		})
	}))
	mux.HandleFunc("GET /api/v1/config", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Candidate()
		if r.URL.Query().Get("source") == "running" {
			c = s.Store.Running()
		}
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vixia-%s-%s.json"`, c.System.Hostname, time.Now().Format("20060102-1504")))
		}
		writeJSON(w, 200, c)
	}))
	mux.HandleFunc("POST /api/v1/config/import", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		c, err := config.Parse(b)
		if err != nil {
			fail(w, 400, fmt.Errorf("invalid configuration file: %w", err))
			return
		}
		errs, err := s.Store.ReplaceCandidate(sessionOf(r).User, c, "import")
		if err != nil {
			fail(w, 409, err)
			return
		}
		if len(errs) > 0 {
			fail(w, 422, errs)
			return
		}
		s.audit(r, "config-imported", nil)
		writeJSON(w, 200, map[string]string{"status": "loaded into candidate"})
	}))
	mux.HandleFunc("GET /api/v1/config/{section}", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Candidate()
		if r.URL.Query().Get("source") == "running" {
			c = s.Store.Running()
		}
		v, err := config.Get(c, r.PathValue("section"))
		if err != nil {
			fail(w, 404, err)
			return
		}
		writeJSON(w, 200, v)
	}))
	mutate := func(kind string) http.HandlerFunc {
		return s.authed("write", func(w http.ResponseWriter, r *http.Request) {
			op := config.Op{Kind: kind, Path: r.PathValue("section"), Key: r.PathValue("key")}
			if kind != "delete" {
				var body map[string]any
				if err := readJSON(r, &body); err != nil {
					fail(w, 400, err)
					return
				}
				op.Item = body
				if kind == "move" {
					op.Before, _ = body["before"].(string)
					op.After, _ = body["after"].(string)
				}
			}
			if kind == "replace" {
				if sec, ok := config.SectionByPath(op.Path); ok && !sec.Collection {
					op.Kind = "update"
				}
			}
			key, verrs, err := s.Store.Mutate(sessionOf(r).User, op)
			if err != nil {
				fail(w, 400, err)
				return
			}
			if len(verrs) > 0 {
				fail(w, 422, verrs)
				return
			}
			s.audit(r, "config-"+kind, map[string]any{"section": op.Path, "key": key})
			writeJSON(w, 200, map[string]any{"status": "ok", "key": key})
		})
	}
	mux.HandleFunc("PUT /api/v1/config/{section}", mutate("replace"))
	mux.HandleFunc("POST /api/v1/config/{section}", mutate("create"))
	mux.HandleFunc("PUT /api/v1/config/{section}/{key}", mutate("update"))
	mux.HandleFunc("DELETE /api/v1/config/{section}/{key}", mutate("delete"))
	mux.HandleFunc("POST /api/v1/config/{section}/{key}/move", mutate("move"))

	// ---- commit workflow
	mux.HandleFunc("GET /api/v1/commit/status", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		av, _ := s.Store.ActiveVersion()
		changes := config.Diff(s.Store.Running(), s.Store.Candidate())
		writeJSON(w, 200, map[string]any{"dirty": len(changes) > 0, "changes": len(changes), "journal": s.Store.Journal(),
			"lock": s.Store.Lock(), "pending": s.Engine.Pending(), "active": av, "server_time": time.Now().UTC(),
			"settings": s.Store.Running().System.Commit})
	}))
	mux.HandleFunc("GET /api/v1/commit/preview", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		pv, err := s.Engine.Preview()
		if err != nil {
			fail(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{"preview": pv, "findings": analyze.Analyze(s.Store.Candidate(), s.Mon.Coll.PolicyHits())})
	}))
	mux.HandleFunc("POST /api/v1/commit", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Comment    string `json:"comment"`
			ConfirmMin int    `json:"confirm_min"`
		}
		_ = readJSON(r, &req)
		res, err := s.Engine.Commit(engine.CommitOptions{User: sessionOf(r).User, Comment: req.Comment, ConfirmMin: req.ConfirmMin})
		if err != nil {
			fail(w, 409, err)
			return
		}
		s.audit(r, "commit", map[string]any{"version": res.Version.ID, "comment": req.Comment, "confirm_min": req.ConfirmMin})
		writeJSON(w, 200, res)
	}))
	mux.HandleFunc("POST /api/v1/commit/confirm", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Engine.Confirm(sessionOf(r).User); err != nil {
			fail(w, 409, err)
			return
		}
		s.audit(r, "commit-confirmed", nil)
		writeJSON(w, 200, map[string]string{"status": "confirmed"})
	}))
	mux.HandleFunc("POST /api/v1/commit/discard", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Store.Discard(sessionOf(r).User); err != nil {
			fail(w, 409, err)
			return
		}
		s.audit(r, "candidate-discarded", nil)
		writeJSON(w, 200, map[string]string{"status": "discarded"})
	}))
	mux.HandleFunc("POST /api/v1/commit/lock", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Comment string }
		_ = readJSON(r, &req)
		if err := s.Store.AcquireLock(sessionOf(r).User, req.Comment); err != nil {
			fail(w, 423, err)
			return
		}
		writeJSON(w, 200, s.Store.Lock())
	}))
	mux.HandleFunc("DELETE /api/v1/commit/lock", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		ss := sessionOf(r)
		if err := s.Store.ReleaseLock(ss.User, auth.Can(ss.Role, "super")); err != nil {
			fail(w, 423, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "unlocked"})
	}))

	// ---- versions
	mux.HandleFunc("GET /api/v1/versions", s.authed("read", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Store.Versions()) }))
	mux.HandleFunc("GET /api/v1/versions/{id}", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		c, v, err := s.Store.Version(id)
		if err != nil {
			fail(w, 404, err)
			return
		}
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vixia-v%d.json"`, id))
			writeJSON(w, 200, c)
			return
		}
		writeJSON(w, 200, map[string]any{"version": v, "config": c})
	}))
	mux.HandleFunc("GET /api/v1/versions/{id}/diff", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		a, _, err := s.Store.Version(id)
		if err != nil {
			fail(w, 404, err)
			return
		}
		var b *config.Config
		switch to := r.URL.Query().Get("to"); to {
		case "", "running":
			b = s.Store.Running()
		case "candidate":
			b = s.Store.Candidate()
		default:
			n, _ := strconv.Atoi(to)
			if b, _, err = s.Store.Version(n); err != nil {
				fail(w, 404, err)
				return
			}
		}
		ja, _ := json.MarshalIndent(a, "", "  ")
		jb, _ := json.MarshalIndent(b, "", "  ")
		writeJSON(w, 200, map[string]any{"changes": config.Diff(a, b), "text": config.UnifiedDiff(fmt.Sprintf("v%d", id), "target", string(ja), string(jb), 3)})
	}))
	mux.HandleFunc("POST /api/v1/versions/{id}/rollback", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		res, err := s.Engine.Rollback(sessionOf(r).User, id)
		if err != nil {
			fail(w, 409, err)
			return
		}
		s.audit(r, "rollback", map[string]any{"to": id})
		writeJSON(w, 200, res)
	}))
	mux.HandleFunc("POST /api/v1/versions/{id}/load", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		c, _, err := s.Store.Version(id)
		if err != nil {
			fail(w, 404, err)
			return
		}
		errs, err := s.Store.ReplaceCandidate(sessionOf(r).User, c, "load-version")
		if err != nil {
			fail(w, 409, err)
			return
		}
		if len(errs) > 0 {
			fail(w, 422, errs)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "loaded into candidate"})
	}))

	// ---- tools
	mux.HandleFunc("POST /api/v1/tools/lookup", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		var q analyze.Query
		if err := readJSON(r, &q); err != nil {
			fail(w, 400, err)
			return
		}
		c := s.Store.Running()
		if r.URL.Query().Get("source") == "candidate" {
			c = s.Store.Candidate()
		}
		res, err := analyze.Lookup(c, q)
		if err != nil {
			fail(w, 400, err)
			return
		}
		writeJSON(w, 200, res)
	}))
	mux.HandleFunc("GET /api/v1/tools/analyze", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Candidate()
		if r.URL.Query().Get("source") == "running" {
			c = s.Store.Running()
		}
		writeJSON(w, 200, analyze.Analyze(c, s.Mon.Coll.PolicyHits()))
	}))
	mux.HandleFunc("POST /api/v1/tools/wg-keygen", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		priv, pub, err := render.GenerateWGKey()
		if err != nil {
			fail(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]string{"private_key": priv, "public_key": pub, "preshared_key": render.GeneratePSK()})
	}))
	mux.HandleFunc("POST /api/v1/tools/wg-pubkey", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			PrivateKey string `json:"private_key"`
		}
		_ = readJSON(r, &req)
		pub, err := render.WGPublicKey(req.PrivateKey)
		if err != nil {
			fail(w, 400, err)
			return
		}
		writeJSON(w, 200, map[string]string{"public_key": pub})
	}))
	mux.HandleFunc("GET /api/v1/tools/wg-client", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		txt, err := render.WGClientConfig(s.Store.Running(), q.Get("tunnel"), q.Get("peer"), q.Get("full") != "0")
		if err != nil {
			fail(w, 404, err)
			return
		}
		svg, _ := qr.SVG(txt)
		s.audit(r, "wg-client-export", map[string]any{"tunnel": q.Get("tunnel"), "peer": q.Get("peer")})
		writeJSON(w, 200, map[string]string{"config": txt, "qr_svg": svg})
	}))
	mux.HandleFunc("GET /api/v1/tools/ovpn-profile", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p, err := s.Engine.PKI.ClientProfile(s.Store.Running(), q.Get("instance"), q.Get("client"))
		if err != nil {
			fail(w, 404, err)
			return
		}
		s.audit(r, "ovpn-profile-export", map[string]any{"instance": q.Get("instance"), "client": q.Get("client")})
		w.Header().Set("Content-Type", "application/x-openvpn-profile")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.ovpn"`, q.Get("instance"), q.Get("client")))
		io.WriteString(w, p)
	}))
	mux.HandleFunc("POST /api/v1/tools/cli", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Command string }
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
		ss := sessionOf(r)
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		env := s.CLIEnv(ss.User, ss.Role)
		env.Audit(ss.User, req.Command)
		out := cli.RunOnce(ctx, env, req.Command)
		writeJSON(w, 200, map[string]string{"output": stripANSI(out)})
	}))
	mux.HandleFunc("GET /api/v1/tools/capture", s.authed("write", s.capture))
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// capture streams a pcap file from tcpdump.
func (s *Server) capture(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	iface := q.Get("iface")
	if iface == "" || strings.ContainsAny(iface, " ;|&$`") {
		fail(w, 400, errors.New("interface required"))
		return
	}
	count, _ := strconv.Atoi(q.Get("count"))
	if count <= 0 || count > 100000 {
		count = 1000
	}
	secs, _ := strconv.Atoi(q.Get("seconds"))
	if secs <= 0 || secs > 300 {
		secs = 30
	}
	if _, err := exec.LookPath("tcpdump"); err != nil {
		fail(w, 500, errors.New("tcpdump is not installed"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(secs)*time.Second)
	defer cancel()
	args := []string{"-n", "-i", iface, "-c", strconv.Itoa(count), "-s", "0", "-w", "-"}
	if f := strings.TrimSpace(q.Get("filter")); f != "" {
		args = append(args, strings.Fields(f)...)
	}
	cmd := exec.CommandContext(ctx, "tcpdump", args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		fail(w, 500, err)
		return
	}
	if err := cmd.Start(); err != nil {
		fail(w, 500, err)
		return
	}
	s.audit(r, "packet-capture", map[string]any{"iface": iface, "filter": q.Get("filter")})
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vixia-%s-%s.pcap"`, iface, time.Now().Format("20060102-150405")))
	io.Copy(w, out)
	_ = cmd.Wait()
}

// ---------------------------------------------------------------- system

type nicInfo struct {
	Name     string `json:"name"`
	MAC      string `json:"mac"`
	Driver   string `json:"driver"`
	Speed    int    `json:"speed"`
	State    string `json:"state"`
	WiFi     bool   `json:"wifi"`
	Virtual  bool   `json:"virtual"`
	Bus      string `json:"bus"`
	Assigned string `json:"assigned"`
}
