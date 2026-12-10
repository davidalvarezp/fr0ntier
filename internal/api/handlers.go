// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/analyze"
	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/cli"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/engine"
	"github.com/davidalvarezp/fr0ntier/internal/hw"
	"github.com/davidalvarezp/fr0ntier/internal/qr"
	"github.com/davidalvarezp/fr0ntier/internal/render"
	"github.com/davidalvarezp/fr0ntier/internal/version"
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
		http.SetCookie(w, &http.Cookie{Name: "fr0ntier_sid", Value: sess.ID, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		s.Mon.Publish(newAudit("login", sess.User, remoteIP(r), "info"))
		writeJSON(w, 200, map[string]any{"user": sess.User, "role": sess.Role, "csrf": sess.CSRF, "must_change": s.Auth.MustChange(sess.User)})
	})
	mux.HandleFunc("POST /api/v1/auth/logout", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("fr0ntier_sid"); err == nil {
			s.Auth.Logout(c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: "fr0ntier_sid", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true})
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
		// images show the initial passwords on the local console until the
		// first administrator chooses their own
		_ = os.Remove(s.P.Real("/etc/issue.d/fr0ntier-credentials.issue"))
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
			"user_groups": names(func(a func(string)) {
				for _, x := range c.UserGroups {
					a(x.Name)
				}
			}),
			"users": names(func(a func(string)) {
				for _, x := range c.Users {
					a(x.Name)
				}
			}),
			"openvpn_servers": names(func(a func(string)) {
				for _, x := range c.OpenVPN {
					if x.Mode == "server" {
						a(x.Name)
					}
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
		if r.URL.Query().Get("download") == "1" && auth.Can(sessionOf(r).Role, "write") {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fr0ntier-%s-%s.json"`, c.System.Hostname, time.Now().Format("20060102-1504")))
			writeJSON(w, 200, c)
			return
		}
		cc := config.Clone(c)
		cc.Users = config.RedactUsers(cc.Users)
		writeJSON(w, 200, cc)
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
		if r.PathValue("section") == "users" {
			writeJSON(w, 200, config.RedactUsers(c.Users))
			return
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
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fr0ntier-v%d.json"`, id))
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
		if q.Get("client") == "" {
			q.Set("client", q.Get("user"))
		}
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
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fr0ntier-%s-%s.pcap"`, iface, time.Now().Format("20060102-150405")))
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

func (s *Server) systemRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/system/info", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		h := hw.Detect()
		writeJSON(w, 200, map[string]any{"hardware": h, "version": version.Version, "commit": version.Commit, "build_date": version.Date,
			"repo": version.Repo, "author": version.Author, "author_url": version.AuthorURL, "email": version.Email, "license": version.License,
			"website": version.Website, "docs": version.Docs, "tagline": version.Tagline, "slogan": version.Slogan, "edition": version.Edition(),
			"dry_run": s.Run.DryRun(), "time": time.Now(), "throttled": hw.Throttled(),
			"tsdb_series": s.Mon.DB.Count(), "tsdb_bytes": s.Mon.DB.DiskUsage(), "log_streams": s.Mon.Logs.Streams()})
	}))
	mux.HandleFunc("GET /api/v1/system/nics", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Candidate()
		byMAC := map[string]string{}
		for _, i := range c.Interfaces {
			if i.MAC != "" {
				byMAC[i.MAC] = i.Name
			}
		}
		out := []nicInfo{}
		ents, _ := os.ReadDir(s.P.Real("/sys/class/net"))
		for _, e := range ents {
			n := e.Name()
			base := s.P.Real("/sys/class/net/" + n)
			if n == "lo" {
				continue
			}
			ni := nicInfo{Name: n, MAC: readTrim(base + "/address"), State: readTrim(base + "/operstate")}
			ni.Speed, _ = strconv.Atoi(readTrim(base + "/speed"))
			if _, err := os.Stat(base + "/wireless"); err == nil {
				ni.WiFi = true
			}
			if _, err := os.Stat(base + "/phy80211"); err == nil {
				ni.WiFi = true
			}
			if dl, err := os.Readlink(base + "/device/driver"); err == nil {
				ni.Driver = filepath.Base(dl)
			} else {
				ni.Virtual = true
			}
			if dl, err := os.Readlink(base + "/device/subsystem"); err == nil {
				ni.Bus = filepath.Base(dl)
			}
			ni.Assigned = byMAC[ni.MAC]
			out = append(out, ni)
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/v1/system/services", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		units := []string{"fr0ntier.service", "fr0ntier-dns.service", "fr0ntier-firewall.service", "fr0ntier-dhcp.service", "systemd-networkd.service", "chrony.service", "ssh.service", "strongswan.service"}
		for _, o := range s.Store.Running().OpenVPN {
			units = append(units, "fr0ntier-openvpn@"+o.Name+".service")
		}
		for _, i := range s.Store.Running().Interfaces {
			if i.Type == config.IfWiFi {
				units = append(units, "fr0ntier-hostapd@"+i.Name+".service", "fr0ntier-wpa@"+i.Name+".service")
			}
		}
		out := []map[string]string{}
		for _, u := range units {
			st := "unknown"
			if !s.Run.DryRun() {
				b, _ := exec.Command("systemctl", "is-active", u).Output()
				st = strings.TrimSpace(string(b))
			}
			en := ""
			if !s.Run.DryRun() {
				b, _ := exec.Command("systemctl", "is-enabled", u).Output()
				en = strings.TrimSpace(string(b))
			}
			out = append(out, map[string]string{"unit": u, "active": st, "enabled": en})
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("POST /api/v1/system/services/{unit}/restart", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		u := r.PathValue("unit")
		if !strings.HasPrefix(u, "fr0ntier") && u != "systemd-networkd.service" && u != "chrony.service" && u != "strongswan.service" && u != "ssh.service" {
			fail(w, 400, errors.New("unit not managed by fr0ntier"))
			return
		}
		if _, err := s.Run.Run(r.Context(), "systemctl", "restart", u); err != nil {
			fail(w, 500, err)
			return
		}
		s.audit(r, "service-restart", map[string]any{"unit": u})
		writeJSON(w, 200, map[string]string{"status": "restarted"})
	}))
	mux.HandleFunc("POST /api/v1/system/{action}", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		act := r.PathValue("action")
		var cmd string
		switch act {
		case "reboot":
			cmd = "reboot"
		case "shutdown":
			cmd = "poweroff"
		case "factory-reset":
			if !auth.Can(sessionOf(r).Role, "super") {
				fail(w, 403, errors.New("superadmin required"))
				return
			}
			if err := s.Factory(sessionOf(r).User); err != nil {
				fail(w, 500, err)
				return
			}
			s.audit(r, "factory-reset", nil)
			writeJSON(w, 200, map[string]string{"status": "factory configuration applied"})
			return
		default:
			fail(w, 404, errors.New("unknown action"))
			return
		}
		s.audit(r, act, nil)
		writeJSON(w, 200, map[string]string{"status": "scheduled"})
		go func() {
			time.Sleep(time.Second)
			_, _ = s.Run.Run(context.Background(), "systemctl", cmd)
		}()
	}))
	mux.HandleFunc("GET /api/v1/system/backup", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		b, err := s.BackupArchive()
		if err != nil {
			fail(w, 500, err)
			return
		}
		s.audit(r, "backup-download", nil)
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fr0ntier-backup-%s-%s.tar.gz"`, s.Store.Running().System.Hostname, time.Now().Format("20060102-1504")))
		w.Write(b)
	}))
	mux.HandleFunc("POST /api/v1/system/restore", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(io.LimitReader(r.Body, 64<<20))
		c, err := configFromBackup(data)
		if err != nil {
			fail(w, 400, err)
			return
		}
		errs, err := s.Store.ReplaceCandidate(sessionOf(r).User, c, "restore")
		if err != nil {
			fail(w, 409, err)
			return
		}
		if len(errs) > 0 {
			fail(w, 422, errs)
			return
		}
		s.audit(r, "restore", nil)
		writeJSON(w, 200, map[string]string{"status": "backup loaded into candidate - review and commit"})
	}))
	mux.HandleFunc("GET /api/v1/system/journal", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		unit := r.URL.Query().Get("unit")
		n := r.URL.Query().Get("lines")
		if _, err := strconv.Atoi(n); err != nil {
			n = "200"
		}
		args := []string{"-n", n, "--no-pager", "-o", "short-iso"}
		if unit != "" {
			if strings.ContainsAny(unit, " ;|&$`") {
				fail(w, 400, errors.New("bad unit"))
				return
			}
			args = append(args, "-u", unit)
		}
		out, _ := exec.CommandContext(r.Context(), "journalctl", args...).CombinedOutput()
		writeJSON(w, 200, map[string]string{"output": string(out)})
	}))
}

func readTrim(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

// BackupArchive returns a tar.gz with configuration, versions and PKI.
func (s *Server) BackupArchive() ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name, src string) {
		b, err := os.ReadFile(src)
		if err != nil {
			return
		}
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: time.Now()})
		_, _ = tw.Write(b)
	}
	meta, _ := json.Marshal(map[string]any{"fr0ntier": version.Version, "created": time.Now().UTC(), "hostname": s.Store.Running().System.Hostname})
	_ = tw.WriteHeader(&tar.Header{Name: "backup.json", Mode: 0o600, Size: int64(len(meta)), ModTime: time.Now()})
	_, _ = tw.Write(meta)
	add("running.json", s.P.EtcFile("running.json"))
	add("users.json", s.P.EtcFile("users.json"))
	vs, _ := filepath.Glob(s.P.EtcFile("versions", "*.json"))
	sort.Strings(vs)
	for _, v := range vs {
		add("versions/"+filepath.Base(v), v)
	}
	_ = filepath.Walk(s.P.StateFile("pki"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(s.P.StateFile(), p)
			add(rel, p)
		}
		return nil
	})
	if err := tw.Close(); err != nil {
		return nil, err
	}
	gz.Close()
	return buf.Bytes(), nil
}

func configFromBackup(data []byte) (*config.Config, error) {
	if len(data) > 0 && data[0] == '{' {
		return config.Parse(data)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("expected a fr0ntier backup (.tar.gz) or configuration (.json)")
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, errors.New("running.json not found in backup")
		}
		if h.Name == "running.json" {
			b, _ := io.ReadAll(io.LimitReader(tr, 16<<20))
			return config.Parse(b)
		}
	}
}
