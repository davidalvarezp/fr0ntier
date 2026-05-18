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
