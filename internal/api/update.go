// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/update"
)

// updateRoutes: the built-in updater (System > Updates).
func (s *Server) updateRoutes(mux *http.ServeMux) {
	ready := func(w http.ResponseWriter) bool {
		if s.Update == nil {
			fail(w, http.StatusServiceUnavailable, errors.New("the updater is not running"))
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/v1/system/update", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		if ready(w) {
			writeJSON(w, 200, s.Update.Status())
		}
	}))
	mux.HandleFunc("POST /api/v1/system/update/check", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		if !ready(w) {
			return
		}
		st, err := s.Update.Check(r.Context())
		s.audit(r, "update-check", map[string]any{"latest": latestOf(st.Latest), "ok": err == nil})
		if err != nil {
			fail(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, 200, st)
	}))
	mux.HandleFunc("POST /api/v1/system/update/download", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		if !ready(w) {
			return
		}
		// downloads can take a while on slow links: do not tie them to the browser request
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		st, err := s.Update.Download(ctx)
		s.audit(r, "update-download", map[string]any{"version": latestOf(st.Latest), "ok": err == nil})
		if err != nil {
			fail(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, 200, st)
	}))
	mux.HandleFunc("POST /api/v1/system/update/install", s.authed("super", func(w http.ResponseWriter, r *http.Request) {
		if !ready(w) {
			return
		}
		var body struct {
			Confirm bool `json:"confirm"`
		}
		if err := readJSON(r, &body); err != nil || !body.Confirm {
			fail(w, http.StatusBadRequest, errors.New(`send {"confirm": true} to install`))
			return
		}
		user := "api"
		if ss := sessionOf(r); ss != nil {
			user = ss.User
		}
		st, err := s.Update.Install(context.Background(), user)
		s.audit(r, "update-install", map[string]any{"version": st.Downloaded, "ok": err == nil, "severity": "warning"})
		if err != nil {
			fail(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, 202, st)
	}))
}

func latestOf(r *update.Release) string {
	if r == nil {
		return ""
	}
	return r.Version
}
