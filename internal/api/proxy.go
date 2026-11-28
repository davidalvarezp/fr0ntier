// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package api

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// proxyRoutes: certificate status of the reverse proxy and manual renewal.
func (s *Server) proxyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/proxy/certs", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.Engine.Certs.Status(s.Store.Running()))
	}))
	mux.HandleFunc("POST /api/v1/proxy/certs/renew", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Running()
		acme := false
		for _, h := range c.Proxy.Hosts {
			acme = acme || (h.Enabled && h.TLS == "acme")
		}
		if !c.Proxy.Settings.Enabled || !acme {
			fail(w, 409, errors.New("no enabled proxy host uses Let's Encrypt"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if out, err := s.Run.Run(ctx, "systemctl", "start", "--no-block", "fr0ntier-acme.service"); err != nil {
			fail(w, 500, errors.New(string(out)))
			return
		}
		s.audit(r, "proxy-certificates-renew", nil)
		writeJSON(w, 200, map[string]string{"status": "certificate request started - the table updates when the certificate is installed (details: journal of fr0ntier-acme)"})
	}))
}
