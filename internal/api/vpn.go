// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/mail"
	"github.com/davidalvarezp/fr0ntier/internal/qr"
	"github.com/davidalvarezp/fr0ntier/internal/vpnauth"
)

// vpnRoutes: remote users (state, authenticator enrolment, activation
// e-mail, unlock), OpenVPN sessions and the e-mail server test.
func (s *Server) vpnRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/vpn/users/state", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		if s.VPN == nil {
			writeJSON(w, 200, []vpnauth.UserState{})
			return
		}
		writeJSON(w, 200, s.VPN.Users())
	}))
	// authenticator enrolment data (QR code) of a user, from the candidate so
	// it can be shown right after the user is created
	mux.HandleFunc("GET /api/v1/vpn/users/{name}/totp", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		c := s.Store.Candidate()
		u := c.User(r.PathValue("name"))
		if u == nil {
			fail(w, 404, fmt.Errorf("user %q not found", r.PathValue("name")))
			return
		}
		if u.TwoFactor != "totp" || u.TOTPSecret == "" {
			fail(w, 409, errors.New("this user does not use an authenticator app"))
			return
		}
		uri := auth.TOTPURI(c.Auth.TOTPIssuer, u.Name, u.TOTPSecret)
		svg, err := qr.SVG(uri)
		if err != nil {
			fail(w, 500, err)
			return
		}
		s.audit(r, "vpn-user-totp-viewed", map[string]any{"user": u.Name})
		writeJSON(w, 200, map[string]string{"user": u.Name, "issuer": c.Auth.TOTPIssuer, "secret": u.TOTPSecret, "uri": uri, "qr_svg": svg})
	}))
	mux.HandleFunc("POST /api/v1/vpn/users/{name}/totp/reset", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		_, verrs, err := s.Store.Mutate(sessionOf(r).User, config.Op{Kind: "update", Path: "users", Key: name,
			Item: map[string]any{"two_factor": "totp", "totp_secret": auth.NewTOTPSecret()}})
		if err != nil {
			fail(w, 400, err)
			return
		}
		if len(verrs) > 0 {
			fail(w, 422, verrs)
			return
		}
		s.audit(r, "vpn-user-totp-reset", map[string]any{"user": name})
		writeJSON(w, 200, map[string]string{"status": "new authenticator key in the candidate - commit to activate it"})
	}))
	mux.HandleFunc("POST /api/v1/vpn/users/{name}/unlock", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		if s.VPN != nil {
			s.VPN.Unlock(r.PathValue("name"))
		}
		s.audit(r, "vpn-user-unlocked", map[string]any{"user": r.PathValue("name")})
		writeJSON(w, 200, map[string]string{"status": "unlocked"})
	}))
	mux.HandleFunc("POST /api/v1/vpn/users/{name}/activation", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Instance string `json:"instance"`
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
		c := s.Store.Running()
		u := c.User(r.PathValue("name"))
		if u == nil {
			fail(w, 404, errors.New("the user is not in the running configuration - commit first"))
			return
		}
		if u.Email == "" {
			fail(w, 409, errors.New("the user has no e-mail address"))
			return
		}
		var prof *vpnauth.Profile
		if req.Instance != "" {
			p, err := s.Engine.PKI.ClientProfile(c, req.Instance, u.Name)
			if err != nil {
				fail(w, 409, err)
				return
			}
			prof = &vpnauth.Profile{Instance: req.Instance, Name: req.Instance + "-" + u.Name + ".ovpn", Data: []byte(p)}
		}
		msg, err := vpnauth.ActivationMessage(c, u, prof)
		if err != nil {
			fail(w, 409, err)
			return
		}
		if err := s.sendMail(r.Context(), c, msg); err != nil {
			fail(w, 502, err)
			return
		}
		s.audit(r, "vpn-user-activation-sent", map[string]any{"user": u.Name, "profile": req.Instance})
		writeJSON(w, 200, map[string]string{"status": "sent to " + u.Email})
	}))
	mux.HandleFunc("GET /api/v1/vpn/sessions", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		if s.VPN == nil {
			writeJSON(w, 200, []vpnauth.Session{})
			return
		}
		writeJSON(w, 200, s.VPN.Sessions())
	}))
	mux.HandleFunc("POST /api/v1/vpn/sessions/{instance}/{cid}/disconnect", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		cid, err := strconv.Atoi(r.PathValue("cid"))
		if err != nil || s.VPN == nil {
			fail(w, 400, errors.New("invalid session"))
			return
		}
		if err := s.VPN.Kill(r.PathValue("instance"), cid); err != nil {
			fail(w, 404, err)
			return
		}
		s.audit(r, "vpn-session-disconnected", map[string]any{"instance": r.PathValue("instance"), "cid": cid})
		writeJSON(w, 200, map[string]string{"status": "disconnected"})
	}))
	// e-mail test uses the candidate so settings can be checked before commit
	mux.HandleFunc("POST /api/v1/system/email/test", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			To string `json:"to"`
		}
		if err := readJSON(r, &req); err != nil || req.To == "" {
			fail(w, 400, errors.New("recipient required"))
			return
		}
		c := s.Store.Candidate()
		if err := mail.Send(r.Context(), vpnauth.MailServer(c.Email), vpnauth.TestMessage(c, req.To)); err != nil {
			fail(w, 502, err)
			return
		}
		s.audit(r, "email-test-sent", map[string]any{"to": req.To})
		writeJSON(w, 200, map[string]string{"status": "sent"})
	}))
}

func (s *Server) sendMail(ctx context.Context, c *config.Config, msg mail.Message) error {
	if !c.Email.Enabled {
		return errors.New("the e-mail server is disabled (System > E-mail Server)")
	}
	return mail.Send(ctx, vpnauth.MailServer(c.Email), msg)
}
