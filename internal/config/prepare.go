// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/davidalvarezp/fr0ntier/internal/auth"
)

// Prepare runs before a candidate is validated and stored. It turns
// plain-text user passwords into hashes, keeps the stored hash and the
// authenticator secret when an edit leaves them empty (the API never returns
// them) and generates a secret for users that switch to an authenticator app.
func Prepare(old, nc *Config) Errors {
	var errs Errors
	prev := map[string]User{}
	if old != nil {
		for _, u := range old.Users {
			prev[u.Name] = u
		}
	}
	min := nc.Auth.PasswordMinLength
	if min <= 0 {
		min = 8
	}
	for i := range nc.Users {
		u := &nc.Users[i]
		p := fmt.Sprintf("users[%d]", i)
		o, existed := prev[u.Name]
		switch {
		case u.Password == "" && existed:
			u.Password = o.Password
		case u.Password != "" && !auth.IsPasswordHash(u.Password):
			if utf8.RuneCountInString(u.Password) < min {
				errs = append(errs, FieldError{p + ".password", fmt.Sprintf("password must be at least %d characters", min)})
				continue
			}
			u.Password = auth.HashPassword(u.Password)
		}
		if u.TOTPSecret == "" && existed {
			u.TOTPSecret = o.TOTPSecret
		}
		if u.TwoFactor == "totp" && u.TOTPSecret == "" {
			u.TOTPSecret = auth.NewTOTPSecret()
		}
	}
	for i := range nc.Proxy.Hosts {
		h := &nc.Proxy.Hosts[i]
		for j, e := range h.BasicAuth {
			user, pw, ok := strings.Cut(e, ":")
			if !ok || user == "" || pw == "" || strings.HasPrefix(pw, "{SSHA}") {
				continue
			}
			h.BasicAuth[j] = user + ":" + SSHA(pw)
		}
	}
	return errs
}

// SSHA hashes a password with salted SHA-1 in the RFC 2307 form understood by
// nginx auth_basic ("{SSHA}base64(sha1(pw+salt)+salt)").
func SSHA(pw string) string {
	salt := make([]byte, 8)
	_, _ = rand.Read(salt)
	h := sha1.Sum(append([]byte(pw), salt...))
	return "{SSHA}" + base64.StdEncoding.EncodeToString(append(h[:], salt...))
}

// RedactUsers blanks password hashes and authenticator secrets before users
// are returned by the API. An empty value means "unchanged" when saved back.
func RedactUsers(us []User) []User {
	out := make([]User, len(us))
	for i, u := range us {
		u.Password, u.TOTPSecret = "", ""
		out[i] = u
	}
	return out
}
