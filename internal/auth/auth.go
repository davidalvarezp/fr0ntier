// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package auth manages administrators, password hashing, TOTP two-factor
// authentication, API tokens, sessions and brute-force protection.
package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/vixia/internal/sysx"
)

const (
	RoleSuper   = "superadmin"
	RoleAdmin   = "admin"
	RoleAuditor = "auditor"
	pbkdfIter   = 150000
)

var (
	ErrInvalid = errors.New("invalid username or password")
	ErrLocked  = errors.New("account temporarily locked after repeated failures")
	ErrTOTP    = errors.New("two-factor code required")
	ErrBadTOTP = errors.New("invalid two-factor code")
	reUser     = regexp.MustCompile(`^[a-z][a-z0-9_.-]{1,31}$`)
	validRoles = map[string]bool{RoleSuper: true, RoleAdmin: true, RoleAuditor: true}
)

type User struct {
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	Hash        string    `json:"hash"`
	TOTPSecret  string    `json:"totp_secret,omitempty"`
	TOTPEnabled bool      `json:"totp_enabled"`
	MustChange  bool      `json:"must_change"`
	Disabled    bool      `json:"disabled"`
	Created     time.Time `json:"created"`
	LastLogin   time.Time `json:"last_login"`
	Comment     string    `json:"comment"`
}

// Public is a user without secrets.
type Public struct {
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	TOTPEnabled bool      `json:"totp_enabled"`
	MustChange  bool      `json:"must_change"`
	Disabled    bool      `json:"disabled"`
	Created     time.Time `json:"created"`
	LastLogin   time.Time `json:"last_login"`
	Comment     string    `json:"comment"`
}

func (u User) Public() Public {
	return Public{u.Username, u.Role, u.TOTPEnabled, u.MustChange, u.Disabled, u.Created, u.LastLogin, u.Comment}
}
