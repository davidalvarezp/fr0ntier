// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/sysx"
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

type Token struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Hash     string    `json:"hash"`
	Role     string    `json:"role"`
	Owner    string    `json:"owner"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	LastUsed time.Time `json:"last_used"`
}

type db struct {
	Users  []User  `json:"users"`
	Tokens []Token `json:"tokens"`
}

type Session struct {
	ID       string    `json:"-"`
	CSRF     string    `json:"csrf"`
	User     string    `json:"user"`
	Role     string    `json:"role"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"last_seen"`
	Remote   string    `json:"remote"`
	Token    bool      `json:"-"`
}

type failure struct {
	count int
	until time.Time
}

type Manager struct {
	mu       sync.Mutex
	path     string
	d        db
	sessions map[string]*Session
	fails    map[string]*failure
	Timeout  time.Duration
	MaxFail  int
	LockFor  time.Duration
}

func Open(path string) (*Manager, error) {
	m := &Manager{path: path, sessions: map[string]*Session{}, fails: map[string]*failure{}, Timeout: 30 * time.Minute, MaxFail: 5, LockFor: 10 * time.Minute}
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &m.d); err != nil {
			return nil, err
		}
	}
	go m.reaper()
	return m, nil
}

func (m *Manager) save() error {
	b, _ := json.MarshalIndent(m.d, "", "  ")
	return sysx.WriteAtomic(m.path, b, 0o600)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func RandomString(n int) string {
	return base64.RawURLEncoding.EncodeToString(randBytes(n))
}

// HashPassword returns "pbkdf2-sha256$iter$salt$hash".
func HashPassword(pw string) string {
	salt := randBytes(16)
	k, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdfIter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdfIter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k))
}

func CheckPassword(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(p[1])
	if err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(p[2])
	want, err2 := base64.RawStdEncoding.DecodeString(p[3])
	if err1 != nil || err2 != nil {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(k, want) == 1
}

// PasswordPolicy enforces a minimal password strength.
func PasswordPolicy(pw string) error {
	if len(pw) < 10 {
		return errors.New("password must be at least 10 characters")
	}
	classes := 0
	for _, re := range []string{`[a-z]`, `[A-Z]`, `[0-9]`, `[^a-zA-Z0-9]`} {
		if regexp.MustCompile(re).MatchString(pw) {
			classes++
		}
	}
	if classes < 3 {
		return errors.New("password must mix at least three of: lowercase, uppercase, digits, symbols")
	}
	return nil
}

// ---------------------------------------------------------------- TOTP (RFC 6238)

func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30))
	h := hmac.New(sha1.New, key)
	h.Write(msg[:])
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 0xf
	code := (binary.BigEndian.Uint32(sum[off:]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// IsPasswordHash reports whether s is a hash produced by HashPassword.
func IsPasswordHash(s string) bool {
	return strings.HasPrefix(s, "pbkdf2-sha256$") && strings.Count(s, "$") == 3
}

// TOTPMatch validates a code against the current, previous and next 30 s
// steps and returns the matching step so callers can refuse replays.
func TOTPMatch(secret, code string, t time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	for _, d := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		tt := t.Add(d)
		if c, err := TOTPCode(secret, tt); err == nil && subtle.ConstantTimeCompare([]byte(c), []byte(code)) == 1 {
			return tt.Unix() / 30, true
		}
	}
	return 0, false
}

func TOTPValid(secret, code string, t time.Time) bool {
	code = strings.TrimSpace(code)
	for _, d := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		if c, err := TOTPCode(secret, t.Add(d)); err == nil && subtle.ConstantTimeCompare([]byte(c), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func NewTOTPSecret() string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(randBytes(20))
}

func TOTPURI(issuer, user, secret string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(user), secret, url.QueryEscape(issuer))
}

// ---------------------------------------------------------------- users

func (m *Manager) find(name string) *User {
	for i := range m.d.Users {
		if m.d.Users[i].Username == name {
			return &m.d.Users[i]
		}
	}
	return nil
}

func (m *Manager) HasUsers() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.d.Users) > 0
}

func (m *Manager) Users() []Public {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Public{}
	for _, u := range m.d.Users {
		out = append(out, u.Public())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

func (m *Manager) User(name string) (Public, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil {
		return Public{}, false
	}
	return u.Public(), true
}

// CreateUser adds an administrator. force skips the password policy (installer).
func (m *Manager) CreateUser(name, role, pw, comment string, mustChange, force bool) error {
	if !reUser.MatchString(name) {
		return errors.New("username: 2-32 chars, lowercase letters, digits, . _ -")
	}
	if !validRoles[role] {
		return errors.New("role must be superadmin, admin or auditor")
	}
	if !force {
		if err := PasswordPolicy(pw); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.find(name) != nil {
		return errors.New("user already exists")
	}
	m.d.Users = append(m.d.Users, User{Username: name, Role: role, Hash: HashPassword(pw), MustChange: mustChange, Created: time.Now().UTC(), Comment: comment})
	return m.save()
}

func (m *Manager) superCount() int {
	n := 0
	for _, u := range m.d.Users {
		if u.Role == RoleSuper && !u.Disabled {
			n++
		}
	}
	return n
}

func (m *Manager) UpdateUser(name, role, comment string, disabled bool) error {
	if !validRoles[role] {
		return errors.New("invalid role")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil {
		return errors.New("user not found")
	}
	if u.Role == RoleSuper && (role != RoleSuper || disabled) && m.superCount() <= 1 {
		return errors.New("cannot demote or disable the last superadmin")
	}
	u.Role, u.Comment, u.Disabled = role, comment, disabled
	m.dropSessions(name)
	return m.save()
}

func (m *Manager) DeleteUser(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil {
		return errors.New("user not found")
	}
	if u.Role == RoleSuper && m.superCount() <= 1 {
		return errors.New("cannot delete the last superadmin")
	}
	for i := range m.d.Users {
		if m.d.Users[i].Username == name {
			m.d.Users = append(m.d.Users[:i], m.d.Users[i+1:]...)
			break
		}
	}
	m.dropSessions(name)
	return m.save()
}

// SetPassword changes a password (old is checked unless admin reset).
func (m *Manager) SetPassword(name, old, pw string, reset bool) error {
	if err := PasswordPolicy(pw); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil {
		return errors.New("user not found")
	}
	if !reset && !CheckPassword(u.Hash, old) {
		return errors.New("current password is incorrect")
	}
	if CheckPassword(u.Hash, pw) {
		return errors.New("new password must differ from the current one")
	}
	u.Hash = HashPassword(pw)
	u.MustChange = reset
	return m.save()
}

// ForcePassword is used by the local `fr0ntier passwd` recovery command.
func (m *Manager) ForcePassword(name, pw string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil {
		return errors.New("user not found")
	}
	u.Hash, u.MustChange, u.Disabled = HashPassword(pw), true, false
	delete(m.fails, "u:"+name)
	return m.save()
}

func (m *Manager) TOTPBegin(name string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil {
		return "", "", errors.New("user not found")
	}
	u.TOTPSecret = NewTOTPSecret()
	u.TOTPEnabled = false
	if err := m.save(); err != nil {
		return "", "", err
	}
	return u.TOTPSecret, TOTPURI("fr0ntier", name, u.TOTPSecret), nil
}

func (m *Manager) TOTPConfirm(name, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil || u.TOTPSecret == "" {
		return errors.New("start two-factor setup first")
	}
	if !TOTPValid(u.TOTPSecret, code, time.Now()) {
		return ErrBadTOTP
	}
	u.TOTPEnabled = true
	return m.save()
}

func (m *Manager) TOTPDisable(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(name)
	if u == nil {
		return errors.New("user not found")
	}
	u.TOTPEnabled, u.TOTPSecret = false, ""
	return m.save()
}

// ---------------------------------------------------------------- login

func (m *Manager) locked(key string) bool {
	f := m.fails[key]
	return f != nil && time.Now().Before(f.until)
}

func (m *Manager) fail(key string) {
	f := m.fails[key]
	if f == nil {
		f = &failure{}
		m.fails[key] = f
	}
	f.count++
	if f.count >= m.MaxFail {
		f.until, f.count = time.Now().Add(m.LockFor), 0
	}
}

// Login authenticates and creates a session.
func (m *Manager) Login(name, pw, code, remote string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uk, ik := "u:"+name, "ip:"+remote
	if m.locked(uk) || m.locked(ik) {
		return nil, ErrLocked
	}
	u := m.find(name)
	if u == nil || u.Disabled || !CheckPassword(u.Hash, pw) {
		if u == nil {
			_ = CheckPassword("pbkdf2-sha256$1000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", pw) // timing
		}
		m.fail(uk)
		m.fail(ik)
		return nil, ErrInvalid
	}
	if u.TOTPEnabled {
		if code == "" {
			return nil, ErrTOTP
		}
		if !TOTPValid(u.TOTPSecret, code, time.Now()) {
			m.fail(uk)
			return nil, ErrBadTOTP
		}
	}
	delete(m.fails, uk)
	delete(m.fails, ik)
	u.LastLogin = time.Now().UTC()
	_ = m.save()
	s := &Session{ID: RandomString(32), CSRF: RandomString(24), User: u.Username, Role: u.Role, Created: time.Now(), LastSeen: time.Now(), Remote: remote}
	m.sessions[s.ID] = s
	return s, nil
}

func (m *Manager) MustChange(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u := m.find(name); u != nil {
		return u.MustChange
	}
	return false
}

// Session returns a live session and refreshes its idle timer.
func (m *Manager) Session(id string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, false
	}
	if time.Since(s.LastSeen) > m.Timeout {
		delete(m.sessions, id)
		return nil, false
	}
	s.LastSeen = time.Now()
	cp := *s
	return &cp, true
}

func (m *Manager) Logout(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *Manager) dropSessions(user string) {
	for k, s := range m.sessions {
		if s.User == user {
			delete(m.sessions, k)
		}
	}
}

func (m *Manager) Sessions() []Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Session{}
	for _, s := range m.sessions {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func (m *Manager) reaper() {
	for range time.Tick(time.Minute) {
		m.mu.Lock()
		for k, s := range m.sessions {
			if time.Since(s.LastSeen) > m.Timeout {
				delete(m.sessions, k)
			}
		}
		for k, f := range m.fails {
			if time.Now().After(f.until) && f.count == 0 {
				delete(m.fails, k)
			}
		}
		m.mu.Unlock()
	}
}

// ---------------------------------------------------------------- API tokens

func tokenHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// CreateToken returns the clear token once.
func (m *Manager) CreateToken(owner, name, role string, days int) (string, Token, error) {
	if !validRoles[role] {
		return "", Token{}, errors.New("invalid role")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.find(owner)
	if u == nil {
		return "", Token{}, errors.New("owner not found")
	}
	rank := map[string]int{RoleAuditor: 0, RoleAdmin: 1, RoleSuper: 2}
	if rank[role] > rank[u.Role] {
		return "", Token{}, errors.New("a token cannot exceed the role of its owner")
	}
	clear := "fr_" + RandomString(32)
	t := Token{ID: RandomString(6), Name: name, Hash: tokenHash(clear), Role: role, Owner: owner, Created: time.Now().UTC()}
	if days > 0 {
		t.Expires = t.Created.AddDate(0, 0, days)
	}
	m.d.Tokens = append(m.d.Tokens, t)
	return clear, t, m.save()
}

func (m *Manager) Tokens() []Token {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Token, 0, len(m.d.Tokens))
	for _, t := range m.d.Tokens {
		t.Hash = ""
		out = append(out, t)
	}
	return out
}

func (m *Manager) DeleteToken(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, t := range m.d.Tokens {
		if t.ID == id {
			m.d.Tokens = append(m.d.Tokens[:i], m.d.Tokens[i+1:]...)
			return m.save()
		}
	}
	return errors.New("token not found")
}

// TokenSession validates a bearer token.
func (m *Manager) TokenSession(clear, remote string) (*Session, bool) {
	h := tokenHash(clear)
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.d.Tokens {
		t := &m.d.Tokens[i]
		if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) != 1 {
			continue
		}
		if !t.Expires.IsZero() && time.Now().After(t.Expires) {
			return nil, false
		}
		u := m.find(t.Owner)
		if u == nil || u.Disabled {
			return nil, false
		}
		if time.Since(t.LastUsed) > time.Minute {
			t.LastUsed = time.Now().UTC()
			_ = m.save()
		}
		return &Session{User: t.Owner + "/" + t.Name, Role: t.Role, Remote: remote, Token: true, LastSeen: time.Now()}, true
	}
	return nil, false
}

// Can reports whether a role may perform an action class.
func Can(role, action string) bool {
	switch action {
	case "read":
		return validRoles[role]
	case "write":
		return role == RoleAdmin || role == RoleSuper
	case "super":
		return role == RoleSuper
	}
	return false
}
