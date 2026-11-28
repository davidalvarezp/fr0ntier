// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package auth

import (
	"path/filepath"
	"testing"
	"time"
)

// RFC 6238 appendix B vectors (SHA1), truncated to 6 digits.
func TestTOTPVectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, err := TOTPCode(secret, time.Unix(ts, 0))
		if err != nil || got != want {
			t.Fatalf("t=%d: got %s want %s (%v)", ts, got, want, err)
		}
	}
	if !TOTPValid(secret, "287082", time.Unix(59+30, 0)) {
		t.Fatal("previous step should be accepted")
	}
}

func TestPasswordHashing(t *testing.T) {
	h := HashPassword("Correct-Horse-9")
	if !CheckPassword(h, "Correct-Horse-9") || CheckPassword(h, "correct-horse-9") {
		t.Fatal("password check")
	}
	if HashPassword("x") == HashPassword("x") {
		t.Fatal("salt not random")
	}
	if PasswordPolicy("short") == nil || PasswordPolicy("alllowercaseletters") == nil || PasswordPolicy("Good-Passw0rd") != nil {
		t.Fatal("policy")
	}
}

func TestLoginLockoutAndTokens(t *testing.T) {
	m, err := Open(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.CreateUser("admin", "superadmin", "Good-Passw0rd", "", false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("admin", "Good-Passw0rd", "", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < m.MaxFail; i++ {
		m.Login("admin", "bad", "", "10.0.0.2")
	}
	if _, err := m.Login("admin", "Good-Passw0rd", "", "10.0.0.3"); err != ErrLocked {
		t.Fatalf("expected lockout, got %v", err)
	}
	clear, _, err := m.CreateToken("admin", "ci", "auditor", 1)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := m.TokenSession(clear, "10.0.0.9")
	if !ok || s.Role != "auditor" || !Can("auditor", "read") || Can("auditor", "write") {
		t.Fatalf("token session: %+v %v", s, ok)
	}
	if _, ok := m.TokenSession(clear+"x", ""); ok {
		t.Fatal("bad token accepted")
	}
	if err := m.DeleteUser("admin"); err == nil {
		t.Fatal("must not delete the last superadmin")
	}
}
