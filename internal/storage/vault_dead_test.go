package storage

import (
	"path/filepath"
	"testing"
	"time"
)

// The lease end follows the token the same way as the dead mark.
func checkLeaseEnd(t *testing.T, s Storage) {
	t.Helper()
	ctx := t.Context()
	end := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	step := func(token string, want bool) {
		t.Helper()
		if err := s.SetUserSessionVaultLeaseEnd(ctx, "s", token, end); err != nil {
			t.Fatal(err)
		}
		got, err := s.ListUserSessions(ctx, "u")
		if err != nil || len(got) != 1 {
			t.Fatalf("list: %d sessions, %v", len(got), err)
		}
		if e := got[0].VaultTokenLeaseEnd; (e != nil) != want || (want && !e.Equal(end)) {
			t.Errorf("token %q: lease end = %v, want set = %v", token, e, want)
		}
	}
	step("another", false)
	step("old", true)
	if err := s.UpdateUserSessionVaultToken(ctx, "s", "old"); err != nil {
		t.Fatal(err)
	}
	step("another", false)
}

// A dead mark belongs to one token: it is not set for a token the session no
// longer holds, a new token clears it, and it never ends the session.
func TestMarkUserSessionVaultDead(t *testing.T) {
	sq, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]Storage{"memory": NewMemoryStorage(), "sqlite": sq} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			if err := s.CreateUser(ctx, &User{ID: "u", Username: "u", Role: "user"}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateUserSession(ctx, &UserSession{ID: "s", UserID: "u", Token: "j", VaultToken: "old",
				ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			check := func(step string, wantDead bool) {
				t.Helper()
				if err := s.CleanExpiredUserSessions(ctx); err != nil {
					t.Fatal(err)
				}
				got, err := s.GetUserSession(ctx, "s")
				if err != nil {
					t.Fatalf("%s: session gone: %v", step, err)
				}
				if (got.VaultTokenDeadAt != nil) != wantDead {
					t.Errorf("%s: dead = %v, want %v", step, got.VaultTokenDeadAt != nil, wantDead)
				}
			}
			mark := func(tok string) {
				t.Helper()
				if err := s.MarkUserSessionVaultDead(ctx, "s", tok); err != nil {
					t.Fatal(err)
				}
			}
			checkLeaseEnd(t, s)
			mark("another")
			check("another token failed", false)
			mark("old")
			check("this token failed", true)
			if err := s.UpdateUserSessionVaultToken(ctx, "s", "new"); err != nil {
				t.Fatal(err)
			}
			check("new token", false)
			mark("old")
			check("late failure of the old token", false)
		})
	}
}
