package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A user read before a password change does not bring the old password back when
// written later, and stamping a sign-in touches nothing else.
func TestUpdateUserLeavesThePassword(t *testing.T) {
	sq, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	stores := map[string]Storage{"memory": NewMemoryStorage(), "sqlite": sq}
	if os.Getenv("TEST_DATABASE_URL") != "" {
		stores["postgres"] = getTestPostgresStorage(t)
	}
	for name, s := range stores {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			if err := s.CreateUser(ctx, &User{ID: "u", Username: "u", Role: "user", PasswordHash: "old", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			stale, err := s.GetUser(ctx, "u")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.UpdatePassword(ctx, "u", "new"); err != nil {
				t.Fatal(err)
			}
			stale.MFAEnabled = true
			if err := s.UpdateUser(ctx, stale); err != nil {
				t.Fatal(err)
			}
			at := time.Now().Truncate(time.Second)
			if err := s.UpdateLastLogin(ctx, "u", at); err != nil {
				t.Fatal(err)
			}
			got, err := s.GetUser(ctx, "u")
			if err != nil {
				t.Fatal(err)
			}
			if got.PasswordHash != "new" || !got.MFAEnabled {
				t.Errorf("password %q, MFA %v; want new, true", got.PasswordHash, got.MFAEnabled)
			}
			if got.LastLoginAt == nil || !got.LastLoginAt.Equal(at) {
				t.Errorf("last sign-in = %v, want %v", got.LastLoginAt, at)
			}
			before := time.Now().Add(-time.Minute)
			if outs, err := s.SignOuts(ctx, before); err != nil || len(outs) != 0 {
				t.Errorf("sign-outs before any: %v, %v", outs, err)
			}
			if err := s.RecordSignOut(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			if outs, err := s.SignOuts(ctx, before); err != nil || len(outs) != 1 || outs["u"].Before(before) {
				t.Errorf("sign-outs = %v, %v; want u", outs, err)
			}
			if outs, err := s.SignOuts(ctx, time.Now().Add(time.Minute)); err != nil || len(outs) != 0 {
				t.Errorf("sign-outs after now: %v, %v", outs, err)
			}
			if err := s.RecordSignOut(ctx, "nobody"); err != ErrUserNotFound {
				t.Errorf("an unknown user: %v", err)
			}
			if s.UpdatePassword(ctx, "nobody", "x") == nil || s.UpdateLastLogin(ctx, "nobody", at) == nil {
				t.Error("an unknown user was reported as updated")
			}
		})
	}
}
