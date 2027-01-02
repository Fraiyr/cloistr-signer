package storage

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ConsumeBackupCode removes exactly one stored backup code and touches nothing
// else: a lockout written concurrently must survive, and the same code can be
// consumed only once.
func TestConsumeBackupCode(t *testing.T) {
	for name, mk := range testBackends() {
		t.Run(name, func(t *testing.T) {
			s := mk(t)
			ctx := context.Background()
			u := &User{ID: "u1", Username: "bc", PasswordHash: "x", Role: "user",
				BackupCodes: []string{"h1", "h2", "h3"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
			if err := s.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			lockUntil := time.Now().Add(time.Hour)
			_ = s.IncrementFailedLogins(ctx, "u1")
			_ = s.LockUser(ctx, "u1", lockUntil)

			ok, err := s.ConsumeBackupCode(ctx, "u1", "h2")
			if err != nil || !ok {
				t.Fatalf("first consume = %v, %v; want true", ok, err)
			}
			if ok, _ := s.ConsumeBackupCode(ctx, "u1", "h2"); ok {
				t.Fatal("the same backup code was consumed twice")
			}
			if ok, _ := s.ConsumeBackupCode(ctx, "u1", "nope"); ok {
				t.Fatal("an unknown code was reported consumed")
			}

			got, _ := s.GetUser(ctx, "u1")
			if len(got.BackupCodes) != 2 || got.BackupCodes[0] != "h1" || got.BackupCodes[1] != "h3" {
				t.Errorf("remaining codes = %v, want [h1 h3]", got.BackupCodes)
			}
			if got.BackupCodesUsed != 1 {
				t.Errorf("backup codes used = %d, want 1", got.BackupCodesUsed)
			}
			if got.FailedLoginAttempts != 1 || got.LockedUntil == nil || got.LockedUntil.Before(time.Now()) {
				t.Errorf("lockout was disturbed: attempts=%d locked_until=%v", got.FailedLoginAttempts, got.LockedUntil)
			}
		})
	}
}

func testBackends() map[string]func(t *testing.T) Storage {
	return map[string]func(t *testing.T) Storage{
		"memory": func(t *testing.T) Storage { return NewMemoryStorage() },
		"sqlite": func(t *testing.T) Storage {
			s, err := NewSQLiteStorage(t.TempDir() + "/test.db")
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"postgres": func(t *testing.T) Storage { return getTestPostgresStorage(t) }, // needs TEST_DATABASE_URL
	}
}

// A two-factor code's time step is accepted once, also when many ask at the same
// moment, and nothing of an older step after it. It starts anew for nobody else.
func TestUseMFAStep(t *testing.T) {
	for name, mk := range testBackends() {
		t.Run(name, func(t *testing.T) {
			s, ctx := mk(t), t.Context()
			for _, id := range []string{"u1", "u2"} {
				if err := s.CreateUser(ctx, &User{ID: id, Username: id, PasswordHash: "x", Role: "user", CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			use := func(id string, step int64) bool {
				ok, err := s.UseMFAStep(ctx, id, step)
				if err != nil {
					t.Error(err)
				}
				return ok
			}
			var accepted atomic.Int32
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					if use("u1", 100) {
						accepted.Add(1)
					}
				})
			}
			wg.Wait()
			if n := accepted.Load(); n != 1 {
				t.Errorf("accepted %d of 8 at once, want 1", n)
			}
			if use("u1", 99) {
				t.Error("an older step was accepted afterwards")
			}
			// A full write of the account from an older copy does not open it again.
			u, err := s.GetUser(ctx, "u1")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			if use("u1", 100) {
				t.Error("accepted again after the account was saved")
			}
			if !use("u1", 101) || !use("u2", 100) {
				t.Error("the next step or another account was refused")
			}
		})
	}
}
