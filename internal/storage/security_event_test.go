package storage

import (
	"context"
	"testing"
	"time"
)

// Newest first, only the owner's, gone after the sweep and with the account.
func TestSecurityEvents(t *testing.T) {
	for name, mk := range map[string]func(t *testing.T) Storage{
		"memory": func(*testing.T) Storage { return NewMemoryStorage() },
		"sqlite": func(t *testing.T) Storage {
			s, err := NewSQLiteStorage(t.TempDir() + "/test.db")
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"postgres": func(t *testing.T) Storage { return getTestPostgresStorage(t) }, // needs TEST_DATABASE_URL
	} {
		t.Run(name, func(t *testing.T) {
			s, ctx := mk(t), context.Background()
			for _, id := range []string{"se1", "se2"} {
				if err := s.CreateUser(ctx, &User{ID: id, Username: id, Role: "user", PasswordHash: "x", CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			note := func(user, typ string, ok bool) {
				t.Helper()
				if err := s.RecordSecurityEvent(ctx, user, typ, ok); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Millisecond)
			}
			note("se1", SecurityRecovery, false)
			note("se2", SecurityMFAOn, true)
			note("se1", SecurityPasswordChanged, true)
			list := func(user string, limit int) []SecurityEvent {
				t.Helper()
				got, err := s.ListSecurityEvents(ctx, user, limit)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			got := list("se1", 10)
			if len(got) != 2 || got[0].Type != SecurityPasswordChanged || !got[0].OK || got[1].Type != SecurityRecovery || got[1].OK {
				t.Fatalf("events = %+v", got)
			}
			if d := got[0].At.Sub(start); d < -time.Second || d > time.Minute {
				t.Errorf("recorded at %v, now is %v", got[0].At, start)
			}
			// However often one thing is done, it cannot push another out of sight.
			for range 5 {
				note("se1", SecurityRecoveryOff, true)
				note("se1", SecurityRecoveryOn, true)
			}
			if got := list("se1", 4); len(got) != 4 || got[0].Type != SecurityRecoveryOn || got[0].Count != 5 || got[2].Type != SecurityPasswordChanged || got[2].Count != 1 {
				t.Errorf("after many of one kind: %+v", got)
			}
			if len(list("se1", 1)) != 1 {
				t.Error("the limit does not hold")
			}
			if n, err := s.DeleteSecurityEventsBefore(ctx, start.Add(-time.Hour)); err != nil || n != 0 {
				t.Errorf("swept %d young events, %v", n, err)
			}
			if err := s.DeleteUser(ctx, "se1"); err != nil {
				t.Fatal(err)
			}
			if len(list("se1", 10)) != 0 {
				t.Error("events outlive the account")
			}
			if n, err := s.DeleteSecurityEventsBefore(ctx, time.Now().Add(time.Hour)); err != nil || n != 1 || len(list("se2", 10)) != 0 {
				t.Errorf("swept %d, %v; want the last one", n, err)
			}
			if err := s.RecordSecurityEvent(ctx, "nobody", SecurityLocked, true); err == nil {
				t.Error("an event of an account that does not exist was recorded")
			}
		})
	}
}
