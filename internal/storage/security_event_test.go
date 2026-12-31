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
			list := func(user string) []SecurityEvent {
				t.Helper()
				got, err := s.ListSecurityEvents(ctx, user)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			first := list("se1")
			if got := first; len(got) != 2 || got[0].Type != SecurityPasswordChanged || !got[0].OK || got[1].Type != SecurityRecovery || got[1].OK {
				t.Fatalf("events = %+v", got)
			}
			if d := first[0].At.Sub(start); d < -time.Second || d > time.Minute {
				t.Errorf("recorded at %v, now is %v", first[0].At, start)
			}
			// However often other things happen, a rare one stays in sight.
			for range 100 {
				for _, typ := range []string{SecurityRecoveryOff, SecurityLocked} {
					if err := s.RecordSecurityEvent(ctx, "se1", typ, true); err != nil {
						t.Fatal(err)
					}
				}
			}
			got, more := list("se1"), 0
			for _, e := range got {
				more += e.More
			}
			if len(got) != 22 || got[21].Type != SecurityRecovery || got[20].Type != SecurityPasswordChanged || more != 180 || got[19].More != 90 || got[20].More != 0 {
				t.Errorf("after 200 others: %d listed, %d more; the oldest: %+v", len(got), more, got[max(0, len(got)-3):])
			}
			if n, err := s.DeleteSecurityEventsBefore(ctx, start.Add(-time.Hour)); err != nil || n != 0 {
				t.Errorf("swept %d young events, %v", n, err)
			}
			if err := s.DeleteUser(ctx, "se1"); err != nil {
				t.Fatal(err)
			}
			if len(list("se1")) != 0 {
				t.Error("events outlive the account")
			}
			if n, err := s.DeleteSecurityEventsBefore(ctx, time.Now().Add(time.Hour)); err != nil || n != 1 || len(list("se2")) != 0 {
				t.Errorf("swept %d, %v; want the last one", n, err)
			}
			if err := s.RecordSecurityEvent(ctx, "nobody", SecurityLocked, true); err == nil {
				t.Error("an event of an account that does not exist was recorded")
			}
		})
	}
}
