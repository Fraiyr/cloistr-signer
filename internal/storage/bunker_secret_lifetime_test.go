package storage

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func bunkerStores(t *testing.T) map[string]Storage {
	t.Helper()
	sq, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sq.Close() })
	return map[string]Storage{"memory": NewMemoryStorage(), "sqlite": sq}
}

// Old 24 h links are cut to the new lifetime at startup; used ones and
// already-short ones are left alone.
func TestCapUnusedBunkerSecrets(t *testing.T) {
	for name, s := range bunkerStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			old := time.Now().Add(-time.Hour)
			mk := func(id, secret string, created time.Time, ttl time.Duration) {
				if err := s.CreateBunkerSecret(ctx, &BunkerSecret{ID: id, KeyPubkey: "k", Secret: secret, CreatedAt: created, ExpiresAt: created.Add(ttl)}); err != nil {
					t.Fatal(err)
				}
			}
			mk("a", "old-unused", old, 24*time.Hour)
			mk("b", "fresh-unused", time.Now(), 24*time.Hour)
			mk("c", "already-short", time.Now(), 5*time.Minute)
			mk("d", "old-used", old, 24*time.Hour)
			if _, err := s.ValidateBunkerSecret(ctx, "k", "old-used"); err != nil {
				t.Fatal(err)
			}
			n, err := s.CapUnusedBunkerSecrets(ctx, 10*time.Minute)
			if err != nil || n != 2 {
				t.Fatalf("capped %d (err %v), want 2 (the two unused 24 h links)", n, err)
			}
			if _, err := s.ValidateBunkerSecret(ctx, "k", "old-unused"); err == nil {
				t.Fatal("an hour-old unused link still works after the cap")
			}
			if _, err := s.ValidateBunkerSecret(ctx, "k", "fresh-unused"); err != nil {
				t.Fatalf("a fresh link stopped working: %v", err)
			}
			if _, err := s.ValidateBunkerSecret(ctx, "k", "already-short"); err != nil {
				t.Fatalf("a 5-minute link stopped working: %v", err)
			}
		})
	}
}

// Many connects presenting the same secret at once: exactly one wins.
func TestValidateBunkerSecret_OnlyFirstWins(t *testing.T) {
	for name, s := range bunkerStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := s.CreateBunkerSecret(ctx, &BunkerSecret{ID: "x", KeyPubkey: "k", Secret: "once", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(10 * time.Minute)}); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			var mu sync.Mutex
			wins := 0
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := s.ValidateBunkerSecret(ctx, "k", "once"); err == nil {
						mu.Lock()
						wins++
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			if wins != 1 {
				t.Fatalf("%d connects redeemed one secret, want exactly 1", wins)
			}
		})
	}
}
