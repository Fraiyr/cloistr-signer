package signer

import (
	"context"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

type countingStore struct {
	storage.Storage
	writes map[string]int
}

func (c countingStore) UpdatePermissionLastUsed(_ context.Context, key, client string) error {
	c.writes[key+"/"+client]++
	return nil
}

// Many requests in a row write the last use once, per key and app.
func TestRecordGrantUse_OncePerMinute(t *testing.T) {
	store := countingStore{storage.NewMemoryStorage(), map[string]int{}}
	s := New(&config.Config{}, store, relay.NewClient(nil), nil, nil, nil, nil)
	use := func(key, client string) {
		if err := s.recordGrantUse(t.Context(), key, client); err != nil {
			t.Fatal(err)
		}
	}
	for range 50 {
		use("k", "app")
	}
	use("k", "other")
	if store.writes["k/app"] != 1 || store.writes["k/other"] != 1 {
		t.Errorf("writes = %v, want one each", store.writes)
	}
	s.grantUses.Store("k"+"app", time.Now().Add(-grantUseEvery))
	use("k", "app")
	if store.writes["k/app"] != 2 {
		t.Errorf("after a minute: %d writes, want 2", store.writes["k/app"])
	}
}
