package signer

import (
	"context"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A link's secret grants once; a used, expired or unknown one gets the plain
// refusal and no grant.
func TestRedeemBunkerSecret(t *testing.T) {
	store := storage.NewMemoryStorage()
	s := New(&config.Config{}, store, nil, nil, nil, nil, nil)
	ctx := context.Background()
	const key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := store.CreateKey(ctx, &storage.Key{ID: "k1", Name: "k", Pubkey: key}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_ = store.CreateBunkerSecret(ctx, &storage.BunkerSecret{ID: "1", KeyPubkey: key, Secret: "good", CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute)})
	_ = store.CreateBunkerSecret(ctx, &storage.BunkerSecret{ID: "2", KeyPubkey: key, Secret: "stale", CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-50 * time.Minute)})

	client1 := "1111111111111111111111111111111111111111111111111111111111111111"
	if perm, refusal := s.redeemBunkerSecret(ctx, key, client1, "good"); refusal != "" || perm == nil {
		t.Fatalf("valid link refused: %q", refusal)
	}
	if _, err := store.GetPermission(ctx, key, client1); err != nil {
		t.Fatalf("valid link saved no grant: %v", err)
	}
	for _, c := range []struct{ client, secret string }{
		{"2222222222222222222222222222222222222222222222222222222222222222", "good"},  // already used
		{"3333333333333333333333333333333333333333333333333333333333333333", "stale"}, // expired
		{"4444444444444444444444444444444444444444444444444444444444444444", "nope"},  // unknown
	} {
		perm, refusal := s.redeemBunkerSecret(ctx, key, c.client, c.secret)
		if perm != nil || refusal != BunkerSecretRefusal {
			t.Errorf("secret %q: perm %v refusal %q, want the plain refusal", c.secret, perm, refusal)
		}
		if _, err := store.GetPermission(ctx, key, c.client); err == nil {
			t.Errorf("secret %q: a grant was saved for a refused client", c.secret)
		}
	}
}
