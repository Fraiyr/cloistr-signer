package signer

import (
	"context"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// The database poll answers a wait only with a grant saved after the
// request began. With an existing grant and no decision, the wait runs out.
func TestWaitForAuthorization_PollIgnoresExistingGrant(t *testing.T) {
	store := storage.NewMemoryStorage()
	cfg := &config.Config{}
	s := New(cfg, store, nil, nil, nil, nil, nil)
	ctx := context.Background()

	keyPubkey := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	clientPubkey := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if err := store.CreateKey(ctx, &storage.Key{ID: keyPubkey[:16], Name: "k", Pubkey: keyPubkey}); err != nil {
		t.Fatal(err)
	}
	ask := true
	grant := &storage.Permission{KeyID: keyPubkey, UserPubkey: clientPubkey,
		Methods: []string{"sign_event", "connect"}, RequireApproval: &ask}
	if err := store.SetPermission(ctx, grant); err != nil {
		t.Fatal(err)
	}

	reqCtx := &pendingRequestContext{
		targetPubkey: keyPubkey,
		clientPubkey: clientPubkey,
		request:      &NIP46Request{ID: "r", Method: "sign_event", Params: []string{`{"kind":1}`}},
		perm:         grant,
	}
	approved, _, err := s.waitForAuthorization(ctx, reqCtx, 5*time.Second)
	if approved {
		t.Fatal("wait ended approved with no decision made")
	}
	if err == nil {
		t.Fatal("expected the wait to time out, got a decision")
	}
}
