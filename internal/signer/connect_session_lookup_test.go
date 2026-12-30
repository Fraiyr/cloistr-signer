package signer

import (
	"context"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// sessionLookupSpy counts calls to the two session-reading methods connect
// can reach, so a test can assert a non-FROST connect never calls either.
type sessionLookupSpy struct {
	storage.Storage
	listUserSessionsCalls int
	latestSessionCalls    int
}

func (s *sessionLookupSpy) ListUserSessions(ctx context.Context, userID string) ([]*storage.UserSession, error) {
	s.listUserSessionsCalls++
	return s.Storage.ListUserSessions(ctx, userID)
}

func (s *sessionLookupSpy) GetLatestUserSessionWithVaultToken(ctx context.Context, userID string) (*storage.UserSession, error) {
	s.latestSessionCalls++
	return s.Storage.GetLatestUserSessionWithVaultToken(ctx, userID)
}

func TestHandleConnect_NonFrostKeySkipsSessionLookup(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStorage()

	pubkey := strings.Repeat("a1", 32)
	if err := store.CreateKey(ctx, &storage.Key{
		ID: "key1", Pubkey: pubkey, KeyType: storage.KeyTypeLocal, OwnerID: "owner1", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}
	// A session with a vault token exists for the owner; a non-FROST connect
	// must never look at it.
	if err := store.CreateUserSession(ctx, &storage.UserSession{
		ID: "sess1", UserID: "owner1", VaultToken: "tok", ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateUserSession() error = %v", err)
	}

	spy := &sessionLookupSpy{Storage: store}
	s := New(&config.Config{}, spy, nil, nil, nil, nil, nil)
	perm := &storage.Permission{Methods: []string{"*"}}

	if _, err := s.handleConnect(ctx, pubkey, "client1", []string{}, perm); err != nil {
		t.Fatalf("handleConnect() error = %v", err)
	}
	if spy.listUserSessionsCalls != 0 {
		t.Errorf("ListUserSessions called %d times, want 0", spy.listUserSessionsCalls)
	}
	if spy.latestSessionCalls != 0 {
		t.Errorf("GetLatestUserSessionWithVaultToken called %d times, want 0", spy.latestSessionCalls)
	}
}

func TestHandleConnect_FrostKeyUsesNewestSessionWithVaultToken(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStorage()

	pubkey := strings.Repeat("b2", 32)
	if err := store.CreateKey(ctx, &storage.Key{
		ID: "key2", Pubkey: pubkey, KeyType: storage.KeyTypeFrostUser, OwnerID: "owner2", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	now := time.Now()
	sessions := []*storage.UserSession{
		{ID: "expired", UserID: "owner2", VaultToken: "stale-tok", ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour)},
		{ID: "no-token", UserID: "owner2", VaultToken: "", ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-time.Minute)},
		{ID: "older-token", UserID: "owner2", VaultToken: "old-tok", ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-30 * time.Minute)},
		{ID: "newest-token", UserID: "owner2", VaultToken: "newest-tok", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
	}
	for _, sess := range sessions {
		if err := store.CreateUserSession(ctx, sess); err != nil {
			t.Fatalf("CreateUserSession(%s) error = %v", sess.ID, err)
		}
	}

	s := New(&config.Config{}, store, nil, nil, nil, nil, nil)
	perm := &storage.Permission{Methods: []string{"*"}}
	if _, err := s.handleConnect(ctx, pubkey, "client2", []string{}, perm); err != nil {
		t.Fatalf("handleConnect() error = %v", err)
	}

	nip46Session, err := store.GetSessionByClient(ctx, pubkey, "client2")
	if err != nil {
		t.Fatalf("GetSessionByClient() error = %v", err)
	}
	if nip46Session.VaultToken != "newest-tok" {
		t.Errorf("session VaultToken = %q, want %q", nip46Session.VaultToken, "newest-tok")
	}
}
