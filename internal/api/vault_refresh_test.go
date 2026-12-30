package api

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
)

// fakeVaultServer is a minimal Vault stand-in: GET on a userpass user 404s
// (EnsureUserpassPeriodic treats that as "nothing to migrate"), and
// renew-self is handled by a caller-supplied func so each test controls the
// response per token and can observe concurrency/call counts.
func fakeVaultServer(t *testing.T, renew func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/auth/token/renew-self":
			renew(w, r)
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mustVaultClient(t *testing.T, addr string) *vault.Client {
	t.Helper()
	c, err := vault.NewClient(&vault.Config{Address: addr, Token: "service-token"})
	if err != nil {
		t.Fatalf("vault.NewClient: %v", err)
	}
	return c
}

func createUserWithSession(t *testing.T, store storage.Storage, userID, vaultToken string, expiresAt time.Time, deadAt *time.Time) {
	t.Helper()
	ctx := t.Context()
	if err := store.CreateUser(ctx, &storage.User{ID: userID, Username: userID, Role: "user"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess := &storage.UserSession{
		ID:               userID + "-sess",
		UserID:           userID,
		Token:            "jwt-" + userID,
		VaultToken:       vaultToken,
		ExpiresAt:        expiresAt,
		CreatedAt:        time.Now(),
		VaultTokenDeadAt: deadAt,
	}
	if err := store.CreateUserSession(ctx, sess); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
}

// Expired sessions are excluded by ListUserSessions before refreshUserVaultTokens
// ever sees them, so no renew-self call is ever made for one.
func TestRefreshUserVaultTokens_ExpiredSessionNeverCallsVault(t *testing.T) {
	var calls int32
	var tokensSeen []string
	var mu sync.Mutex
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		mu.Lock()
		tokensSeen = append(tokensSeen, r.Header.Get("X-Vault-Token"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})

	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)

	createUserWithSession(t, store, "user-live", "tok-live", time.Now().Add(time.Hour), nil)
	createUserWithSession(t, store, "user-expired", "tok-expired", time.Now().Add(-time.Hour), nil)

	h.refreshUserVaultTokens(t.Context())

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("renew-self calls = %d, want 1 (only the live session)", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tokensSeen) != 1 || tokensSeen[0] != "tok-live" {
		t.Errorf("tokens seen = %v, want [tok-live]", tokensSeen)
	}
}

// A session already marked VaultTokenDeadAt is skipped on the next refresh
// pass -- no renew-self call is made for its token.
func TestRefreshUserVaultTokens_DeadSessionSkipped(t *testing.T) {
	var calls int32
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["permission denied"]}`))
	})

	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)

	deadAt := time.Now().Add(-time.Hour)
	createUserWithSession(t, store, "user-dead", "tok-dead", time.Now().Add(time.Hour), &deadAt)

	h.refreshUserVaultTokens(t.Context())

	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("renew-self calls = %d, want 0 (dead-marked session must be skipped)", got)
	}
}

// A renew that 403s marks the session's VaultTokenDeadAt so later passes skip it.
func TestRefreshUserVaultTokens_ForbiddenMarksDead(t *testing.T) {
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["permission denied"]}`))
	})

	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)

	createUserWithSession(t, store, "user-will-die", "tok-will-die", time.Now().Add(time.Hour), nil)

	h.refreshUserVaultTokens(t.Context())

	sess, err := store.GetUserSession(t.Context(), "user-will-die-sess")
	if err != nil {
		t.Fatalf("GetUserSession: %v", err)
	}
	if sess.VaultTokenDeadAt == nil {
		t.Error("VaultTokenDeadAt is nil after a 403 renew, want it set")
	}
}

// The per-user Vault work never runs more than config.VaultRefreshConcurrency
// at once.
func TestRefreshUserVaultTokens_BoundedConcurrency(t *testing.T) {
	const bound = 3
	var inFlight, maxInFlight int32
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			m := atomic.LoadInt32(&maxInFlight)
			if cur <= m || atomic.CompareAndSwapInt32(&maxInFlight, m, cur) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})

	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	h.config.VaultRefreshConcurrency = bound

	for i := 0; i < 12; i++ {
		id := "user-" + string(rune('a'+i))
		createUserWithSession(t, store, id, "tok-"+id, time.Now().Add(time.Hour), nil)
	}

	h.refreshUserVaultTokens(t.Context())

	if got := atomic.LoadInt32(&maxInFlight); got > bound {
		t.Errorf("max concurrent renew calls = %d, want <= %d", got, bound)
	}
}

// CleanExpiredUserSessions removes a session whose VaultTokenDeadAt is old
// enough, even though it isn't otherwise expired.
func TestCleanExpiredUserSessions_SweepsDeadSessions(t *testing.T) {
	store := storage.NewMemoryStorage()
	ctx := t.Context()

	longAgo := time.Now().Add(-48 * time.Hour)
	recent := time.Now().Add(-time.Minute)

	if err := store.CreateUser(ctx, &storage.User{ID: "u1", Username: "u1", Role: "user"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	old := &storage.UserSession{ID: "sess-old-dead", UserID: "u1", ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(), VaultTokenDeadAt: &longAgo}
	fresh := &storage.UserSession{ID: "sess-fresh-dead", UserID: "u1", ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(), VaultTokenDeadAt: &recent}
	if err := store.CreateUserSession(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUserSession(ctx, fresh); err != nil {
		t.Fatal(err)
	}

	if err := store.CleanExpiredUserSessions(ctx); err != nil {
		t.Fatalf("CleanExpiredUserSessions: %v", err)
	}

	if _, err := store.GetUserSession(ctx, "sess-old-dead"); err != storage.ErrSessionNotFound {
		t.Errorf("sess-old-dead: err = %v, want ErrSessionNotFound (should have been swept)", err)
	}
	if _, err := store.GetUserSession(ctx, "sess-fresh-dead"); err != nil {
		t.Errorf("sess-fresh-dead: err = %v, want nil (grace period not yet elapsed)", err)
	}
}
