package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/sessionstore"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Signing out everywhere revokes the tokens of sign-ins that ran out lately too.
func TestEndSessions_RevokesTokensOfEndedSignIns(t *testing.T) {
	h, store, revoked := revokingVault(t)
	createUserWithSession(t, store, "u", "token-ended", time.Now().Add(-time.Second), nil)
	if err := store.CreateUserSession(t.Context(), &storage.UserSession{ID: "u-live", UserID: "u", Token: "jwt", VaultToken: "token-live", ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if n, err := h.endSessions(t.Context(), "u", ""); n != 1 || err != nil {
		t.Errorf("endSessions = %d, %v, want the one live sign-in", n, err)
	}
	if got := revoked(2); !slices.Equal(got, []string{"token-ended", "token-live"}) {
		t.Errorf("revoked %v", got)
	}
}

// A sign-in that runs out revokes its Vault token at the next pass; a live one
// keeps its own.
func TestRefresh_RevokesTokensOfEndedSignIns(t *testing.T) {
	h, store, revoked := revokingVault(t)
	createUserWithSession(t, store, "ended", "token-ended", time.Now().Add(-time.Second), nil)
	createUserWithSession(t, store, "live", "token-live", time.Now().Add(time.Hour), nil)

	h.refreshUserVaultTokens(t.Context())
	if got := revoked(1); !slices.Equal(got, []string{"token-ended"}) {
		t.Errorf("revoked %v", got)
	}
}

// revokingVault is a handler over a session cache and a Vault that notes which
// tokens it is told to revoke. revoked waits for want of them and a little longer.
func revokingVault(t *testing.T) (h *Handler, store storage.Storage, revoked func(want int) []string) {
	t.Helper()
	var mu sync.Mutex
	var tokens []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token/revoke":
			var in struct{ Token string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			tokens = append(tokens, in.Token)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/v1/auth/token/renew-self":
			_, _ = w.Write([]byte(`{"auth":{"lease_duration":86400}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	store, err := sessionstore.New(storage.NewMemoryStorage(), "redis://"+miniredis.RunT(t).Addr())
	if err != nil {
		t.Fatal(err)
	}
	h = newSessionTestHandler(store)
	h.vaultClient = mustVaultClient(t, srv.URL)
	h.config = &config.Config{}
	h.config.Vault.Enabled = true
	return h, store, func(want int) []string {
		sorted := func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Sorted(slices.Values(tokens))
		}
		for end := time.Now().Add(5 * time.Second); len(sorted()) < want && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		return sorted()
	}
}
