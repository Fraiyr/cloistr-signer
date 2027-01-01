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

// A sign-in that runs out revokes its Vault token at the next pass; a live one
// keeps its own.
func TestRefresh_RevokesTokensOfEndedSignIns(t *testing.T) {
	var mu sync.Mutex
	var revoked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token/revoke":
			var in struct{ Token string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			revoked = append(revoked, in.Token)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/v1/auth/token/renew-self":
			_, _ = w.Write([]byte(`{"auth":{"lease_duration":86400}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	store, err := sessionstore.New(storage.NewMemoryStorage(), "redis://"+miniredis.RunT(t).Addr())
	if err != nil {
		t.Fatal(err)
	}
	createUserWithSession(t, store, "ended", "token-ended", time.Now().Add(-time.Second), nil)
	createUserWithSession(t, store, "live", "token-live", time.Now().Add(time.Hour), nil)

	h := newSessionTestHandler(store)
	h.vaultClient = mustVaultClient(t, srv.URL)
	h.config = &config.Config{}
	h.config.Vault.Enabled = true
	h.refreshUserVaultTokens(t.Context())
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		mu.Lock()
		n := len(revoked)
		mu.Unlock()
		if n > 0 {
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(revoked, []string{"token-ended"}) {
		t.Errorf("revoked %v", revoked)
	}
}
