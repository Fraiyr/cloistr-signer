package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A connection to a locked key is refused at once in every case, also when the
// app was approved before. Nothing is stored for it.
func TestNostrConnectSession_LockedKey(t *testing.T) {
	for _, tc := range []struct {
		name              string
		known, consenting bool
	}{{"known app", true, false}, {"approved now", false, true}, {"new app", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := testHandler(t)
			key := seedUserAndKey(t, store)
			if tc.known {
				if err := store.RecordAppConsent(t.Context(), testUserIDSess, testClientPubkey, "TestApp"); err != nil {
					t.Fatal(err)
				}
			}
			body, _ := json.Marshal(map[string]any{"uri": validNostrConnectURI(testClientPubkey, "wss://relay.cloistr.xyz", "TestApp"), "key_id": key.ID, "consent": tc.consenting})
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+makeSessionToken(t, h, testUserIDSess))
			rec := httptest.NewRecorder()
			h.handleNostrConnectSession(rec, req)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "key_locked") {
				t.Errorf("status %d: %s; want 409 key_locked", rec.Code, rec.Body)
			}
			if p, err := store.ListPermissions(t.Context(), key.Pubkey); err != nil || len(p) != 0 {
				t.Errorf("%d grants stored, %v", len(p), err)
			}
			if ok, _ := store.HasAppConsent(t.Context(), testUserIDSess, testClientPubkey); ok != tc.known {
				t.Errorf("consent = %v, want %v", ok, tc.known)
			}
		})
	}
}

// Vault is slow to revoke the token: the sign-out does not wait for it.
func TestSignOut_DoesNotWaitForVault(t *testing.T) {
	asked, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/auth/token/revoke") {
			close(asked)
			<-release
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	h.config.Vault.Enabled = true
	seedUserAndKey(t, store)
	token := makeSessionToken(t, h, testUserIDSess)
	sessions, err := store.ListUserSessions(t.Context(), testUserIDSess)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("setup: %d sessions, %v", len(sessions), err)
	}
	if err := store.UpdateUserSessionVaultToken(t.Context(), sessions[0].ID, "tok"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	start := time.Now()
	h.handleSessionLogout(rec, req)
	if took := time.Since(start); rec.Code != http.StatusOK || took > time.Second {
		t.Errorf("status %d after %v", rec.Code, took)
	}
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Error("the token was never revoked")
	}
}
