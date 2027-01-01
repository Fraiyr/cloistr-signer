package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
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

// A page of ours that connects itself gets access for the length of the sign-in,
// marked with its address. An app connected in the form by hand stays, also when
// another replica did the work.
func TestConnect_BoundToTheSignIn(t *testing.T) {
	for _, tc := range []struct {
		name, origin, wantFrom string
		byHand, forwarded      bool
		bound                  bool
	}{
		{name: "a page of ours", origin: "https://Tasks.cloistr.xyz", wantFrom: "tasks.cloistr.xyz", bound: true},
		{name: "no address", bound: true},
		{name: "a foreign address", origin: "https://cloistr.xyz.evil.example", bound: true},
		{name: "not encrypted", origin: "http://tasks.cloistr.xyz", bound: true},
		{name: "a page claiming to be by hand", origin: "https://tasks.cloistr.xyz", wantFrom: "tasks.cloistr.xyz", byHand: true, bound: true},
		{name: "by hand, through another replica", byHand: true, forwarded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := testHandler(t)
			key := seedUserAndKey(t, store)
			unlockKey(h, key)
			token := makeSessionToken(t, h, testUserIDSess)
			body, _ := json.Marshal(map[string]any{"uri": validNostrConnectURI(testClientPubkey, "wss://relay.cloistr.xyz", "TestApp"), "key_id": key.ID, "by_hand": tc.byHand})
			ctx := t.Context()
			if tc.forwarded {
				ctx = context.WithValue(ctx, forwardedCtxKey{}, true)
			}
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+token)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			h.handleNostrConnectSession(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			perm, err := store.GetPermission(t.Context(), key.Pubkey, testClientPubkey)
			if err != nil {
				t.Fatal(err)
			}
			if perm.ApprovedFrom != tc.wantFrom || (perm.SessionID != "") != tc.bound {
				t.Errorf("approved from %q, bound %v; want %q, %v", perm.ApprovedFrom, perm.SessionID != "", tc.wantFrom, tc.bound)
			}
		})
	}
}

// The list leaves out what gives no access any more.
func TestListPermissions_WithoutEndedSignIns(t *testing.T) {
	h, store := testHandler(t)
	key := seedUserAndKey(t, store)
	token := makeSessionToken(t, h, testUserIDSess)
	sessions, err := store.ListUserSessions(t.Context(), testUserIDSess)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("setup: %d sessions, %v", len(sessions), err)
	}
	for client, session := range map[string]string{"linked": "", "page": sessions[0].ID, "old page": "gone"} {
		if err := store.SetPermission(t.Context(), &storage.Permission{KeyID: key.Pubkey, UserPubkey: client, Methods: []string{"*"}, SessionID: session, ApprovedFrom: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.handleListPermissions(rec, req, key.ID)
	var got []PermissionResponse
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range got {
		seen[p.UserPubkey] = p.WithSignIn
	}
	if with, ok := seen["page"]; len(got) != 2 || !ok || !with || seen["linked"] {
		t.Errorf("listed (with sign-in?): %v", seen)
	}
}

// Only a page that connects itself carries an address of ours and the length of
// the sign-in, on whichever replica the key is. An app approved in the form is a
// stranger's, though the form is on our own page; and a page cannot pass for the
// form to outlive the sign-in.
func TestConnect_FormIsNotOurPage(t *testing.T) {
	for _, tc := range []struct {
		name, origin, wantFrom string
		form, bound            bool
	}{
		{name: "form", form: true, origin: "https://signer.cloistr.xyz"},
		{name: "page that says by hand", origin: "https://tasks.cloistr.xyz", wantFrom: "tasks.cloistr.xyz", bound: true},
	} {
		for _, replica := range []string{"holds the key", "forwards"} {
			t.Run(tc.name+", replica "+replica, func(t *testing.T) {
				a, b, key, _, _ := twoReplicas(t)
				h := a
				if replica == "forwards" {
					h = b
				}
				body, _ := json.Marshal(map[string]any{"uri": validNostrConnectURI(testClientPubkey, "wss://relay.cloistr.xyz", "Stranger"), "key_id": key.ID, "by_hand": true})
				req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+makeSessionToken(t, h, testUserIDSess))
				req.Header.Set("Origin", tc.origin)
				rec := httptest.NewRecorder()
				if tc.form {
					h.handleNostrConnect(rec, req)
				} else {
					h.handleNostrConnectSession(rec, req)
				}
				perm, err := a.storage.GetPermission(t.Context(), key.Pubkey, testClientPubkey)
				if err != nil {
					t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
				}
				if perm.ApprovedFrom != tc.wantFrom || (perm.SessionID != "") != tc.bound {
					t.Errorf("approved from %q, bound %v; want %q, %v", perm.ApprovedFrom, perm.SessionID != "", tc.wantFrom, tc.bound)
				}
			})
		}
	}
}
