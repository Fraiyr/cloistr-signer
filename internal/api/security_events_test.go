package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// eventTypes lists userID's security events, newest first; a refused one has a "!".
func eventTypes(t *testing.T, s storage.Storage, userID string) string {
	t.Helper()
	events, err := s.ListSecurityEvents(t.Context(), userID, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range events {
		if e.OK {
			out = append(out, e.Type)
		} else {
			out = append(out, "!"+e.Type)
		}
	}
	return strings.Join(out, " ")
}

// What the owner should hear about is noted, what their own pages do is not, and
// only the owner can read it. It names no app.
func TestSecurityEvents_NotedForTheOwner(t *testing.T) {
	h, store := testHandler(t)
	key := seedUserAndKey(t, store)
	unlockKey(h, key)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	token := makeSessionToken(t, h, testUserIDSess)
	call := func(method, path, body, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, rr.Code, rr.Body)
		}
		return rr
	}
	uri := validNostrConnectURI(testClientPubkey, "wss://relay.cloistr.xyz", "SomeApp")
	connect, _ := json.Marshal(map[string]string{"uri": uri, "key_id": key.ID})

	call(http.MethodPost, "/api/v1/nostrconnect/session", string(connect), token)
	if got := eventTypes(t, store, testUserIDSess); got != "" {
		t.Fatalf("a page that connected itself was noted: %q", got)
	}
	call(http.MethodPost, "/api/v1/nostrconnect", string(connect), token)
	call(http.MethodDelete, "/api/v1/keys/"+key.ID+"/permissions/"+testClientPubkey, "", token)
	body := call(http.MethodGet, "/api/v1/users/security-events", "", token).Body.String()
	if !strings.Contains(body, `"kept_days":90`) || strings.Contains(body, "SomeApp") || strings.Contains(body, testClientPubkey) {
		t.Errorf("answer: %s", body)
	}
	if body := call(http.MethodGet, "/api/v1/users/security-events", "", testAuthToken(t, h)).Body.String(); !strings.Contains(body, `"events":[]`) {
		t.Errorf("another account sees %s", body)
	}
	call(http.MethodPost, "/api/v1/users/logout?apps=disconnect", "", token)
	want := "all_apps_removed signed_out_everywhere app_removed app_connected"
	if got := eventTypes(t, store, testUserIDSess); got != want {
		t.Errorf("events = %q, want %q", got, want)
	}
}

// A recovery is noted, and so is one that was tried with a wrong key.
func TestSecurityEvents_Recovery(t *testing.T) {
	f := newRecoveryFixture(t)
	complete := func(priv string) {
		challenge := f.requestChallenge(t, "alice")
		f.post(t, "/api/v1/recovery/complete", recoveryCompleteRequest{
			Challenge: challenge, SignedEvent: signChallenge(t, priv, challenge, time.Now()), NewPassword: "a-brand-new-password",
		})
	}
	complete(nostr.GeneratePrivateKey())
	deadline := time.Now().Add(3 * time.Second)
	for eventTypes(t, f.store, f.user.ID) == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	complete(f.priv)
	if got := eventTypes(t, f.store, f.user.ID); got != "account_recovery !account_recovery" {
		t.Fatalf("events = %q", got)
	}
}
