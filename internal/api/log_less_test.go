package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/logsafe"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// The proof for the rule "log less": a person's main steps, every line at every
// level, searched for everything known about them.
func TestLogs_HoldNothingAboutAPerson(t *testing.T) {
	f := newExportFixture(t, nil)
	logs := &lockedBuffer{}
	slog.SetDefault(logsafe.New(logs, slog.LevelDebug)) // newExportFixture restores it
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	f.h.encryptor = enc
	mux := http.NewServeMux()
	f.h.RegisterRoutes(mux)

	const (
		username = "margarethe-lindqvist"
		password = "correct horse battery 9!"
		newPass  = "another horse battery 7!"
		keyName  = "my-diary-key"
		appName  = "her-app-label"
		email    = "margarethe@example.org"
		address  = "203.0.113.77"
		agent    = "HerBrowser/99.1"
	)
	var token string
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(b)))
		req.RemoteAddr = address + ":4711"
		req.Header.Set("X-Real-IP", address)
		req.Header.Set("User-Agent", agent)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Errorf("%s %s = %d, want %d: %s", method, path, rr.Code, want, rr.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return out
	}

	call(http.MethodPost, "/api/v1/users/register", map[string]any{"username": username, "password": password, "email": email}, http.StatusCreated)
	call(http.MethodPost, "/api/v1/users/login", map[string]any{"username": username, "password": "wrong-" + password}, http.StatusUnauthorized)
	call(http.MethodPost, "/api/v1/users/login", map[string]any{"username": email, "password": password}, http.StatusUnauthorized)
	token, _ = call(http.MethodPost, "/api/v1/users/login", map[string]any{"username": username, "password": password}, http.StatusOK)["token"].(string)
	if token == "" {
		t.Fatal("no token from the sign-in")
	}
	call(http.MethodPost, "/api/v1/recovery/challenge", map[string]any{"username": username}, http.StatusOK)
	call(http.MethodPost, "/api/v1/recovery/challenge", map[string]any{"username": username + "x"}, http.StatusOK)
	key := call(http.MethodPost, "/api/v1/keys", map[string]any{"name": keyName}, http.StatusCreated)
	keyID, _ := key["id"].(string)
	pubkey, _ := key["pubkey"].(string)
	if len(pubkey) != 64 {
		t.Fatalf("created key = %v", key)
	}
	client, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	call(http.MethodPost, "/api/v1/keys/"+keyID+"/permissions", map[string]any{"user_pubkey": client, "methods": []string{"sign_event"}, "custom_name": appName}, http.StatusOK)
	call(http.MethodDelete, "/api/v1/keys/"+keyID+"/permissions/"+client, nil, http.StatusNoContent)
	f.h.SetLimiter(newSharedMemory()) // the password check refuses to run without one
	call(http.MethodPut, "/api/v1/users/password", map[string]any{"current_password": password, "new_password": newPass}, http.StatusOK)

	user, err := f.store.GetUserByUsername(context.Background(), username)
	if err != nil {
		t.Fatal(err)
	}
	npub, _ := nip19.EncodePublicKey(pubkey)
	out := logs.String()
	for _, msg := range []string{"user registered", "user logged in", "login rejected", "created key"} {
		if logLine(t, out, msg) == nil {
			t.Errorf("no %q line: the step is not covered", msg)
		}
	}
	for what, v := range map[string]string{
		"username": username, "password": password, "new password": newPass, "key name": keyName, "app name": appName,
		"email": email, "address": address, "browser": agent, "token": token, "key": pubkey, "key beyond 8 characters": pubkey[:9],
		"npub": npub, "app key beyond 8 characters": client[:9], "account key beyond 8 characters": user.Pubkey[:9],
	} {
		if strings.Contains(out, v) {
			t.Errorf("the %s is in the log", what)
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, v) {
					t.Log(l)
				}
			}
		}
	}
}
