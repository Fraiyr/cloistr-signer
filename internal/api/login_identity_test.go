package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// The sign-in answer names the same identity as users/me. Without it the web
// app's header has no pubkey right after signing in and shows no account menu.
func TestHandleUserLogin_ReturnsIdentityPubkey(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correctpassword", auth.TestingBcryptCost)
	if err := store.CreateUser(ctx, &storage.User{ID: "idpk-user", Username: "idpkuser", PasswordHash: hash, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	const keyPK = "abababababababababababababababababababababababababababababababab"
	if err := store.CreateKey(ctx, &storage.Key{ID: "idpk-key", Name: "main", Pubkey: keyPK, OwnerID: "idpk-user", IsPrimary: true, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", strings.NewReader(`{"username":"idpkuser","password":"correctpassword"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.handleUserLogin(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login status %d: %s", rr.Code, rr.Body.String())
	}
	var resp LoginResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	want, err := h.identityPubkey(ctx, "idpk-user")
	if err != nil || want == "" {
		t.Fatalf("identityPubkey: %q, %v", want, err)
	}
	if resp.User.Pubkey != want {
		t.Fatalf("login user.pubkey = %q, want the users/me identity %q", resp.User.Pubkey, want)
	}
}
