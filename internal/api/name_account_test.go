package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

var accountRoutes = []string{
	"POST /api/v1/keys",
	"POST /api/v1/keys/frost-migrate-b/init",
	"POST /api/v1/keys/frost-migrate-b/finalize",
	"POST /api/v1/users/passkey/register/begin",
	"POST /api/v1/users/passkey/register/finish",
	"POST /api/v1/users/lightning/link/challenge",
	"POST /api/v1/users/mfa/setup",
	"POST /api/v1/users/mfa/verify",
	"POST /api/v1/users/logout",
	"DELETE /api/v1/users/sessions",
	"PUT /api/v1/users/recovery",
	"POST /api/v1/nostrconnect/revoke",
	"POST /api/v1/frost/keys",
	"POST /api/v1/frost/shares/",
	"POST /api/v1/frost/shares/some-key",
	"POST /api/v1/frost/user-dkg/round1",
	"POST /api/v1/frost/user-dkg/round2",
	"POST /api/v1/frost/user-dkg/finalize",
	"POST /api/v1/frost/cosign-listener/register",
}

// Ann's page is still open; Ben has signed in since, so the browser's cookie is
// Ben's.
func TestNameAccount(t *testing.T) {
	h, _ := testHandler(t)
	ann, _, err := sessionJWT(h, "ann", "ann")
	if err != nil {
		t.Fatal(err)
	}
	ben, _, err := sessionJWT(h, "ben", "ben")
	if err != nil {
		t.Fatal(err)
	}
	// send returns the refusal code, or "" if the request got through.
	send := func(route, cookie, bearer, named string) string {
		t.Helper()
		method, path, _ := strings.Cut(route, " ")
		req := httptest.NewRequest(method, path, nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "auth_token", Value: cookie})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if named != "" {
			req.Header.Set(accountHeader, named)
		}
		through := false
		rec := httptest.NewRecorder()
		h.NameAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { through = true })).ServeHTTP(rec, req)
		if through {
			return ""
		}
		var body struct{ Code string }
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusConflict {
			t.Errorf("%s refused with %d %s", route, rec.Code, rec.Body)
		}
		return body.Code
	}
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	for _, r := range accountRoutes {
		check(r+", Ann's page, Ben's cookie", send(r, ben, "", "ann"), codeAccountMismatch)
		check(r+", Ann's old page, Ben's cookie", send(r, ben, "", ""), codeAccountRequired)
		check(r+", Ben's page, Ben's cookie", send(r, ben, "", "ben"), "")
		check(r+", Ann's old page with its own token", send(r, ben, ann, ""), "")
		check(r+", Ann's page with its own token", send(r, ben, ann, "ann"), "")
		check(r+", a token of someone else", send(r, "", ben, "ann"), codeAccountMismatch)
		check(r+", not signed in", send(r, "", "", "ann"), "")
	}
	// Every other route is checked when named, and open to apps that name none.
	for _, r := range []string{
		"GET /api/v1/keys", "GET /api/v1/users/me", "POST /api/v1/nostrconnect/session",
		"POST /api/v1/users/session/logout", "POST /api/v1/requests/x/approve",
	} {
		check(r+", names none", send(r, ben, "", ""), "")
		check(r+", names Ann", send(r, ben, "", "ann"), codeAccountMismatch)
	}
	// Ann can sign in again over Ben's cookie.
	for _, r := range []string{
		"POST /api/v1/users/login", "POST /api/v1/users/register", "POST /api/v1/users/passkey/login/finish",
		"GET /api/v1/users/lightning/status", "POST /api/v1/recovery/complete",
	} {
		check(r, send(r, ben, "", "ann"), "")
	}
}

// End to end: the key Ann pastes is not stored in Ben's account.
func TestNameAccount_KeyStaysOutOfTheOtherAccount(t *testing.T) {
	h, store := testHandler(t)
	for _, u := range []string{"ann", "ben"} {
		if err := store.CreateUser(t.Context(), &storage.User{ID: u, Username: u, Role: "user"}); err != nil {
			t.Fatal(err)
		}
	}
	ben, _, err := sessionJWT(h, "ben", "ben")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	for _, named := range []string{"ann", ""} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys",
			strings.NewReader(`{"name":"mine","private_key":"`+strings.Repeat("11", 32)+`"}`))
		req.AddCookie(&http.Cookie{Name: "auth_token", Value: ben})
		if named != "" {
			req.Header.Set(accountHeader, named)
		}
		rec := httptest.NewRecorder()
		h.NameAccount(mux).ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Errorf("named %q: status %d, want 409", named, rec.Code)
		}
	}
	keys, err := store.ListKeys(t.Context(), "ben")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Errorf("%d keys stored in the other account", len(keys))
	}
}
