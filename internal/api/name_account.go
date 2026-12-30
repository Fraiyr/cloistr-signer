package api

import (
	"net/http"
	"strings"
)

// accountHeader names the account (user ID) a page is showing.
const accountHeader = "X-Cloistr-Account"

// Codes a page acts on; both come with 409.
const (
	codeAccountMismatch = "account_mismatch" // someone else is signed in
	codeAccountRequired = "account_required" // the request must name its account
)

// NameAccount refuses a request that names another account than the one its
// session belongs to. The session cookie is shared by the whole browser, so a
// page left open can otherwise act on an account it is not showing.
//
// On routes that change the account itself (changesAccount), a request signed
// in by cookie must name its account: a page from before this check cannot, and
// may be the one left open. A bearer token belongs to the page that sends it.
func (h *Handler) NameAccount(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, isAPI := strings.CutPrefix(r.URL.Path, "/api/v1/")
		if !isAPI || r.Method == http.MethodOptions || isSignIn(path) {
			next.ServeHTTP(w, r)
			return
		}
		named := r.Header.Get(accountHeader)
		if named == "" {
			if changesAccount(r.Method, path) && signedInByCookie(r) {
				h.errorResponseCode(w, http.StatusConflict, codeAccountRequired,
					"this page is out of date; reload it and try again")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		// Without a valid session the handler answers 401 itself.
		if claims, err := h.validateAuthHeader(r); err == nil && claims.UserID != named {
			h.errorResponseCode(w, http.StatusConflict, codeAccountMismatch,
				"someone else signed in here; reload the page")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// signedInByCookie reports whether requestToken would take the cookie.
func signedInByCookie(r *http.Request) bool {
	bearer := r.Clone(r.Context())
	bearer.Header.Del("Cookie")
	return requestToken(bearer) == "" && requestToken(r) != ""
}

// isSignIn: these start a session, whoever the browser is signed in as now.
func isSignIn(path string) bool {
	switch path {
	case "users/login", "users/register", "users/lightning/challenge",
		"users/lightning/status", "users/lightning/confirm":
		return true
	}
	return strings.HasPrefix(path, "users/passkey/login/") || strings.HasPrefix(path, "recovery/")
}

// changesAccount lists the routes that act on whichever account the session
// belongs to. Routes on an existing key are not here: they check its owner.
// session/logout and nostrconnect/session are not either: other apps call them
// with the cookie alone.
func changesAccount(method, path string) bool {
	switch method + " " + strings.TrimSuffix(path, "/") {
	case "POST keys",
		"POST keys/frost-migrate-b/init",
		"POST keys/frost-migrate-b/finalize",
		"POST users/passkey/register/begin",
		"POST users/passkey/register/finish",
		"POST users/lightning/link/challenge",
		"POST users/mfa/setup",
		"POST users/mfa/verify",
		"POST users/logout",
		"DELETE users/sessions",
		"PUT users/recovery",
		"POST nostrconnect/revoke",
		"POST frost/keys",
		"POST frost/user-dkg/round1",
		"POST frost/user-dkg/round2",
		"POST frost/user-dkg/finalize",
		"POST frost/cosign-listener/register":
		return true
	}
	return method == http.MethodPost && (path == "frost/shares" || strings.HasPrefix(path, "frost/shares/"))
}
