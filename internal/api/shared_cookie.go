package api

import (
	"log/slog"
	"net/http"
	"slices"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// The auth_token cookie is shared by every Cloistr app in the browser, while a
// signer page may work with a bearer token of its own. The two can belong to
// different people: one leaves a page open, the other signs in. So a request
// may renew or clear the cookie only as far as the cookie is its own.

// cookieClaims returns who the request's auth_token cookie belongs to, or nil if
// there is none or it is no longer valid.
func (h *Handler) cookieClaims(r *http.Request) *auth.JWTClaims {
	c, err := r.Cookie("auth_token")
	if err != nil {
		return nil
	}
	claims, err := auth.ValidateJWT(h.authConfig, c.Value)
	if err != nil || h.ensureSessionLive(r.Context(), claims) != nil {
		return nil
	}
	return claims
}

// renewAuthCookie re-issues the cookie for the session of claims, if the cookie
// is of that very session. A browser that has no cookie gets none: someone may
// have signed out of it. The page keeps its own token; other apps ask to sign in.
func (h *Handler) renewAuthCookie(w http.ResponseWriter, r *http.Request, claims *auth.JWTClaims, token string, exp time.Time) {
	if c := h.cookieClaims(r); c != nil && c.SessionID == claims.SessionID {
		http.SetCookie(w, h.newAuthCookie(token, exp))
	}
}

// clearBrowserCookies signs the browser out after the sign-out of claims, which
// began at started. It clears only a cookie that came with the request and whose
// session is over. It does not if the same person has signed in again since: this
// answer may reach the browser after the new cookie, and would remove that one.
//
// With claims nil (no valid sign-in on the request) it always clears, so signing
// out works whatever state is left.
func (h *Handler) clearBrowserCookies(w http.ResponseWriter, r *http.Request, claims *auth.JWTClaims, started time.Time) {
	if claims != nil {
		if _, err := r.Cookie("auth_token"); err != nil || h.cookieClaims(r) != nil {
			return
		}
		sessions, err := h.storage.ListUserSessions(r.Context(), claims.UserID)
		if err != nil {
			slog.Warn("sign-out: cannot check for a newer sign-in", "user_id", claims.UserID, "error", err)
		}
		if slices.ContainsFunc(sessions, func(s *storage.UserSession) bool { return s.CreatedAt.After(started) }) {
			return
		}
	}
	http.SetCookie(w, h.clearAuthCookie())
	http.SetCookie(w, clearSplitHalfCookie())
}
