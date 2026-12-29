package api

import (
	"net/http"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/authguard"
)

// authGuard returns the shared attempt-limit, lockout and MFA checks used by
// sign-in, self-delete and key export (and, via the web package, the legacy
// web sign-in).
func (h *Handler) authGuard() *authguard.Guard {
	return &authguard.Guard{Store: h.storage, Auth: h.authConfig, Cfg: h.config, Limiter: h.limiter, IPHasher: h.ipHasher}
}

// settingsAttempt applies the shared settings attempt limit for a signed-in
// account. On refusal it has already answered and returns nil.
func (h *Handler) settingsAttempt(w http.ResponseWriter, r *http.Request, userID string) *authguard.Attempt {
	a, status := h.authGuard().BeginSettings(r, userID)
	switch status {
	case authguard.SettingsOK:
		return a
	case authguard.SettingsLimited:
		h.errorResponse(w, http.StatusTooManyRequests, "too many attempts; try again later")
	default:
		h.errorResponse(w, http.StatusServiceUnavailable, "this check is unavailable right now; try again later")
	}
	return nil
}
