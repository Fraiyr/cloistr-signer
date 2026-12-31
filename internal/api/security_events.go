package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/safe"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// noteSecurityEvent keeps an event for the account's owner. What happened has
// happened: a note that cannot be written is logged and stops nothing.
func (h *Handler) noteSecurityEvent(ctx context.Context, userID, typ string, ok bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := h.storage.RecordSecurityEvent(ctx, userID, typ, ok); err != nil {
		slog.Error("security event not recorded", "user_id", userID, "type", typ, "ok", ok, "error", err)
	}
}

// noteRefusedRecovery does not make the caller, a stranger so far, wait for the
// note: the time of the answer must not tell them about the account.
func (h *Handler) noteRefusedRecovery(ctx context.Context, userID string) {
	if userID == "" {
		return
	}
	go func() {
		defer safe.Recover("noting a refused recovery")
		h.noteSecurityEvent(ctx, userID, storage.SecurityRecovery, false)
	}()
}

// handleSecurityEvents: GET /api/v1/users/security-events, the caller's own.
func (h *Handler) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}
	events, err := h.storage.ListSecurityEvents(r.Context(), claims.UserID, 500)
	if err != nil {
		slog.Error("list security events", "user_id", claims.UserID, "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "could not read your security events")
		return
	}
	h.jsonResponse(w, http.StatusOK, map[string]any{
		"events": events, "kept_days": int(storage.SecurityEventsKept.Hours() / 24),
	})
}
