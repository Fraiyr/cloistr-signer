package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

type sealsDownStore struct{ storage.Storage }

func (sealsDownStore) ListSessionSealsBySession(context.Context, string) ([]*storage.SessionSeal, error) {
	return nil, errors.New("database down")
}

// "This sign-in has a fixed lifetime" makes a client stop asking for good. It is
// not the answer while the seals are still being written or cannot be read.
func TestSessionRefresh_SaysTryAgain(t *testing.T) {
	h, store := testHandler(t)
	h.stay = &staySignedIn{}
	token := makeSessionToken(t, h, testUserIDSess)
	refresh := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/session/refresh", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.handleSessionRefresh(rec, req)
		return rec
	}
	if rec := refresh(); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Errorf("right after the sign-in: status %d, Retry-After %q; want 503 with one", rec.Code, rec.Header().Get("Retry-After"))
	}
	h.stayNow = func() time.Time { return time.Now().Add(2 * sealsWrittenWithin) }
	if rec := refresh(); rec.Code != http.StatusConflict {
		t.Errorf("later, still without seals: status %d, want 409", rec.Code)
	}
	h.storage = sealsDownStore{store}
	if rec := refresh(); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("seals cannot be read: status %d, want 503", rec.Code)
	}
}
