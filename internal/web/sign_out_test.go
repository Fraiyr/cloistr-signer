package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// /logout hands the session to the API's sign-out, which goes on if the browser
// leaves. If it fails, the person is told and keeps the cookie to try again.
func TestHandleLogout_UsesTheAPIsSignOut(t *testing.T) {
	for _, fail := range []error{nil, errors.New("store down")} {
		h, store, _ := testHandler(t)
		token, user := createTestUser(t, h, store, "u")
		var gotUser string
		h.SetSignOut(func(ctx context.Context, userID, sessionID string) error {
			if ctx.Err() != nil {
				t.Error("sign-out stopped because the browser left")
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Error("sign-out has no time limit")
			}
			if sessionID == "" {
				t.Error("no session named")
			}
			gotUser = userID
			return fail
		})
		ctx, leave := context.WithCancel(t.Context())
		leave()
		req := httptest.NewRequest(http.MethodGet, "/logout", nil).WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: "auth_token", Value: token})
		rec := httptest.NewRecorder()
		h.handleLogout(rec, req)
		if gotUser != user.ID {
			t.Errorf("signed out %q, want %q", gotUser, user.ID)
		}
		if ok, cookies := rec.Code == http.StatusFound, len(rec.Result().Cookies()); ok != (fail == nil) || (cookies > 0) != (fail == nil) {
			t.Errorf("sign-out error %v: status %d, %d cookies touched", fail, rec.Code, cookies)
		}
	}
}

type changingStore struct {
	storage.Storage
	hash string
}

func (s changingStore) CreateUserSession(ctx context.Context, sess *storage.UserSession) error {
	if err := s.UpdatePassword(ctx, sess.UserID, s.hash); err != nil {
		return err
	}
	return s.Storage.CreateUserSession(ctx, sess)
}

// As on the API's sign-in: a password changed meanwhile means no session.
func TestWebLogin_PasswordChangedMeanwhile(t *testing.T) {
	h, store, _ := testHandler(t)
	webLoginUser(t, store, false)
	hash, _ := auth.HashPassword("another-password", auth.TestingBcryptCost)
	h.storage = changingStore{store, hash}
	rec := webLogin(h, "correctpassword", "")
	if rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Errorf("status %d, cookies %v; want 401 and none", rec.Code, rec.Result().Cookies())
	}
	if l, err := store.ListUserSessions(t.Context(), "weblogin1"); err != nil || len(l) != 0 {
		t.Errorf("%d sessions, %v; want none", len(l), err)
	}
}
