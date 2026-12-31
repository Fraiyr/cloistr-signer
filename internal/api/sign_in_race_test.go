package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// changingStore changes the password between the check of the old one and the
// moment the session is stored, as a password change on another device does.
type changingStore struct {
	storage.Storage
	hash string
}

func (s changingStore) CreateUserSession(ctx context.Context, sess *storage.UserSession) error {
	if err := s.UpdatePassword(ctx, sess.UserID, s.hash); err != nil {
		return err
	}
	if err := s.DeleteUserSessions(ctx, sess.UserID); err != nil {
		return err
	}
	return s.Storage.CreateUserSession(ctx, sess)
}

// A sign-in with the old password that overlaps the change gets no session.
func TestLogin_PasswordChangedMeanwhile(t *testing.T) {
	h, store := testHandler(t)
	old, _ := auth.HashPassword("the-old-password", auth.TestingBcryptCost)
	fresh, _ := auth.HashPassword("the-new-password", auth.TestingBcryptCost)
	if err := store.CreateUser(t.Context(), &storage.User{ID: "u", Username: "u", Role: "user", PasswordHash: old, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	h.storage = changingStore{store, fresh}
	login := func(password string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", strings.NewReader(`{"username":"u","password":"`+password+`"}`))
		rec := httptest.NewRecorder()
		h.handleUserLogin(rec, req)
		return rec
	}
	rec := login("the-old-password")
	if rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Errorf("status %d, cookies %v; want 401 and none", rec.Code, rec.Result().Cookies())
	}
	if l, err := store.ListUserSessions(t.Context(), "u"); err != nil || len(l) != 0 {
		t.Errorf("%d sessions, %v; want none", len(l), err)
	}
	if rec := login("the-new-password"); rec.Code != http.StatusOK {
		t.Errorf("the new password: status %d: %s", rec.Code, rec.Body)
	}
}

// Keys and seals that a sign-in loads while the person signs out are dropped.
func TestKeyLoad_SignedOutMeanwhile(t *testing.T) {
	opening, goOn := make(chan struct{}), make(chan struct{})
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/transit/decrypt/") {
			close(opening)
			<-goOn
		}
		inner.ServeHTTP(w, r)
	})
	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	createUserWithSession(t, store, "u", "tok", time.Now().Add(time.Hour), nil)
	pk := addVaultKey(t, store, "u")

	loaded := make(chan struct{})
	go func() { h.loadUserVaultKeys(t.Context(), "u", "tok"); close(loaded) }()
	<-opening
	if _, err := h.signOutEverywhere(t.Context(), "u", "test"); err != nil {
		t.Fatal(err)
	}
	close(goOn)
	<-loaded
	if h.signer.IsKeyLoaded(pk) {
		t.Error("the key is loaded although its owner signed out")
	}
}
