package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// ctxStore fails on a cancelled context, as the real stores do.
type ctxStore struct {
	storage.Storage
	deleteErr error
}

func (s ctxStore) ListUserSessions(ctx context.Context, id string) ([]*storage.UserSession, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return s.Storage.ListUserSessions(ctx, id)
}

func (s ctxStore) DeleteUserSessions(ctx context.Context, id string) error {
	if err := errors.Join(ctx.Err(), s.deleteErr); err != nil {
		return err
	}
	return s.Storage.DeleteUserSessions(ctx, id)
}

func (s ctxStore) DeleteUserSession(ctx context.Context, id string) error {
	if err := errors.Join(ctx.Err(), s.deleteErr); err != nil {
		return err
	}
	return s.Storage.DeleteUserSession(ctx, id)
}

// The browser leaves the page while Vault is revoking the token: the session is
// over all the same.
func TestSignOut_ClientGone(t *testing.T) {
	for name, route := range map[string]func(*Handler) (http.HandlerFunc, string){
		"logout":          func(h *Handler) (http.HandlerFunc, string) { return h.handleUserLogout, http.MethodPost },
		"session/logout":  func(h *Handler) (http.HandlerFunc, string) { return h.handleSessionLogout, http.MethodPost },
		"delete sessions": func(h *Handler) (http.HandlerFunc, string) { return h.handleUserSessions, http.MethodDelete },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			revoked := make(chan struct{}, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/auth/token/revoke") {
					leave()
					revoked <- struct{}{}
				}
			}))
			t.Cleanup(srv.Close)
			h, store := testHandler(t)
			h.storage = ctxStore{Storage: store}
			h.vaultClient = mustVaultClient(t, srv.URL)
			h.config.Vault.Enabled = true
			token, _, err := sessionJWT(h, "u", "u")
			if err != nil {
				t.Fatal(err)
			}
			sessions, _ := store.ListUserSessions(t.Context(), "u")
			if err := store.UpdateUserSessionVaultToken(t.Context(), sessions[0].ID, "tok"); err != nil {
				t.Fatal(err)
			}
			handler, method := route(h)
			req := httptest.NewRequest(method, "/", nil).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("status %d: %s", rec.Code, rec.Body)
			}
			select {
			case <-revoked:
			case <-time.After(5 * time.Second):
				t.Error("the Vault token was not revoked")
			}
			if left, _ := store.ListUserSessions(t.Context(), "u"); len(left) != 0 {
				t.Errorf("%d sessions still valid after signing out", len(left))
			}
		})
	}
}

// A sign-out that did not work says so.
func TestSignOut_ReportsFailure(t *testing.T) {
	h, store := testHandler(t)
	h.storage = ctxStore{Storage: store, deleteErr: errors.New("store down")}
	token, _, err := sessionJWT(h, "u", "u")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		method  string
	}{
		"logout":          {h.handleUserLogout, http.MethodPost},
		"session/logout":  {h.handleSessionLogout, http.MethodPost},
		"delete sessions": {h.handleUserSessions, http.MethodDelete},
	} {
		req := httptest.NewRequest(c.method, "/", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		c.handler(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s: status %d, want 500", name, rec.Code)
		}
		// Still signed in, so still with the cookie: a second try must find them.
		if c := rec.Result().Cookies(); len(c) != 0 {
			t.Errorf("%s: cookies touched although the sessions live: %v", name, c)
		}
	}
}

// Signing out everywhere while a start is just opening that person's key: the
// key does not stay loaded.
func TestSignOut_RestoreBesideIt(t *testing.T) {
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
	if err := store.CreateUser(t.Context(), &storage.User{ID: "u", Username: "u", Role: "user"}); err != nil {
		t.Fatal(err)
	}
	token, _, err := sessionJWT(h, "u", "u")
	if err != nil {
		t.Fatal(err)
	}
	sessions, _ := store.ListUserSessions(t.Context(), "u")
	if err := store.UpdateUserSessionVaultToken(t.Context(), sessions[0].ID, "tok"); err != nil {
		t.Fatal(err)
	}
	pk := addVaultKey(t, store, "u")

	restored := make(chan struct{})
	go func() { _, _ = h.restoreVaultKeys(t.Context(), maxRestoreTokens, nil); close(restored) }()
	<-opening
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.handleUserLogout(httptest.NewRecorder(), req)
	close(goOn)
	<-restored
	if h.signer.IsKeyLoaded(pk) {
		t.Error("the key is loaded although its owner signed out")
	}
}
