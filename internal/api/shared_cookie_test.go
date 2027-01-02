package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Ann's page works with her own token; the browser's cookie may be hers, that of
// another sign-in, or gone.
func TestSharedCookie(t *testing.T) {
	f := newStayFixture(t)
	f.h.config.StaySignedIn.IdleDays = 90
	// In place from the start: a sign-in goes on reading h.storage after its answer.
	back := &loginDuringSignOut{Storage: f.store}
	f.h.storage = back
	login := func() (token, session, user string) {
		resp, _ := f.loginWith(t, f.h, "until_signout", false)
		c := claimsOf(t, f.h, resp.Token)
		return resp.Token, c.SessionID, c.UserID
	}
	back.login = func() { login() }
	ann, annSession, _ := login()
	annElsewhere, _, _ := login()
	ben, _, err := sessionJWT(f.h, "ben", "ben")
	if err != nil {
		t.Fatal(err)
	}
	// call returns the auth_token cookie the answer sets, or nil.
	call := func(handler http.HandlerFunc, method, bearer, cookie string) *http.Cookie {
		t.Helper()
		req := httptest.NewRequest(method, "/", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "auth_token", Value: cookie})
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == "auth_token" {
				return c
			}
		}
		return nil
	}

	cookies := []struct {
		name, cookie string
		renewed      bool
	}{
		{"same session", ann, true},
		{"someone else", ben, false},
		{"another session of hers", annElsewhere, false},
		{"none", "", false},
		{"unreadable", "x", false},
	}
	for name, route := range map[string]struct {
		handler http.HandlerFunc
		method  string
	}{
		"refresh":  {f.h.handleSessionRefresh, http.MethodPost},
		"users/me": {f.h.handleUserMe, http.MethodGet},
	} {
		for _, c := range cookies {
			t.Run(name+", cookie: "+c.name, func(t *testing.T) {
				// users/me renews only when the session has moved on a while.
				soon := time.Now().Add(10 * 24 * time.Hour)
				_ = f.store.ExtendUserSession(t.Context(), annSession, soon)
				got := call(route.handler, route.method, ann, c.cookie)
				if (got != nil) != c.renewed {
					t.Fatalf("cookie set = %v, want %v", got != nil, c.renewed)
				}
				if got != nil && claimsOf(t, f.h, got.Value).SessionID != annSession {
					t.Error("cookie is of another session")
				}
			})
		}
	}

	for name, route := range map[string]struct {
		handler http.HandlerFunc
		method  string
	}{
		"session/logout":  {f.h.handleSessionLogout, http.MethodPost},
		"logout":          {f.h.handleUserLogout, http.MethodPost},
		"delete sessions": {f.h.handleUserSessions, http.MethodDelete},
	} {
		t.Run(name, func(t *testing.T) {
			mine, _, _ := login()
			if got := call(route.handler, route.method, mine, ben); got != nil {
				t.Error("signing Ann out signed Ben out of the browser")
			}
			mine, _, _ = login()
			if got := call(route.handler, route.method, mine, mine); got == nil || got.MaxAge >= 0 {
				t.Errorf("her own cookie was not cleared: %v", got)
			}
			mine, _, _ = login()
			if got := call(route.handler, route.method, mine, ""); got != nil {
				t.Error("a cookie the request did not carry was cleared")
			}
			// She is back before the answer is out: it must not remove the new cookie.
			mine, _, _ = login()
			back.armed.Store(true)
			got := call(route.handler, route.method, mine, mine)
			if back.armed.Swap(false) {
				t.Fatal("setup: nobody signed in meanwhile")
			}
			if got != nil {
				t.Error("the answer removes the cookie of a newer sign-in")
			}
		})
	}
}

// loginDuringSignOut, once armed, signs the same person in right after the sign-out
// has ended their session.
type loginDuringSignOut struct {
	storage.Storage
	login func()
	armed atomic.Bool
}

func (s *loginDuringSignOut) after(err error) error {
	if err == nil && s.armed.Swap(false) {
		s.login()
	}
	return err
}

func (s *loginDuringSignOut) DeleteUserSession(ctx context.Context, id string) error {
	return s.after(s.Storage.DeleteUserSession(ctx, id))
}

func (s *loginDuringSignOut) DeleteUserSessions(ctx context.Context, id string) error {
	return s.after(s.Storage.DeleteUserSessions(ctx, id))
}

// A caller that sends its token in a header has no cookie to renew: it gets the
// new token in the answer. A browser does not.
func TestUserMe_RenewedTokenWithoutCookie(t *testing.T) {
	f := newStayFixture(t)
	f.h.config.StaySignedIn.IdleDays = 90
	resp, _ := f.loginWith(t, f.h, "until_signout", false)
	session := claimsOf(t, f.h, resp.Token).SessionID
	me := func(cookie bool) UserResponse {
		t.Helper()
		_ = f.store.ExtendUserSession(t.Context(), session, time.Now().Add(10*24*time.Hour))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+resp.Token)
		if cookie {
			req.AddCookie(&http.Cookie{Name: "auth_token", Value: resp.Token})
		}
		rec := httptest.NewRecorder()
		f.h.handleUserMe(rec, req)
		var out UserResponse
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := me(false).Renewed
	if got == nil || claimsOf(t, f.h, got.Token).SessionID != session || !near(got.ExpiresAt, time.Now().Add(90*24*time.Hour)) {
		t.Errorf("renewed = %+v, want a token of the same session for 90 days", got)
	}
	if me(true).Renewed != nil {
		t.Error("the token went into the body although the cookie was renewed")
	}
}
