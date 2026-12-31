package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A page that signs out names the account it shows. If somebody else is signed in
// by now, nothing of theirs changes, the cookies included.
func TestSessionLogout_NamedAccount(t *testing.T) {
	first, second, threshold := strings.Repeat("a1", 32), strings.Repeat("a2", 32), strings.Repeat("a3", 32)
	stranger := strings.Repeat("bb", 32)
	for name, tc := range map[string]struct {
		account string
		ended   bool
	}{
		"nobody named":       {"", true},
		"one key":            {first, true},
		"the other key":      {second, true},
		"capital letters":    {strings.ToUpper(second), true},
		"a threshold key":    {threshold, true},
		"another's key":      {stranger, false},
		"another's by share": {strings.Repeat("cc", 32), false},
		"not a key":          {"x", false},
	} {
		t.Run(name, func(t *testing.T) {
			h, store := testHandler(t)
			if err := store.CreateUser(t.Context(), &storage.User{ID: "u", Username: "u", Role: "user"}); err != nil {
				t.Fatal(err)
			}
			for pk, owner := range map[string]string{first: "u", second: "u", stranger: "v"} {
				if err := store.CreateKey(t.Context(), &storage.Key{ID: pk[:16], Name: pk[:4], Pubkey: pk, OwnerID: owner, CreatedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			for pk, owner := range map[string]string{threshold: "u", strings.Repeat("cc", 32): "v"} {
				if err := store.CreateFrostKey(t.Context(), &storage.FrostKey{ID: pk[:16], Name: pk[:4], Pubkey: pk, OwnerID: owner}); err != nil {
					t.Fatal(err)
				}
			}
			token, _, err := sessionJWT(h, "u", "u")
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/users/session/logout?account="+tc.account, nil)
			req.AddCookie(&http.Cookie{Name: "auth_token", Value: token})
			rec := httptest.NewRecorder()
			h.handleSessionLogout(rec, req)
			var answer map[string]string
			if err := json.NewDecoder(rec.Body).Decode(&answer); err != nil {
				t.Fatal(err)
			}
			left, err := store.ListUserSessions(t.Context(), "u")
			if err != nil {
				t.Fatal(err)
			}
			if tc.ended {
				if rec.Code != http.StatusOK || len(left) != 0 || len(rec.Result().Cookies()) == 0 || answer["account"] != strings.ToLower(tc.account) {
					t.Errorf("status %d, %d sessions left, %d cookies, answer %v", rec.Code, len(left), len(rec.Result().Cookies()), answer)
				}
				return
			}
			if rec.Code != http.StatusConflict || answer["code"] != "account_mismatch" || len(left) != 1 || len(rec.Result().Cookies()) != 0 {
				t.Errorf("status %d, %d sessions left, %d cookies touched, answer %v", rec.Code, len(left), len(rec.Result().Cookies()), answer)
			}
		})
	}
}
