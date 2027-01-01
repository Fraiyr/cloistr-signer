package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Deleting an account signs the browser out as a sign-out does; a wrong password
// is called just that and signs nobody out.
func TestSelfDelete_SignsTheBrowserOut(t *testing.T) {
	h, _, _, _ := deletionFixture(t)
	token := makeSessionToken(t, h, testUserIDSess)
	del := func(password string) (*httptest.ResponseRecorder, bool) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"password": password, "confirm": "ssotest"})
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/users/me", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		req.AddCookie(&http.Cookie{Name: "auth_token", Value: token})
		rr := httptest.NewRecorder()
		h.handleUserMe(rr, req)
		out := false
		for _, c := range rr.Result().Cookies() {
			out = out || c.Name == "auth_token" && c.MaxAge < 0
		}
		return rr, out
	}
	if rr, out := del("wrong"); rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Body.String(), "That password is not right.") || out {
		t.Errorf("wrong password: %d %s, signed out %v", rr.Code, rr.Body, out)
	}
	if rr, out := del(delPassword); rr.Code != http.StatusOK || !out {
		t.Errorf("deleted: %d %s, signed out %v", rr.Code, rr.Body, out)
	}
}
