package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// recoverAccount runs a full recovery and returns the answer.
func recoverAccount(t *testing.T, f *recoveryFixture, newPassword string) *httptest.ResponseRecorder {
	t.Helper()
	challenge := f.requestChallenge(t, "alice")
	return f.post(t, "/api/v1/recovery/complete", recoveryCompleteRequest{
		Challenge:   challenge,
		SignedEvent: signChallenge(t, f.priv, challenge, time.Now()),
		NewPassword: newPassword,
		Nsec:        f.priv,
	})
}

func signedIn(h *Handler, token string) bool {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	_, err := h.validateAuthHeader(req)
	return err == nil
}

// Whoever got in is out once the owner has recovered the account. Other accounts
// are not touched.
func TestRecovery_EndsEverySession(t *testing.T) {
	f := newRecoveryFixture(t)
	stranger, _, err := sessionJWT(f.h, f.user.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := sessionJWT(f.h, "someone-else", "bob")
	if err != nil {
		t.Fatal(err)
	}
	vaultKey := addVaultKey(t, f.store, f.user.ID)
	f.h.signer.RegisterKey(vaultKey, nostrTestKey)
	if !signedIn(f.h, stranger) {
		t.Fatal("setup: the stranger is not signed in")
	}

	if w := recoverAccount(t, f, "a-brand-new-password"); w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if signedIn(f.h, stranger) {
		t.Error("the stranger is still signed in after the recovery")
	}
	if f.h.signer.IsKeyLoaded(vaultKey) {
		t.Error("a key opened by the earlier sign-in is still loaded")
	}
	if !signedIn(f.h, other) {
		t.Error("another account was signed out")
	}
}

// A failed attempt signs nobody out: anyone can start a recovery.
func TestRecovery_FailedAttemptEndsNothing(t *testing.T) {
	f := newRecoveryFixture(t)
	owner, _, err := sessionJWT(f.h, f.user.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	f.priv = nostrTestKey // not the account's key
	if w := recoverAccount(t, f, "a-brand-new-password"); w.Code == http.StatusOK {
		t.Fatal("setup: a foreign key was accepted")
	}
	if !signedIn(f.h, owner) {
		t.Error("a refused recovery signed the owner out")
	}
}

// If the sessions cannot be ended, the owner hears it, and that the new password
// is set.
func TestRecovery_ReportsWhenSessionsRemain(t *testing.T) {
	f := newRecoveryFixture(t)
	f.h.storage = ctxStore{Storage: f.store, deleteErr: errors.New("store down")}
	if w := recoverAccount(t, f, "a-brand-new-password"); w.Code != http.StatusInternalServerError {
		t.Errorf("status %d, want 500: %s", w.Code, w.Body)
	}
	var user *storage.User
	user, err := f.store.GetUser(t.Context(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !auth.VerifyPassword("a-brand-new-password", user.PasswordHash) {
		t.Error("the answer says the new password is set, but it is not")
	}
}

const nostrTestKey = "1111111111111111111111111111111111111111111111111111111111111111"
