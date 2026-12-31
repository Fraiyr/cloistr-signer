package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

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

// Only an event made for a recovery counts as its proof.
func TestRecovery_ProofNeedsItsMark(t *testing.T) {
	f := newRecoveryFixture(t)
	for _, tags := range []nostr.Tags{nil, {{"cloistr-confirm", "another-action"}}, {{"cloistr-confirm"}}, {{"action", "recover-account"}}} {
		challenge := f.requestChallenge(t, "alice")
		ev := nostr.Event{Kind: recoveryAuthKind, CreatedAt: nostr.Now(), Tags: append(nostr.Tags{{"challenge", challenge}}, tags...)}
		if err := ev.Sign(f.priv); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(ev)
		w := f.post(t, "/api/v1/recovery/complete", recoveryCompleteRequest{Challenge: challenge, SignedEvent: string(raw), NewPassword: "a-brand-new-password"})
		if w.Code != http.StatusUnauthorized {
			t.Errorf("tags %v: status %d, want 401", tags, w.Code)
		}
	}
	if u, _ := f.store.GetUser(t.Context(), f.user.ID); auth.VerifyPassword("a-brand-new-password", u.PasswordHash) {
		t.Error("the password was changed")
	}
}

// A threshold key is no proof, marked or not; somebody else's share under the
// same pubkey changes nothing.
func TestRecovery_ThresholdKeyIsNoProof(t *testing.T) {
	for owner, want := range map[string]int{"user-1": http.StatusUnauthorized, "someone-else": http.StatusOK} {
		f := newRecoveryFixture(t)
		pk, _ := nostr.GetPublicKey(f.priv)
		if err := f.store.CreateFrostKey(t.Context(), &storage.FrostKey{ID: "fk", Name: "fk", Pubkey: pk, OwnerID: owner}); err != nil {
			t.Fatal(err)
		}
		if w := recoverAccount(t, f, "a-brand-new-password"); w.Code != want {
			t.Errorf("owner %s: status %d, want %d: %s", owner, w.Code, want, w.Body)
		}
	}
}

// After a recovery no app has access any more, nor a link to get it. Another
// account's apps and links stay.
func TestRecovery_RemovesAppAccess(t *testing.T) {
	f := newRecoveryFixture(t)
	keys, err := f.store.ListKeys(t.Context(), f.user.ID)
	if err != nil || len(keys) == 0 {
		t.Fatalf("setup: %d keys, %v", len(keys), err)
	}
	other := addVaultKey(t, f.store, "someone-else")
	for _, pk := range []string{keys[0].Pubkey, other} {
		if err := f.store.SetPermission(t.Context(), &storage.Permission{KeyID: pk, UserPubkey: "app", Methods: []string{"*"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, pk := range []string{keys[0].Pubkey, other} {
		if err := f.store.CreateBunkerSecret(t.Context(), &storage.BunkerSecret{ID: pk, KeyPubkey: pk, Secret: "link-" + pk,
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if w := recoverAccount(t, f, "a-brand-new-password"); w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if p, err := f.store.ListPermissions(t.Context(), keys[0].Pubkey); err != nil || len(p) != 0 {
		t.Errorf("%d grants left, %v", len(p), err)
	}
	if p, err := f.store.ListPermissions(t.Context(), other); err != nil || len(p) != 1 {
		t.Errorf("another account: %d grants, %v", len(p), err)
	}
	if _, err := f.store.ValidateBunkerSecret(t.Context(), keys[0].Pubkey, "link-"+keys[0].Pubkey); err == nil {
		t.Error("a connect link made before the recovery still works")
	}
	if _, err := f.store.ValidateBunkerSecret(t.Context(), other, "link-"+other); err != nil {
		t.Errorf("another account's connect link: %v", err)
	}
}

// grantStore adds grants on keys that the memory store refuses (threshold keys);
// Postgres allows them.
type grantStore struct {
	storage.Storage
	grants map[string]string // key -> app
}

func (g grantStore) ListPermissions(_ context.Context, key string) ([]*storage.Permission, error) {
	if app, ok := g.grants[key]; ok {
		return []*storage.Permission{{KeyID: key, UserPubkey: app}}, nil
	}
	return nil, nil
}

func (g grantStore) DeletePermission(_ context.Context, key, _ string) error {
	delete(g.grants, key)
	return nil
}

// Threshold keys can have grants too. Those of other people stay.
func TestDeleteAppAccess_ThresholdKeys(t *testing.T) {
	own, other := strings.Repeat("a3", 32), strings.Repeat("a4", 32)
	store := grantStore{storage.NewMemoryStorage(), map[string]string{own: "app", other: "app"}}
	for pk, owner := range map[string]string{own: "u", other: "v"} {
		if err := store.CreateFrostKey(t.Context(), &storage.FrostKey{ID: pk[:16], Name: owner, Pubkey: pk, OwnerID: owner}); err != nil {
			t.Fatal(err)
		}
	}
	h := &Handler{storage: store}
	if err := h.deleteAppAccess(t.Context(), "u", nil); err != nil {
		t.Fatal(err)
	}
	if _, left := store.grants[own]; left || len(store.grants) != 1 {
		t.Errorf("grants left: %v; want only the other person's", store.grants)
	}
}
