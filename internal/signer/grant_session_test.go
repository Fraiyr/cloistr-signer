package signer

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

type sessionsDownStore struct{ storage.Storage }

func (sessionsDownStore) GetUserSession(context.Context, string) (*storage.UserSession, error) {
	return nil, errors.New("store down")
}

// A grant made by a web sign-in ends with it; one without a sign-in stays. If the
// sign-in cannot be checked, the grant counts.
func TestGrantFor_EndsWithItsSignIn(t *testing.T) {
	store := storage.NewMemoryStorage()
	if err := store.CreateKey(t.Context(), &storage.Key{ID: "k", Name: "k", Pubkey: "k", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUserSession(t.Context(), &storage.UserSession{ID: "s", UserID: "u", ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for client, session := range map[string]string{"page": "s", "linked": ""} {
		if err := store.SetPermission(t.Context(), &storage.Permission{KeyID: "k", UserPubkey: client, Methods: []string{"*"}, SessionID: session}); err != nil {
			t.Fatal(err)
		}
	}
	s := New(&config.Config{}, store, relay.NewClient(nil), nil, nil, nil, nil)
	check := func(when, client string, want error) {
		t.Helper()
		perm, err := s.grantFor(t.Context(), "k", client)
		if !errors.Is(err, want) || (perm == nil) != (want != nil) {
			t.Errorf("%s, %s: grant %v, err %v; want %v", when, client, perm != nil, err, want)
		}
	}
	check("signed in", "page", nil)
	check("signed in", "linked", nil)
	if err := store.DeleteUserSession(t.Context(), "s"); err != nil {
		t.Fatal(err)
	}
	check("signed out", "page", storage.ErrSignInEnded)
	check("signed out", "linked", nil)
	check("signed out", "stranger", storage.ErrNotAuthorized)
	s.storage = sessionsDownStore{store}
	check("store down", "page", nil)
}

// The refusal must start the "sign in again" of pages already open, on the live
// @cloistr/ui (0.58.4) as well as on the next one: GRANT_GONE_MESSAGE in their
// lib/signerReauth, copied here. The first only knows a final "unauthorized".
func TestSignInEndedRefusal_StartsReauthOnOldAndNewPages(t *testing.T) {
	for ui, known := range map[string]string{
		"0.58.4": `(^|: )unauthorized$`,
		"0.59.2": `(^|: )(unauthorized|this sign-in has ended, sign in again)$`,
	} {
		for _, got := range []string{SignInEndedRefusal, "Failed to sign event: " + SignInEndedRefusal} {
			if !regexp.MustCompile(known).MatchString(got) {
				t.Errorf("@cloistr/ui %s does not know %q", ui, got)
			}
		}
	}
}
