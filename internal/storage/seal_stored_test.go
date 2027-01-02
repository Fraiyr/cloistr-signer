package storage

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
)

// No column of any table shows a secret after it was written, nor after the pass
// over what was stored before; everything still reads the same.
func TestSecrets_StoredSealed(t *testing.T) {
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sqlite", "postgres"} {
		t.Run(name, func(t *testing.T) {
			var s Storage
			if name == "postgres" {
				if os.Getenv("TEST_DATABASE_URL") == "" && os.Getenv("CI") == "" {
					t.Skip("TEST_DATABASE_URL not set")
				}
				s = getTestPostgresStorage(t)
			} else if s, err = NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db")); err != nil {
				t.Fatal(err)
			}
			ctx, now, later := t.Context(), time.Now(), time.Now().Add(time.Hour)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			write := func(u string) {
				t.Helper()
				user := &User{ID: u, Username: u, Role: "user", PasswordHash: "x", CreatedAt: now}
				must(s.CreateUser(ctx, user))
				user.MFASecret, user.MFAEnabled = "hidden-mfa", true
				must(s.UpdateUser(ctx, user))
				must(s.CreateUser(ctx, &User{ID: u + "2", Username: u + "2", Role: "user", PasswordHash: "x", MFASecret: "hidden-mfa", CreatedAt: now}))
				key := &Key{ID: u + "k", Name: u + "k", Pubkey: u + "p", OwnerID: u, KeyType: KeyTypeProxy, EncryptedNsec: "x", BunkerURI: "hidden-first", CreatedAt: now}
				must(s.CreateKey(ctx, key))
				key.BunkerURI = "hidden-uri"
				must(s.UpdateKey(ctx, key))
				must(s.CreateFrostKey(ctx, &FrostKey{ID: u + "f", Name: u, Pubkey: u + "fp", OwnerID: u, Threshold: 2, TotalShares: 2, GroupPublicKey: []byte{1}, VerificationShares: []byte{1}, CreatedAt: now}))
				must(s.CreateFrostShare(ctx, &FrostShare{ID: u + "s", FrostKeyID: u + "f", ShareIndex: 1, EncryptedShare: []byte{1}, HolderBunkerURI: "hidden-holder", CreatedAt: now}))
				must(s.CreateSession(ctx, &Session{ID: u + "a", KeyID: u + "p", ClientPubkey: "app", Permissions: []string{"ping"}, CreatedAt: now, ExpiresAt: later, VaultToken: "hidden-app"}))
				must(s.CreateUserSession(ctx, &UserSession{ID: u + "w", UserID: u, Token: "t", VaultToken: "hidden-early", CreatedAt: now, ExpiresAt: later}))
				must(s.UpdateUserSessionVaultToken(ctx, u+"w", "hidden-web"))
			}
			reads := func(u string) {
				t.Helper()
				user, err := s.GetUser(ctx, u)
				must(err)
				key, err := s.GetKey(ctx, u+"k")
				must(err)
				share, err := s.GetFrostShare(ctx, u+"s")
				must(err)
				app, err := s.GetSessionByClient(ctx, u+"p", "app")
				must(err)
				web, err := s.GetUserSession(ctx, u+"w")
				must(err)
				got := []string{user.MFASecret, key.BunkerURI, share.HolderBunkerURI, app.VaultToken, web.VaultToken}
				if !slices.Equal(got, []string{"hidden-mfa", "hidden-uri", "hidden-holder", "hidden-app", "hidden-web"}) {
					t.Errorf("%s reads %v", u, got)
				}
			}
			write("old") // no key set: as a release before this one wrote
			if n := len(rowsNaming(t, s, "hidden-")); n != 6 {
				t.Fatalf("%d readable values before, want 6; the test sees nothing", n)
			}
			s.(SecretHolder).SetEncryptor(enc)
			write("new")
			reads("new")
			reads("old")
			if left := rowsNaming(t, s, "hidden-"); len(left) != 6 {
				t.Errorf("a new value is stored readable: %v", left)
			}

			// Where sessions are in a cache, the old table of web sessions stays.
			sealed, left, err := s.(SecretSealer).SealStoredSecrets(ctx, false)
			if err != nil || sealed != 5 || left != 0 {
				t.Fatalf("sealed %d, left %d, %v", sealed, left, err)
			}
			if rest := rowsNaming(t, s, "hidden-"); !slices.Equal(rest, []string{"signer_web_sessions.vault_token"}) {
				t.Errorf("readable: %v", rest)
			}
			if sealed, _, err = s.(SecretSealer).SealStoredSecrets(ctx, true); err != nil || sealed != 1 {
				t.Errorf("web sessions: sealed %d, %v", sealed, err)
			}
			if sealed, left, err = s.(SecretSealer).SealStoredSecrets(ctx, true); err != nil || sealed != 0 || left != 0 {
				t.Errorf("a pass over nothing: %d, %d, %v", sealed, left, err)
			}
			if rest := rowsNaming(t, s, "hidden-"); len(rest) != 0 {
				t.Errorf("readable: %v", rest)
			}
			reads("old")
			reads("new")

			// An app that connects again writes over its row: the value must be
			// sealed for the id the row has afterwards.
			if name == "postgres" {
				must(s.CreateSession(ctx, &Session{ID: "another-id", KeyID: "newp", ClientPubkey: "app", Permissions: []string{"ping"}, CreatedAt: now, ExpiresAt: later, VaultToken: "hidden-again"}))
				if again, err := s.GetSessionByClient(ctx, "newp", "app"); err != nil || again.VaultToken != "hidden-again" {
					t.Errorf("after connecting again: %+v, %v", again, err)
				}
			}
		})
	}
}
