package storage

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
)

// Every way to read a row gives the same secret whether it is stored as it is or
// sealed; what cannot be opened is never lost by a later write of the row.
func TestSecrets_ReadInBothForms(t *testing.T) {
	sq, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	type store struct {
		Storage
		db          *sql.DB
		ph          func(int) string
		appSessions string
	}
	stores := map[string]store{"sqlite": {sq, sq.db, func(int) string { return "?" }, "signer_nip46_sessions"}}
	if os.Getenv("TEST_DATABASE_URL") != "" {
		ps := getTestPostgresStorage(t)
		stores["postgres"] = store{ps, ps.db, func(n int) string { return fmt.Sprintf("$%d", n) }, "signer_sessions"}
	}
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypto.NewEncryptor(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range stores {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			now, later := time.Now(), time.Now().Add(time.Hour)
			must(s.CreateUser(ctx, &User{ID: "u", Username: "u", Email: "u@x", Role: "user", PasswordHash: "x", MFAEnabled: true, MFASecret: "mfa", CreatedAt: now}))
			must(s.CreateKey(ctx, &Key{ID: "k", Name: "k", Pubkey: "aa", OwnerID: "u", KeyType: KeyTypeProxy, EncryptedNsec: "x", BunkerURI: "uri", CreatedAt: now}))
			must(s.CreateFrostKey(ctx, &FrostKey{ID: "f", Name: "f", Pubkey: "bb", OwnerID: "u", Threshold: 2, TotalShares: 2, GroupPublicKey: []byte{1}, VerificationShares: []byte{1}, CreatedAt: now}))
			must(s.CreateFrostShare(ctx, &FrostShare{ID: "fs", FrostKeyID: "f", ShareIndex: 1, IsLocal: true, EncryptedShare: []byte{1}, HolderBunkerURI: "holder", CreatedAt: now}))
			must(s.CreateSession(ctx, &Session{ID: "as", KeyID: "aa", ClientPubkey: "app", Permissions: []string{"ping"}, CreatedAt: now, ExpiresAt: later, VaultToken: "apptoken"}))
			must(s.CreateUserSession(ctx, &UserSession{ID: "ws", UserID: "u", Token: "t", VaultToken: "webtoken", CreatedAt: now, ExpiresAt: later}))

			read := func() map[string]string {
				got := map[string]string{}
				user := func(how string, u *User, err error) { must(err); got["mfa "+how] = u.MFASecret }
				u, err := s.GetUser(ctx, "u")
				user("by id", u, err)
				u, err = s.GetUserByUsername(ctx, "u")
				user("by name", u, err)
				u, err = s.GetUserByEmail(ctx, "u@x")
				user("by e-mail", u, err)
				us, err := s.ListUsers(ctx)
				user("in the list", us[0], err)
				key := func(how string, k *Key, err error) { must(err); got["uri "+how] = k.BunkerURI }
				k, err := s.GetKey(ctx, "k")
				key("by id", k, err)
				k, err = s.GetKeyByPubkey(ctx, "aa")
				key("by pubkey", k, err)
				k, err = s.GetKeyByName(ctx, "k")
				key("by name", k, err)
				ks, err := s.ListKeys(ctx, "u")
				key("of the owner", ks[0], err)
				ks, err = s.ListAllKeys(ctx)
				key("of all", ks[0], err)
				share := func(how string, f *FrostShare, err error) { must(err); got["holder "+how] = f.HolderBunkerURI }
				f, err := s.GetFrostShare(ctx, "fs")
				share("by id", f, err)
				f, err = s.GetFrostShareByKeyAndIndex(ctx, "f", 1)
				share("by index", f, err)
				fs, err := s.ListFrostShares(ctx, "f")
				share("in the list", fs[0], err)
				fs, err = s.ListLocalFrostShares(ctx, "f")
				share("in the local list", fs[0], err)
				a, err := s.GetSession(ctx, "as")
				must(err)
				got["apptoken by id"] = a.VaultToken
				a, err = s.GetSessionByClient(ctx, "aa", "app")
				must(err)
				got["apptoken by app"] = a.VaultToken
				w, err := s.GetUserSession(ctx, "ws")
				must(err)
				got["webtoken by id"] = w.VaultToken
				ws, err := s.ListUserSessions(ctx, "u")
				must(err)
				got["webtoken in the list"] = ws[0].VaultToken
				w, err = s.GetLatestUserSessionWithVaultToken(ctx, "u")
				must(err)
				got["webtoken latest"] = w.VaultToken
				return got
			}
			want := read()
			if len(want) != 18 || want["mfa by id"] != "mfa" || want["holder in the list"] != "holder" {
				t.Fatalf("read as stored: %v", want)
			}

			cells := []struct{ table, column, id, name, secret string }{
				{"signer_web_accounts", "mfa_secret", "u", SecretMFA, "mfa"},
				{"signer_keys", "bunker_uri", "k", SecretBunkerURI, "uri"},
				{"signer_frost_shares", "holder_bunker_uri", "fs", SecretShareHolder, "holder"},
				{s.appSessions, "vault_token", "as", SecretAppSession, "apptoken"},
				{"signer_web_sessions", "vault_token", "ws", SecretWebSession, "webtoken"},
			}
			put := func(table, column, id, value string) {
				t.Helper()
				_, err := s.db.Exec(`UPDATE `+table+` SET `+column+` = `+s.ph(1)+` WHERE id = `+s.ph(2), value, id)
				must(err)
			}
			cell := func(table, column, id string) (v string) {
				t.Helper()
				must(s.db.QueryRow(`SELECT `+column+` FROM `+table+` WHERE id = `+s.ph(1), id).Scan(&v))
				return v
			}
			sealed := map[string]string{}
			for _, c := range cells {
				v, err := enc.SealBound(c.name, c.id, c.secret)
				must(err)
				put(c.table, c.column, c.id, v)
				sealed[c.name] = v
			}
			s.Storage.(SecretHolder).SetEncryptor(enc)
			for how, secret := range read() {
				if secret != want[how] {
					t.Errorf("sealed, %s: %q, want %q", how, secret, want[how])
				}
			}

			// A token is found by its value although the row holds it sealed.
			must(s.SetUserSessionVaultLeaseEnd(ctx, "ws", "another", later))
			must(s.MarkUserSessionVaultDead(ctx, "ws", "another"))
			if w, err := s.GetUserSession(ctx, "ws"); err != nil || w.VaultTokenLeaseEnd != nil || w.VaultTokenDeadAt != nil {
				t.Errorf("a note for another token was taken: %+v, %v", w, err)
			}
			must(s.SetUserSessionVaultLeaseEnd(ctx, "ws", "webtoken", later))
			must(s.MarkUserSessionVaultDead(ctx, "ws", "webtoken"))
			if w, err := s.GetUserSession(ctx, "ws"); err != nil || w.VaultTokenLeaseEnd == nil || w.VaultTokenDeadAt == nil {
				t.Errorf("a note for this token was lost: %+v, %v", w, err)
			}

			// The wrong key: nothing is shown as the secret, and writing the row
			// back keeps the sealed value for the right key.
			s.Storage.(SecretHolder).SetEncryptor(other)
			for how, v := range read() {
				if !crypto.IsBound(v) {
					t.Errorf("wrong key, %s: %q", how, v)
				}
			}
			u, err := s.GetUser(ctx, "u")
			must(err)
			must(s.UpdateUser(ctx, u))
			k, err := s.GetKey(ctx, "k")
			must(err)
			must(s.UpdateKey(ctx, k))
			for _, c := range cells[:2] {
				if cell(c.table, c.column, c.id) != sealed[c.name] {
					t.Errorf("%s was changed by a write with the wrong key", c.name)
				}
			}

			// Somebody who can write the database gives u's secret to another person.
			s.Storage.(SecretHolder).SetEncryptor(enc)
			must(s.CreateUser(ctx, &User{ID: "thief", Username: "thief", Role: "user", PasswordHash: "x", CreatedAt: now}))
			put("signer_web_accounts", "mfa_secret", "thief", sealed[SecretMFA])
			if u, err := s.GetUser(ctx, "thief"); err != nil || u.MFASecret == "mfa" {
				t.Errorf("a moved secret opened: %v, %v", u, err)
			}
		})
	}
}
