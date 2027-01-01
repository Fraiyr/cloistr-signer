package reencrypt

import (
	"errors"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Sealed secrets go along with a change of the key, and can be written readable
// again for an older signer.
func TestBoundSecrets_MoveAndOpen(t *testing.T) {
	db := openDB(t)
	ctx := t.Context()
	old, new := key(t, "11"), key(t, "22")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`TRUNCATE signer_web_sessions, signer_sessions, signer_web_accounts CASCADE`)
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE signer_web_sessions, signer_sessions, signer_web_accounts CASCADE`) })
	seal := func(e *crypto.Encryptor, name, id, v string) string {
		t.Helper()
		s, err := e.SealBound(name, id, v)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	exec(`INSERT INTO signer_web_accounts (id, username, password_hash, mfa_secret) VALUES ('u1', 'u1', 'x', $1), ('u2', 'u2', 'x', 'readable'), ('u3', 'u3', 'x', NULL)`, seal(old, storage.SecretMFA, "u1", "mfa"))
	exec(`INSERT INTO signer_keys (id, name, pubkey, encrypted_nsec, bunker_uri) VALUES ('k1', 'k1', 'p1', 'pbk:x', $1)`, seal(old, storage.SecretBunkerURI, "k1", "uri"))
	exec(`INSERT INTO signer_frost_keys (id, pubkey, threshold, total_shares, group_public_key, verification_shares) VALUES ('f1', 'fp', 2, 2, '\x01', '\x01')`)
	share, err := old.EncryptBytes([]byte("share"))
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO signer_frost_shares (id, frost_key_id, share_index, encrypted_share, holder_bunker_uri) VALUES ('s1', 'f1', 1, $1, $2)`, share, seal(old, storage.SecretShareHolder, "s1", "holder"))
	exec(`INSERT INTO signer_sessions (id, key_id, client_pubkey, expires_at, vault_token) VALUES ('a1', 'p1', 'c', NOW() + interval '1 hour', $1)`, seal(old, storage.SecretAppSession, "a1", "app"))
	exec(`INSERT INTO signer_web_sessions (id, user_id, token_hash, expires_at, vault_token) VALUES ('w1', 'u1', 'h', NOW() + interval '1 hour', $1)`, seal(old, storage.SecretWebSession, "w1", "web"))

	want := map[string]string{"u1": "mfa", "u2": "readable", "k1": "uri", "s1": "holder", "a1": "app", "w1": "web"}
	check := func(when string, e *crypto.Encryptor, sealed bool) {
		t.Helper()
		seen := 0
		for _, b := range boundColumns {
			rows, err := db.Query(`SELECT id, ` + b.column + ` FROM ` + b.table + ` WHERE coalesce(` + b.column + `, '') <> ''`)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var id, v string
				if err := rows.Scan(&id, &v); err != nil {
					t.Fatal(err)
				}
				seen++
				if crypto.IsBound(v) != (sealed && id != "u2") {
					t.Errorf("%s: %s is stored as %.8q", when, id, v)
				}
				if got := storage.OpenSecret(e, b.name, id, v); got != want[id] {
					t.Errorf("%s: %s opens as %q", when, id, got)
				}
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			rows.Close()
		}
		if seen != len(want) {
			t.Errorf("%s: %d values, want %d", when, seen, len(want))
		}
	}
	check("before", old, true)
	if _, err := Run(ctx, db, old, new, true); err != nil {
		t.Fatal(err)
	}
	check("dry run", old, true)
	rep, err := Run(ctx, db, old, new, false)
	if err != nil {
		t.Fatalf("%v\n%s", err, rep)
	}
	check("moved", new, true)
	if c := col(t, rep, "signer_web_accounts.mfa_secret"); c.Rewritten != 1 || c.Counts[Other] != 1 || c.Counts[Empty] != 1 {
		t.Errorf("counts: %+v", c)
	}

	if _, err := OpenSecrets(ctx, db, old, false); !errors.Is(err, ErrBlocked) {
		t.Errorf("the wrong key was not stopped: %v", err)
	}
	check("after the wrong key", new, true)
	if _, err := OpenSecrets(ctx, db, new, true); err != nil {
		t.Fatal(err)
	}
	check("dry way back", new, true)
	if _, err := OpenSecrets(ctx, db, new, false); err != nil {
		t.Fatal(err)
	}
	check("way back", nil, false)
}
