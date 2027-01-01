package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The check changes nothing; the deletion takes the account with every key; and
// where something else still points at the account, neither removes anything.
func TestDeleteUser_AllOrNothing(t *testing.T) {
	sq, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	stores := map[string]Storage{"memory": NewMemoryStorage(), "sqlite": sq}
	if os.Getenv("TEST_DATABASE_URL") != "" {
		ps := getTestPostgresStorage(t)
		stores["postgres"] = ps
		t.Cleanup(func() { _, _ = ps.db.Exec(`DROP TABLE IF EXISTS test_blocks_delete`) })
	}
	for name, s := range stores {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			if err := s.CreateUser(ctx, &User{ID: "u", Username: "u", Role: "user", PasswordHash: "x", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateKey(ctx, &Key{ID: "k", Name: "k", Pubkey: "aa", OwnerID: "u", EncryptedNsec: "x", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateFrostKey(ctx, &FrostKey{ID: "f", Name: "f", Pubkey: "bb", OwnerID: "u", Threshold: 2, TotalShares: 3,
				GroupPublicKey: []byte{1}, VerificationShares: []byte{1}, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			count := func() int {
				t.Helper()
				k, err := s.ListKeys(ctx, "u")
				if err != nil {
					t.Fatal(err)
				}
				f, err := s.ListFrostKeysByOwner(ctx, "u")
				if err != nil {
					t.Fatal(err)
				}
				n := len(k) + len(f)
				if _, err := s.GetUser(ctx, "u"); err == nil {
					n++
				}
				return n
			}
			block := func(string) {}
			switch db := s.(type) {
			case *SQLiteStorage:
				block = func(q string) {
					if _, err := db.db.Exec(q); err != nil {
						t.Fatal(err)
					}
				}
			case *PostgresStorage:
				block = func(q string) {
					if _, err := db.db.Exec(q); err != nil {
						t.Fatal(err)
					}
				}
			}
			if name != "memory" {
				block(`CREATE TABLE test_blocks_delete (user_id TEXT NOT NULL REFERENCES signer_web_accounts(id))`)
				block(`INSERT INTO test_blocks_delete (user_id) VALUES ('u')`)
				if s.CheckDeleteUser(ctx, "u") == nil {
					t.Error("the check did not see what blocks the deletion")
				}
				if s.DeleteUser(ctx, "u") == nil {
					t.Error("a blocked deletion reported success")
				}
				if n := count(); n != 3 {
					t.Fatalf("a blocked deletion left %d of 3", n)
				}
				block(`DROP TABLE test_blocks_delete`)
			}
			if err := s.CheckDeleteUser(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			if n := count(); n != 3 {
				t.Fatalf("the check left %d of 3", n)
			}
			if err := s.DeleteUser(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			if n := count(); n != 0 {
				t.Errorf("%d things left after the deletion", n)
			}
		})
	}
}
