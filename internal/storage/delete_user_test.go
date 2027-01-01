package storage

import (
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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

// Nothing that names the account or one of its keys outlives the account, in any
// column of any table; another account's rows stay.
func TestDeleteUser_LeavesNothingBehind(t *testing.T) {
	sq, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	stores := map[string]Storage{"memory": NewMemoryStorage(), "sqlite": sq}
	if os.Getenv("TEST_DATABASE_URL") != "" {
		stores["postgres"] = getTestPostgresStorage(t)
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
			for _, u := range []string{"gone", "stays"} {
				must(s.CreateUser(ctx, &User{ID: u + "-user", Username: u + "-name", Role: "user", PasswordHash: "x", CreatedAt: now}))
				must(s.CreateKey(ctx, &Key{ID: u + "-key", Name: u, Pubkey: u + "-pub", OwnerID: u + "-user", EncryptedNsec: "x", CreatedAt: now}))
				must(s.CreateFrostKey(ctx, &FrostKey{ID: u + "-frost", Name: u, Pubkey: u + "-fpub", OwnerID: u + "-user", Threshold: 2, TotalShares: 3,
					GroupPublicKey: []byte{1}, VerificationShares: []byte{1}, CreatedAt: now}))
				must(s.SetSetting(ctx, RecoveryOptOutPrefix+u+"-user", "true"))
				for _, k := range []string{u + "-pub", u + "-fpub"} {
					must(s.CreateSession(ctx, &Session{ID: k + "-session", KeyID: k, ClientPubkey: "app", Permissions: []string{"ping"}, CreatedAt: now, ExpiresAt: later}))
					must(s.CreateBunkerSecret(ctx, &BunkerSecret{ID: k + "-secret", KeyPubkey: k, Secret: k + "-s", CreatedAt: now, ExpiresAt: later, UsedAt: &now}))
					must(s.CreatePendingRequest(ctx, &PendingRequest{ID: k + "-request", KeyPubkey: k, ClientPubkey: "app", Method: "sign_event", CreatedAt: now, ExpiresAt: later}))
				}
				must(s.CreateToken(ctx, &Token{ID: u + "-token", PolicyID: "p", KeyID: u + "-key", CreatedAt: now}))
				must(s.SetPermission(ctx, &Permission{KeyID: u + "-pub", UserPubkey: "app", Methods: []string{"ping"}}))
			}
			before := rowsNaming(t, s, "stays-")
			if gone := rowsNaming(t, s, "gone-"); len(gone) != len(before) || len(gone) == 0 {
				t.Fatalf("the two accounts differ before the deletion: %v, %v", gone, before)
			}
			must(s.DeleteUser(ctx, "gone-user"))
			if left := rowsNaming(t, s, "gone-"); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
			if after := rowsNaming(t, s, "stays-"); len(after) != len(before) {
				t.Errorf("another account had %v, now %v", before, after)
			}
		})
	}
}

// rowsNaming lists table.column for every value that holds the text. Memory has
// no tables; its maps are asked instead.
func rowsNaming(t *testing.T, s Storage, text string) (found []string) {
	t.Helper()
	var db *sql.DB
	var columns string
	switch s := s.(type) {
	case *MemoryStorage:
		for name, m := range map[string]any{"users": s.users, "keys": s.keys, "frost": s.frostKeys, "sessions": s.sessions, "secrets": s.bunkerSecrets,
			"requests": s.pendingRequests, "tokens": s.tokens, "permissions": s.permissions, "settings": s.settings} {
			for _, k := range reflect.ValueOf(m).MapKeys() {
				if strings.Contains(k.String(), text) {
					found = append(found, name+" "+k.String())
				}
			}
		}
		slices.Sort(found)
		return found
	case *SQLiteStorage:
		db, columns = s.db, `SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table' AND m.name LIKE 'signer%'`
	case *PostgresStorage:
		db, columns = s.db, `SELECT c.table_name, c.column_name FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name)
			WHERE t.table_type = 'BASE TABLE' AND c.table_schema = current_schema() AND c.table_name LIKE 'signer%'`
	}
	rows, err := db.Query(columns)
	if err != nil {
		t.Fatal(err)
	}
	var all [][2]string
	for rows.Next() {
		var c [2]string
		if err := rows.Scan(&c[0], &c[1]); err != nil {
			t.Fatal(err)
		}
		all = append(all, c)
	}
	if err := rows.Err(); err != nil || len(all) < 50 {
		t.Fatalf("%d columns, %v", len(all), err)
	}
	for _, c := range all {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + c[0] + ` WHERE CAST("` + c[1] + `" AS TEXT) LIKE '%` + text + `%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		for range n {
			found = append(found, c[0]+"."+c[1])
		}
	}
	slices.Sort(found)
	return found
}
