package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Every store keeps the sign-in and the address of a grant, and a new approval
// replaces both.
func TestPermission_SignInAndAddress(t *testing.T) {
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
			if err := s.CreateKey(ctx, &Key{ID: "k", Name: "k", Pubkey: "k", EncryptedNsec: "x", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			for _, want := range [][2]string{{"s1", "tasks.cloistr.xyz"}, {"s2", ""}, {"", ""}} {
				if err := s.SetPermission(ctx, &Permission{KeyID: "k", UserPubkey: "app", Methods: []string{"*"}, SessionID: want[0], ApprovedFrom: want[1]}); err != nil {
					t.Fatal(err)
				}
				one, err := s.GetPermission(ctx, "k", "app")
				if err != nil {
					t.Fatal(err)
				}
				list, err := s.ListPermissions(ctx, "k")
				if err != nil || len(list) != 1 {
					t.Fatalf("%d grants, %v", len(list), err)
				}
				for _, p := range []*Permission{one, list[0]} {
					if p.SessionID != want[0] || p.ApprovedFrom != want[1] {
						t.Errorf("got %q, %q; want %q", p.SessionID, p.ApprovedFrom, want)
					}
				}
			}
		})
	}
}
