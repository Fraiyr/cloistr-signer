package api

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func thresholdOwner(t *testing.T) (*Handler, *storage.SQLiteStorage) {
	t.Helper()
	h, _ := testHandler(t)
	// SQLite checks foreign keys as Postgres does; the memory store has none.
	st, err := storage.NewSQLiteStorage(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	h.storage = st
	for _, id := range []string{"owner", "other"} {
		if err := st.CreateUser(t.Context(), &storage.User{ID: id, Username: id, Role: "user", PasswordHash: "x", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		addVaultKey(t, st, id)
		if err := st.CreateFrostKey(t.Context(), &storage.FrostKey{ID: "fk-" + id, Name: id, Pubkey: "ab" + id, Threshold: 2, TotalShares: 3,
			GroupPublicKey: []byte{1}, VerificationShares: []byte{1}, OwnerID: id, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	return h, st
}

func left(t *testing.T, st storage.Storage, id string) (account bool, keys, threshold int) {
	t.Helper()
	_, err := st.GetUser(t.Context(), id)
	if err != nil && !errors.Is(err, storage.ErrUserNotFound) {
		t.Fatal(err)
	}
	k, kerr := st.ListKeys(t.Context(), id)
	f, ferr := st.ListFrostKeysByOwner(t.Context(), id)
	if err := errors.Join(kerr, ferr); err != nil {
		t.Fatal(err)
	}
	return err == nil, len(k), len(f)
}

// The owner of a threshold key can delete the account; other people keep theirs.
func TestDeleteAccount_WithThresholdKey(t *testing.T) {
	h, st := thresholdOwner(t)
	if _, err := h.deleteAccount(t.Context(), "owner"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if a, k, f := left(t, st, "owner"); a || k != 0 || f != 0 {
		t.Errorf("left: account %v, %d keys, %d threshold keys", a, k, f)
	}
	if a, k, f := left(t, st, "other"); !a || k != 1 || f != 1 {
		t.Errorf("the other person: account %v, %d keys, %d threshold keys", a, k, f)
	}
	if _, err := h.deleteAccount(t.Context(), "owner"); err != nil {
		t.Errorf("a repeat: %v", err)
	}
}

type refusingStore struct{ storage.Storage }

func (refusingStore) CheckDeleteUser(context.Context, string) error { return errors.New("refused") }

// If the account cannot be deleted, nothing at all is gone.
func TestDeleteAccount_RefusedKeepsEverything(t *testing.T) {
	h, st := thresholdOwner(t)
	if err := st.CreateUserSession(t.Context(), &storage.UserSession{ID: "s", UserID: "owner", Token: "t", ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	h.storage = refusingStore{st}
	if _, err := h.deleteAccount(t.Context(), "owner"); !errors.Is(err, errDeleteRefused) {
		t.Fatalf("err = %v, want errDeleteRefused", err)
	}
	if a, k, f := left(t, st, "owner"); !a || k != 1 || f != 1 {
		t.Errorf("left: account %v, %d keys, %d threshold keys; want all", a, k, f)
	}
	if s, err := st.ListUserSessions(t.Context(), "owner"); err != nil || len(s) != 1 {
		t.Errorf("%d sessions, %v; want 1", len(s), err)
	}
}
