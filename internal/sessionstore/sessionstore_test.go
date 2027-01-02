package sessionstore

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func newTestStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	st, err := New(storage.NewMemoryStorage(), "redis://"+mr.Addr())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return st.(*Store), mr
}

func sampleSession() *storage.UserSession {
	la := time.Now().Add(-time.Minute)
	return &storage.UserSession{
		ID:                   "sess-1",
		UserID:               "user-1",
		Token:                "tok-prefix",
		VaultToken:           "",
		CosignListenerPubkey: "cosignpk",
		UserAgent:            "test-agent",
		RememberDevice:       true,
		LastActivity:         &la,
		ExpiresAt:            time.Now().Add(time.Hour),
		CreatedAt:            time.Now().Add(-time.Hour),
	}
}

func TestCreateGet_RoundTripAllFields(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	in := sampleSession()
	if err := s.CreateUserSession(ctx, in); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := s.GetUserSession(ctx, "sess-1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	// The fields tagged json:"-" on the storage struct must survive.
	if got.Token != "tok-prefix" || got.CosignListenerPubkey != "cosignpk" || got.UserID != "user-1" {
		t.Errorf("fields not preserved: %+v", got)
	}
	if !got.RememberDevice || got.UserAgent != "test-agent" {
		t.Errorf("fields not preserved: %+v", got)
	}
}

func TestGet_MissingReturnsNotFound(t *testing.T) {
	s, _ := newTestStore(t)
	_, err := s.GetUserSession(context.Background(), "nope")
	if err != storage.ErrSessionNotFound {
		t.Errorf("want ErrSessionNotFound, got %v", err)
	}
}

func TestGet_ExpiredViaTTL(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	in := sampleSession()
	in.ExpiresAt = time.Now().Add(30 * time.Second)
	if err := s.CreateUserSession(ctx, in); err != nil {
		t.Fatalf("create: %v", err)
	}
	mr.FastForward(31*time.Second + endedKeep) // key TTL elapses
	if _, err := s.GetUserSession(ctx, in.ID); err != storage.ErrSessionNotFound {
		t.Errorf("expired session should be NotFound, got %v", err)
	}
}

func TestUpdateVaultToken_PreservesTTLAndSets(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	in := sampleSession()
	if err := s.CreateUserSession(ctx, in); err != nil {
		t.Fatalf("create: %v", err)
	}
	ttlBefore := mr.TTL(s.sessKey(in.ID))
	if err := s.UpdateUserSessionVaultToken(ctx, in.ID, "vault-xyz"); err != nil {
		t.Fatalf("update vault token: %v", err)
	}
	got, _ := s.GetUserSession(ctx, in.ID)
	if got.VaultToken != "vault-xyz" {
		t.Errorf("vault token not set: %q", got.VaultToken)
	}
	if ttlAfter := mr.TTL(s.sessKey(in.ID)); ttlAfter <= 0 || ttlAfter > ttlBefore {
		t.Errorf("TTL not preserved: before=%v after=%v", ttlBefore, ttlAfter)
	}
}

func TestListUserSessions_PrunesStale(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	a := sampleSession()
	a.ID = "a"
	b := sampleSession()
	b.ID = "b"
	if err := s.CreateUserSession(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUserSession(ctx, b); err != nil {
		t.Fatal(err)
	}
	// Kill one session key directly, leaving a dangling index entry.
	if err := s.DeleteUserSession(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListUserSessions(ctx, "user-1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 || list[0].ID != "a" {
		t.Errorf("want [a], got %d sessions", len(list))
	}
}

func TestDeleteUserSessions_All(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"x", "y", "z"} {
		ss := sampleSession()
		ss.ID = id
		if err := s.CreateUserSession(ctx, ss); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteUserSessions(ctx, "user-1"); err != nil {
		t.Fatalf("delete all: %v", err)
	}
	list, _ := s.ListUserSessions(ctx, "user-1")
	if len(list) != 0 {
		t.Errorf("expected no sessions after delete-all, got %d", len(list))
	}
	if _, err := s.GetUserSession(ctx, "x"); err != storage.ErrSessionNotFound {
		t.Errorf("session x should be gone, got %v", err)
	}
}

func TestNew_EmptyURLReturnsUnderlying(t *testing.T) {
	base := storage.NewMemoryStorage()
	got, err := New(base, "")
	if err != nil {
		t.Fatalf("New(\"\"): %v", err)
	}
	if _, isWrapped := got.(*Store); isWrapped {
		t.Error("empty URL must return the underlying store, not a Dragonfly wrapper")
	}
}

// Non-session methods must delegate to the embedded store.
func TestDelegation_NonSessionMethod(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	// EnsurePlatformUser is a MemoryStorage no-op; it should not error, proving
	// the call reached the embedded store rather than the Dragonfly override.
	if err := s.EnsurePlatformUser(ctx, "0000000000000000000000000000000000000000000000000000000000000001"); err != nil {
		t.Errorf("delegated method errored: %v", err)
	}
}

// Sliding sessions ("stay signed in" until sign-out): extending moves both the
// stored expiry and the key's TTL forward.
func TestExtendUserSession_MovesExpiryAndTTL(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	in := sampleSession()
	if err := s.CreateUserSession(ctx, in); err != nil {
		t.Fatalf("create: %v", err)
	}
	newExp := time.Now().Add(90 * 24 * time.Hour)
	if err := s.ExtendUserSession(ctx, in.ID, newExp); err != nil {
		t.Fatalf("extend: %v", err)
	}
	got, err := s.GetUserSession(ctx, in.ID)
	if err != nil || !got.ExpiresAt.Equal(newExp.Truncate(0)) && got.ExpiresAt.Sub(newExp).Abs() > time.Second {
		t.Fatalf("expiry = %v (err %v), want %v", got.ExpiresAt, err, newExp)
	}
	if ttl := mr.TTL(s.sessKey(in.ID)); ttl < 89*24*time.Hour {
		t.Fatalf("TTL = %v, want ~90 days", ttl)
	}
	if got.VaultToken != in.VaultToken || got.CosignListenerPubkey != in.CosignListenerPubkey {
		t.Fatal("extend dropped other fields")
	}
	if err := s.ExtendUserSession(ctx, "missing", newExp); err == nil {
		t.Fatal("extended a missing session")
	}
}

// The per-user index must outlive every session in it, or sign-out everywhere
// (DeleteUserSessions) can't find a long sliding session. A later short sign-in
// must not shorten it.
func TestUserIndexOutlivesSlidingSession(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	long := sampleSession()
	long.ID = "long"
	if err := s.CreateUserSession(ctx, long); err != nil {
		t.Fatal(err)
	}
	if err := s.ExtendUserSession(ctx, "long", time.Now().Add(90*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	short := sampleSession()
	short.ID = "short"
	if err := s.CreateUserSession(ctx, short); err != nil {
		t.Fatal(err)
	}
	if ttl := mr.TTL(s.userKey(long.UserID)); ttl < 90*24*time.Hour {
		t.Fatalf("user index TTL = %v, shorter than the 90-day session in it", ttl)
	}
	// 60 days on, the long session is still there and sign-out finds it.
	mr.FastForward(60 * 24 * time.Hour)
	if err := s.DeleteUserSessions(ctx, long.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetUserSession(ctx, "long"); err == nil {
		t.Fatal("sign-out everywhere missed the sliding session")
	}
}

// The Vault marks survive storage, belong to one token, and an update of a
// session that was signed out meanwhile does not bring it back.
func TestVaultMarks(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	in := sampleSession()
	if err := s.CreateUserSession(ctx, in); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(time.Hour)
	for _, tok := range []string{"another", in.VaultToken} {
		if err := s.SetUserSessionVaultLeaseEnd(ctx, in.ID, tok, end); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkUserSessionVaultDead(ctx, in.ID, tok); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetUserSession(ctx, in.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := tok == in.VaultToken
		if (got.VaultTokenDeadAt != nil) != want || (got.VaultTokenLeaseEnd != nil) != want {
			t.Errorf("token %q: dead %v, lease end %v, want set = %v", tok, got.VaultTokenDeadAt, got.VaultTokenLeaseEnd, want)
		}
	}

	err := s.mutate(ctx, in.ID, func(*storage.UserSession) { mr.Del(s.sessKey(in.ID)) })
	if err != storage.ErrSessionNotFound {
		t.Errorf("update of a signed-out session: %v, want ErrSessionNotFound", err)
	}
	if mr.Exists(s.sessKey(in.ID)) {
		t.Error("a signed-out session came back")
	}
}

// An account with thousands of sessions gets all of them, across batches, in a
// few requests, and the gone ones are pruned.
func TestListUserSessions_Many(t *testing.T) {
	s, mr := newTestStore(t)
	const n = 1203
	for i := range n {
		sess := sampleSession()
		sess.ID = "sess-" + strconv.Itoa(i)
		if err := s.CreateUserSession(t.Context(), sess); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []int{0, 499, 500, 1202} {
		mr.Del(s.sessKey("sess-" + strconv.Itoa(i)))
	}
	before := mr.CommandCount()
	got, err := s.ListUserSessions(t.Context(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if used := mr.CommandCount() - before; used > 10 {
		t.Errorf("%d requests to the store, want a few", used)
	}
	ids := map[string]bool{}
	for _, sess := range got {
		ids[sess.ID] = true
	}
	if len(got) != n-4 || len(ids) != n-4 || ids["sess-500"] {
		t.Errorf("%d sessions (%d different), want %d", len(got), len(ids), n-4)
	}
	if left, err := mr.SMembers(s.userKey("user-1")); err != nil || len(left) != n-4 {
		t.Errorf("index has %d entries, %v; want %d", len(left), err, n-4)
	}
}

func TestVaultToken_ReadInBothForms(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	in := sampleSession()
	in.VaultToken = "token"
	if err := s.CreateUserSession(ctx, in); err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := enc.SealBound(storage.SecretWebSession, in.ID, "token")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := mr.Get(sessPrefix + in.ID)
	if err != nil || !strings.Contains(raw, `"vault_token":"token"`) {
		t.Fatalf("stored %q, %v", raw, err)
	}
	if err := mr.Set(sessPrefix+in.ID, strings.Replace(raw, `"vault_token":"token"`, `"vault_token":"`+sealed+`"`, 1)); err != nil {
		t.Fatal(err)
	}
	s.SetEncryptor(enc)
	one, err := s.GetUserSession(ctx, in.ID)
	if err != nil || one.VaultToken != "token" {
		t.Errorf("one: %+v, %v", one, err)
	}
	list, err := s.ListUserSessions(ctx, in.UserID)
	if err != nil || len(list) != 1 || list[0].VaultToken != "token" {
		t.Errorf("list: %+v, %v", list, err)
	}
	last, err := s.GetLatestUserSessionWithVaultToken(ctx, in.UserID)
	if err != nil || last.VaultToken != "token" {
		t.Errorf("latest: %+v, %v", last, err)
	}
	if err := s.MarkUserSessionVaultDead(ctx, in.ID, "token"); err != nil {
		t.Fatal(err)
	}
	if one, err = s.GetUserSession(ctx, in.ID); err != nil || one.VaultTokenDeadAt == nil {
		t.Errorf("the note for this token was lost: %+v, %v", one, err)
	}
}

// A sign-in that ran out is invisible at once, but kept until somebody takes it to
// revoke its Vault token: one caller, once.
func TestTakeEndedUserSessions(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	create := func(id string, left time.Duration) {
		t.Helper()
		in := sampleSession()
		in.ID, in.VaultToken, in.ExpiresAt = id, "token-"+id, time.Now().Add(left)
		if err := s.CreateUserSession(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	create("live", time.Hour)
	if early, err := s.TakeEndedUserSessions(ctx, "user-1"); err != nil || len(early) != 0 {
		t.Fatalf("taken before its end: %v, %v", early, err)
	}
	create("ended", -time.Second)
	if _, err := s.GetUserSession(ctx, "ended"); err != storage.ErrSessionNotFound {
		t.Errorf("an ended session was read: %v", err)
	}
	// Listing must not make it forgotten.
	if list, err := s.ListUserSessions(ctx, "user-1"); err != nil || len(list) != 1 || list[0].ID != "live" {
		t.Errorf("list: %v, %v", list, err)
	}
	if ttl := mr.TTL(sessPrefix + "ended"); ttl <= 0 || ttl > endedKeep+time.Minute {
		t.Errorf("an ended session is kept for %v", ttl)
	}
	took, err := s.TakeEndedUserSessions(ctx, "user-1")
	if err != nil || len(took) != 1 || took[0].VaultToken != "token-ended" {
		t.Fatalf("took %v, %v", took, err)
	}
	if again, err := s.TakeEndedUserSessions(ctx, "user-1"); err != nil || len(again) != 0 {
		t.Errorf("taken twice: %v, %v", again, err)
	}
	if mr.Exists(sessPrefix+"ended") || !mr.Exists(sessPrefix+"live") {
		t.Error("the wrong session is gone")
	}
}

func TestVaultToken_StoredSealed(t *testing.T) {
	s, mr := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateUser(ctx, &storage.User{ID: "user-1", Username: "u", Role: "user"}); err != nil {
		t.Fatal(err)
	}
	old := sampleSession()
	old.ID, old.VaultToken = "old", "hidden-old"
	if err := s.CreateUserSession(ctx, old); err != nil { // no key: as before
		t.Fatal(err)
	}
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	s.SetEncryptor(enc)
	fresh := sampleSession()
	fresh.ID = "new"
	if err := s.CreateUserSession(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUserSessionVaultToken(ctx, "new", "hidden-new"); err != nil {
		t.Fatal(err)
	}
	if err := s.ExtendUserSession(ctx, "new", time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	raw := func(id string) string {
		v, err := mr.Get(sessPrefix + id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if strings.Contains(raw("new"), "hidden") || !strings.Contains(raw("old"), "hidden-old") {
		t.Fatalf("new: %s\nold: %s", raw("new"), raw("old"))
	}
	ttl := mr.TTL(sessPrefix + "old")
	if sealed, left, err := s.SealStoredSecrets(ctx, true); err != nil || sealed != 1 || left != 0 {
		t.Fatalf("sealed %d, left %d, %v", sealed, left, err)
	}
	if strings.Contains(raw("old"), "hidden") || mr.TTL(sessPrefix+"old") != ttl {
		t.Errorf("old: %s, lives %v, had %v", raw("old"), mr.TTL(sessPrefix+"old"), ttl)
	}
	if sealed, left, err := s.SealStoredSecrets(ctx, true); err != nil || sealed != 0 || left != 0 {
		t.Errorf("a pass over nothing: %d, %d, %v", sealed, left, err)
	}
	for id, want := range map[string]string{"old": "hidden-old", "new": "hidden-new"} {
		if got, err := s.GetUserSession(ctx, id); err != nil || got.VaultToken != want || got.UserAgent != "test-agent" {
			t.Errorf("%s: %+v, %v", id, got, err)
		}
	}
}
