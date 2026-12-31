package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
)

// fakeVaultServer is a minimal Vault stand-in: GET on a userpass user 404s
// (EnsureUserpassPeriodic treats that as "nothing to migrate"), and
// renew-self is handled by a caller-supplied func so each test controls the
// response per token and can observe concurrency/call counts.
func fakeVaultServer(t *testing.T, renew func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/auth/token/renew-self":
			renew(w, r)
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mustVaultClient(t *testing.T, addr string) *vault.Client {
	t.Helper()
	c, err := vault.NewClient(&vault.Config{Address: addr, Token: "service-token"})
	if err != nil {
		t.Fatalf("vault.NewClient: %v", err)
	}
	return c
}

func createUserWithSession(t *testing.T, store storage.Storage, userID, vaultToken string, expiresAt time.Time, deadAt *time.Time) {
	t.Helper()
	ctx := t.Context()
	if err := store.CreateUser(ctx, &storage.User{ID: userID, Username: userID, Role: "user"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess := &storage.UserSession{
		ID:               userID + "-sess",
		UserID:           userID,
		Token:            "jwt-" + userID,
		VaultToken:       vaultToken,
		ExpiresAt:        expiresAt,
		CreatedAt:        time.Now(),
		VaultTokenDeadAt: deadAt,
	}
	if err := store.CreateUserSession(ctx, sess); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
}

// Expired sessions are excluded by ListUserSessions before refreshUserVaultTokens
// ever sees them, so no renew-self call is ever made for one.
func TestRefreshUserVaultTokens_ExpiredSessionNeverCallsVault(t *testing.T) {
	var calls int32
	var tokensSeen []string
	var mu sync.Mutex
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		mu.Lock()
		tokensSeen = append(tokensSeen, r.Header.Get("X-Vault-Token"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})

	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)

	createUserWithSession(t, store, "user-live", "tok-live", time.Now().Add(time.Hour), nil)
	createUserWithSession(t, store, "user-expired", "tok-expired", time.Now().Add(-time.Hour), nil)

	h.refreshUserVaultTokens(t.Context())

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("renew-self calls = %d, want 1 (only the live session)", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tokensSeen) != 1 || tokensSeen[0] != "tok-live" {
		t.Errorf("tokens seen = %v, want [tok-live]", tokensSeen)
	}
}

// A session already marked VaultTokenDeadAt is skipped on the next refresh
// pass -- no renew-self call is made for its token.
func TestRefreshUserVaultTokens_DeadSessionSkipped(t *testing.T) {
	var calls int32
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["permission denied"]}`))
	})

	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)

	deadAt := time.Now().Add(-time.Hour)
	createUserWithSession(t, store, "user-dead", "tok-dead", time.Now().Add(time.Hour), &deadAt)

	h.refreshUserVaultTokens(t.Context())

	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("renew-self calls = %d, want 0 (dead-marked session must be skipped)", got)
	}
}

// A 403 marks a token dead only once its lease has ended; before that, or with
// no known end, Vault may be the one that is wrong.
func TestRefreshUserVaultTokens_RefusalNeedsProof(t *testing.T) {
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["permission denied"]}`))
	})
	for name, c := range map[string]struct {
		end  time.Duration // from now; 0 = unknown
		dead bool
	}{
		"lease still running": {time.Hour, false},
		"just ended":          {-time.Minute, false},
		"ended":               {-2 * time.Hour, true},
		"unknown":             {0, false},
	} {
		t.Run(name, func(t *testing.T) {
			h, store := testHandler(t)
			h.vaultClient = mustVaultClient(t, srv.URL)
			createUserWithSession(t, store, "u", "tok", time.Now().Add(time.Hour), nil)
			if c.end != 0 {
				if err := store.SetUserSessionVaultLeaseEnd(t.Context(), "u-sess", "tok", time.Now().Add(c.end)); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 { // a second refusal adds no proof
				h.refreshUserVaultTokens(t.Context())
			}
			sess, err := store.GetUserSession(t.Context(), "u-sess")
			if err != nil {
				t.Fatal(err)
			}
			if got := sess.VaultTokenDeadAt != nil; got != c.dead {
				t.Errorf("dead = %v, want %v", got, c.dead)
			}
			if c.end == 0 && (sess.VaultTokenLeaseEnd == nil || time.Until(*sess.VaultTokenLeaseEnd) < 71*time.Hour) {
				t.Errorf("lease end = %v, want about 72h from now", sess.VaultTokenLeaseEnd)
			}
		})
	}
}

// Vault refusing everybody for a while keeps nobody out afterwards.
func TestRefreshUserVaultTokens_VaultOutageMarksNobody(t *testing.T) {
	var refuse atomic.Bool
	var renewed atomic.Int32
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		renewed.Add(1)
		w.Write([]byte(`{"auth":{"lease_duration":86400}}`))
	})
	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	const users = 30
	for i := range users {
		id := "u" + strconv.Itoa(i)
		createUserWithSession(t, store, id, "tok-"+id, time.Now().Add(time.Hour), nil)
	}
	h.refreshUserVaultTokens(t.Context()) // learns the leases

	logs := &bytes.Buffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	refuse.Store(true)
	h.refreshUserVaultTokens(t.Context())
	h.refreshUserVaultTokens(t.Context())
	if n := strings.Count(logs.String(), "suspect Vault, not the tokens"); n != 2 {
		t.Errorf("%d alarms in two passes, want one each", n)
	}

	refuse.Store(false)
	renewed.Store(0)
	h.refreshUserVaultTokens(t.Context())
	if n := renewed.Load(); n != users {
		t.Errorf("%d of %d tokens tried after Vault recovered", n, users)
	}
}

// The per-user Vault work never runs more than config.VaultRefreshConcurrency
// at once.
func TestRefreshUserVaultTokens_BoundedConcurrency(t *testing.T) {
	const bound = 3
	var inFlight, maxInFlight int32
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			m := atomic.LoadInt32(&maxInFlight)
			if cur <= m || atomic.CompareAndSwapInt32(&maxInFlight, m, cur) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})

	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	h.config.VaultRefreshConcurrency = bound

	for i := 0; i < 12; i++ {
		id := "user-" + string(rune('a'+i))
		createUserWithSession(t, store, id, "tok-"+id, time.Now().Add(time.Hour), nil)
	}

	h.refreshUserVaultTokens(t.Context())

	if got := atomic.LoadInt32(&maxInFlight); got > bound {
		t.Errorf("max concurrent renew calls = %d, want <= %d", got, bound)
	}
}

// Two sessions can hold the same token: both are marked, so a restore does not
// pick the second one and try the dead token again.
func TestRefreshUserVaultTokens_MarksEverySessionWithTheToken(t *testing.T) {
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["permission denied"]}`))
	})
	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	createUserWithSession(t, store, "u", "tok", time.Now().Add(time.Hour), nil)
	if err := store.CreateUserSession(t.Context(), &storage.UserSession{
		ID: "second", UserID: "u", VaultToken: "tok", ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"u-sess", "second"} {
		if err := store.SetUserSessionVaultLeaseEnd(t.Context(), id, "tok", time.Now().Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	h.refreshUserVaultTokens(t.Context())

	for _, id := range []string{"u-sess", "second"} {
		sess, err := store.GetUserSession(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if sess.VaultTokenDeadAt == nil {
			t.Errorf("session %s not marked", id)
		}
	}
}

// The signer must not count as loaded while a restore is still running: that
// is what left nobody listening during a rolling update.
func TestRestoreKeysOnStartup_ReadyOnlyAfterRestore(t *testing.T) {
	inVault, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(inVault) })
		<-release
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})
	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	createUserWithSession(t, store, "u", "tok", time.Now().Add(time.Hour), nil)

	done := make(chan struct{})
	go func() { h.RestoreKeysOnStartup(t.Context()); close(done) }()
	<-inVault
	if h.signer.IsReady() {
		t.Error("ready while the key restore is still running")
	}
	close(release)
	<-done
	if !h.signer.IsReady() {
		t.Error("not ready after the restore finished")
	}
}

// A renewal that reports no lease moves an earlier recorded end out of the way.
func TestRefreshUserVaultTokens_RenewalWithoutLease(t *testing.T) {
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"auth":{"lease_duration":0}}`))
	})
	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	createUserWithSession(t, store, "u", "tok", time.Now().Add(time.Hour), nil)
	if err := store.SetUserSessionVaultLeaseEnd(t.Context(), "u-sess", "tok", time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	h.refreshUserVaultTokens(t.Context())
	sess, err := store.GetUserSession(t.Context(), "u-sess")
	if err != nil {
		t.Fatal(err)
	}
	if sess.VaultTokenLeaseEnd == nil || time.Until(*sess.VaultTokenLeaseEnd) < 71*time.Hour {
		t.Errorf("lease end = %v, want about 72h from now", sess.VaultTokenLeaseEnd)
	}
}

// One account with a great many sessions does not hold up a start: the signer
// is ready after a few Vault calls, and the rest are renewed afterwards.
func TestRestoreKeysOnStartup_ManySessions(t *testing.T) {
	const sessions = 200
	var calls atomic.Int32
	gate := make(chan struct{})
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > maxRestoreTokens {
			<-gate // everything past the restore waits until the signer is ready
		}
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})
	h, store := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	if err := store.CreateUser(t.Context(), &storage.User{ID: "u", Username: "u", Role: "user"}); err != nil {
		t.Fatal(err)
	}
	for i := range sessions {
		id := strconv.Itoa(i)
		if err := store.CreateUserSession(t.Context(), &storage.UserSession{ID: id, UserID: "u", Token: "j" + id, VaultToken: "tok" + id,
			ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() { h.RestoreKeysOnStartup(t.Context()); close(done) }()
	ready := false
	for end := time.Now().Add(3 * time.Second); !ready && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		ready = h.signer.IsReady()
	}
	if !ready {
		t.Error("not ready while the other tokens are still being renewed")
	}
	close(gate)
	<-done
	if n := calls.Load(); n < sessions {
		t.Errorf("%d renewals, want all %d sessions renewed after the restore", n, sessions)
	}
}

// A restore passes over refused tokens to the newest live one, but not forever.
func TestLiveVaultToken(t *testing.T) {
	srv := fakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("X-Vault-Token"), "dead") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Write([]byte(`{"auth":{"lease_duration":3600}}`))
	})
	h, _ := testHandler(t)
	h.vaultClient = mustVaultClient(t, srv.URL)
	now := time.Now()
	list := func(tokens ...string) (out []*storage.UserSession) {
		for _, tok := range tokens {
			out = append(out, &storage.UserSession{VaultToken: tok})
		}
		return out
	}
	marked := list("dead0", "live")
	marked[0].VaultTokenDeadAt = &now
	for name, c := range map[string]struct {
		sessions []*storage.UserSession
		want     string
	}{
		"newest is live":    {list("live", "live2"), "live"},
		"older one is live": {list("", "dead1", "dead1", "dead2", "live"), "live"},
		"marked dead":       {marked, "live"},
		"too many refused":  {list("dead1", "dead2", "dead3", "dead4", "dead5", "live"), ""},
		"none":              {nil, ""},
	} {
		if got := h.liveVaultToken(t.Context(), c.sessions); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
