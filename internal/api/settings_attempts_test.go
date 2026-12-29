package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/ratelimit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Account settings that check a code apply the shared attempt limit.

type settingsFixture struct {
	h      *Handler
	store  *storage.MemoryStorage
	user   *storage.User
	token  string
	secret string
}

// sharedMemory stands in for the shared store in tests: an in-memory limiter
// that reports itself shared, as the Redis-backed one does.
type sharedMemory struct{ ratelimit.Limiter }

func (sharedMemory) Shared() bool { return true }

func newSharedMemory() ratelimit.Limiter { return sharedMemory{ratelimit.NewMemory()} }

func newSettingsFixture(t *testing.T, limiter ratelimit.Limiter) *settingsFixture {
	t.Helper()
	h, store := testHandler(t)
	if limiter != nil {
		h.SetLimiter(limiter)
	}
	ih, err := ratelimit.NewIPHasher(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h.SetIPHasher(ih)
	h.config.Recovery.TrustedProxyHeader = "X-Real-IP"
	secret, _, err := auth.GenerateMFASecret("Cloistr", "settingsuser")
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID: "settings1", Username: "settingsuser", PasswordHash: hash,
		MFAEnabled: true, MFASecret: secret, CreatedAt: time.Now(),
	}
	if err := store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	token, _, err := sessionJWT(h, user.ID, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	return &settingsFixture{h: h, store: store, user: user, token: token, secret: secret}
}

func (f *settingsFixture) disable(t *testing.T, code, ip string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/mfa/disable", bytes.NewReader([]byte(`{"code":"`+code+`"}`)))
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", ip)
	rr := httptest.NewRecorder()
	f.h.handleMFADisable(rr, req)
	return rr.Code
}

func (f *settingsFixture) validCode(t *testing.T) string {
	code, err := totp.GenerateCode(f.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func wrongCode(valid string) string {
	if valid == "000000" {
		return "111111"
	}
	return "000000"
}

func TestAccountSettings_CodeAttemptsAreLimitedPerAccount(t *testing.T) {
	f := newSettingsFixture(t, newSharedMemory())
	valid := f.validCode(t)
	limited := false
	for i := 0; i < 50; i++ {
		// A fresh IP each time: only the account budget can stop this.
		code := f.disable(t, wrongCode(valid), "198.51.100."+string(rune('a'+i%26)))
		if code == http.StatusTooManyRequests {
			limited = true
			break
		}
		if code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d, want 401 or 429", i, code)
		}
	}
	if !limited {
		t.Fatal("50 wrong codes were all checked: no attempt limit")
	}
	// The right code is refused while the limit holds.
	if code := f.disable(t, f.validCode(t), "203.0.113.9"); code != http.StatusTooManyRequests {
		t.Fatalf("correct code while limited: status %d, want 429", code)
	}
	u, _ := f.store.GetUser(context.Background(), f.user.ID)
	if !u.MFAEnabled {
		t.Fatal("setting changed while limited")
	}
}

func TestAccountSettings_LimitDoesNotLockSignIn(t *testing.T) {
	f := newSettingsFixture(t, newSharedMemory())
	valid := f.validCode(t)
	for i := 0; i < 50; i++ {
		if f.disable(t, wrongCode(valid), "198.51.100.7") == http.StatusTooManyRequests {
			break
		}
	}
	u, _ := f.store.GetUser(context.Background(), f.user.ID)
	if u.FailedLoginAttempts != 0 || (u.LockedUntil != nil && u.LockedUntil.After(time.Now())) {
		t.Fatalf("guessing here touched the sign-in lockout: failed=%d locked=%v", u.FailedLoginAttempts, u.LockedUntil)
	}
}

func TestAccountSettings_CorrectCodeStillWorks(t *testing.T) {
	f := newSettingsFixture(t, newSharedMemory())
	if code := f.disable(t, f.validCode(t), "198.51.100.8"); code != http.StatusOK {
		t.Fatalf("correct code: status %d, want 200", code)
	}
}

type downLimiter struct{}

func (downLimiter) Allow(context.Context, string, int, time.Duration) (bool, error) {
	return true, errors.New("store unreachable")
}
func (downLimiter) Release(context.Context, string) error { return errors.New("store unreachable") }
func (downLimiter) Count(context.Context, string) (int, error) {
	return 0, errors.New("store unreachable")
}

func TestAccountSettings_RefusedWhenLimiterUnreachable(t *testing.T) {
	f := newSettingsFixture(t, downLimiter{})
	if code := f.disable(t, f.validCode(t), "198.51.100.9"); code != http.StatusServiceUnavailable {
		t.Fatalf("limiter down: status %d, want 503", code)
	}
	u, _ := f.store.GetUser(context.Background(), f.user.ID)
	if !u.MFAEnabled {
		t.Fatal("setting changed with the limiter down")
	}
}

func TestAccountSettings_RefusedWithNoLimiter(t *testing.T) {
	f := newSettingsFixture(t, nil)
	if code := f.disable(t, f.validCode(t), "198.51.100.10"); code != http.StatusServiceUnavailable {
		t.Fatalf("no limiter: status %d, want 503", code)
	}
}

func (f *settingsFixture) changePassword(t *testing.T, current, ip string) int {
	t.Helper()
	body := `{"current_password":"` + current + `","new_password":"newpassword1"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/users/password", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", ip)
	rr := httptest.NewRecorder()
	f.h.handleUserChangePassword(rr, req)
	return rr.Code
}

func TestAccountSettings_PasswordChangeAttemptsAreLimited(t *testing.T) {
	f := newSettingsFixture(t, newSharedMemory())
	limited := false
	for i := 0; i < 50; i++ {
		code := f.changePassword(t, "wrong-guess", "198.51.100.20")
		if code == http.StatusTooManyRequests {
			limited = true
			break
		}
		if code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d, want 401 or 429", i, code)
		}
	}
	if !limited {
		t.Fatal("50 wrong passwords were all checked: no attempt limit")
	}
	if code := f.changePassword(t, "password", "203.0.113.20"); code != http.StatusTooManyRequests {
		t.Fatalf("right password while limited: status %d, want 429", code)
	}
	u, _ := f.store.GetUser(context.Background(), f.user.ID)
	if !auth.VerifyPassword("password", u.PasswordHash) {
		t.Fatal("password changed while limited")
	}
	if u.FailedLoginAttempts != 0 {
		t.Fatalf("guessing here touched the sign-in lockout: failed=%d", u.FailedLoginAttempts)
	}
}

func TestAccountSettings_OneBudgetAcrossEndpoints(t *testing.T) {
	f := newSettingsFixture(t, newSharedMemory())
	valid := f.validCode(t)
	// Alternate endpoints: the total must stop at the per-account budget.
	checked := 0
	for i := 0; i < 50; i++ {
		var code int
		if i%2 == 0 {
			code = f.changePassword(t, "wrong-guess", "198.51.100.30")
		} else {
			code = f.disable(t, wrongCode(valid), "198.51.100.30")
		}
		if code == http.StatusTooManyRequests {
			break
		}
		checked++
	}
	if checked > 5 {
		t.Fatalf("%d wrong values checked across endpoints, want at most 5", checked)
	}
}

func TestAccountSettings_ParallelBurstCannotOvershoot(t *testing.T) {
	f := newSettingsFixture(t, newSharedMemory())
	valid := f.validCode(t)
	const n = 40
	codes := make(chan int, n)
	for i := 0; i < n; i++ {
		go func() { codes <- f.disable(t, wrongCode(valid), "198.51.100.40") }()
	}
	checked := 0
	for i := 0; i < n; i++ {
		if <-codes == http.StatusUnauthorized {
			checked++
		}
	}
	if checked > 5 {
		t.Fatalf("a burst of %d got %d wrong codes checked, want at most 5", n, checked)
	}
}

func TestAccountSettings_RefusedWithPerReplicaLimiterOnly(t *testing.T) {
	// The in-memory limiter counts per replica: with two pods the budget would
	// double, so these checks refuse rather than run on it.
	f := newSettingsFixture(t, ratelimit.NewMemory())
	if code := f.disable(t, f.validCode(t), "198.51.100.11"); code != http.StatusServiceUnavailable {
		t.Fatalf("per-replica limiter only: status %d, want 503", code)
	}
	if code := f.changePassword(t, "password", "198.51.100.11"); code != http.StatusServiceUnavailable {
		t.Fatalf("per-replica limiter only (password): status %d, want 503", code)
	}
}
