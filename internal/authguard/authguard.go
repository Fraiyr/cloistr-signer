// Package authguard holds the protections every password-checking endpoint
// must share (sign-in, the legacy web sign-in, self-delete, key export):
// attempt limits, lockout on wrong passwords AND wrong MFA codes, and
// single-use backup codes. Keeping them in one place is the point: an
// endpoint that re-implements them is how the legacy web sign-in ended up
// with none.
package authguard

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/ratelimit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Guard is cheap to build per request from a handler's fields.
type Guard struct {
	Store    storage.Storage
	Auth     *auth.Config
	Cfg      *config.Config
	Limiter  ratelimit.Limiter   // nil: no attempt limits (lockout still applies)
	IPHasher *ratelimit.IPHasher // nil: no per-IP limit
}

// Attempt is one credential check holding a reserved unit of each budget.
type Attempt struct {
	g      *Guard
	keys   []string
	failed bool
}

// Begin reserves one attempt against the per-account budget (the requested
// username, counted whether or not it exists, so a tripped limit reveals
// nothing) and the per-IP budget (client IP from the trusted proxy header
// only, as for recovery). Reserving up front is atomic, so a parallel burst
// cannot overshoot; End refunds the reservation unless the attempt failed, so
// only failed attempts spend the budget. Returns ok=false when a budget is
// spent; the caller answers 429. Like recovery, a limiter backend error lets
// the attempt through.
func (g *Guard) Begin(r *http.Request, username string) (*Attempt, bool) {
	a := &Attempt{g: g}
	if g.Limiter == nil {
		return a, true
	}
	ctx := r.Context()
	window := time.Duration(g.Cfg.Auth.AttemptWindowMinutes) * time.Minute
	if window <= 0 {
		window = 15 * time.Minute
	}
	if n := g.Cfg.Auth.AttemptsPerAccount; n > 0 {
		key := "auth:acct:" + ratelimit.HashKey(strings.ToLower(strings.TrimSpace(username)))
		allowed, err := g.Limiter.Allow(ctx, key, n, window)
		if err != nil {
			slog.Warn("auth rate limiter error", "error", err)
		}
		a.keys = append(a.keys, key)
		if !allowed {
			a.release(ctx) // a refused attempt tests nothing; hand every unit back
			return nil, false
		}
	}
	if n := g.Cfg.Auth.AttemptsPerIP; n > 0 && g.IPHasher != nil && g.Cfg.Recovery.TrustedProxyHeader != "" {
		raw := r.Header.Get(g.Cfg.Recovery.TrustedProxyHeader)
		if ip := strings.TrimSpace(strings.SplitN(raw, ",", 2)[0]); ip != "" {
			// AllowIP keeps counting the previous key epoch, so rotation never
			// grants a fresh budget mid-window.
			allowed, key, err := ratelimit.AllowIP(ctx, g.Limiter, g.IPHasher, "auth:ip:", ip, n, window)
			if err != nil {
				slog.Warn("auth rate limiter error", "error", err)
			}
			if !allowed {
				a.release(ctx)
				return nil, false
			}
			if key != "" {
				a.keys = append(a.keys, key)
			}
		}
	}
	return a, true
}

// Fail records a wrong password, wrong MFA code or unknown username. The
// attempt keeps its reservation, and for a known user it counts toward the
// account lockout: a wrong MFA code counts the same as a wrong password,
// otherwise anyone holding the password could guess codes without limit.
func (a *Attempt) Fail(ctx context.Context, user *storage.User, what string) {
	a.failed = true
	if user == nil {
		return
	}
	g := a.g
	if err := g.Store.IncrementFailedLogins(ctx, user.ID); err != nil {
		slog.Warn("failed to count failed authentication", "user_id", user.ID, "error", err)
	}
	if user.FailedLoginAttempts+1 >= g.Auth.MaxFailedAttempts {
		if err := g.Store.LockUser(ctx, user.ID, time.Now().Add(g.Auth.LockoutDuration)); err != nil {
			slog.Warn("failed to lock account", "user_id", user.ID, "error", err)
		}
		slog.Warn("account locked after failed authentication", "user_id", user.ID, "last_failure", what)
	}
}

// End refunds the reservation unless Fail was called. Call it with defer.
func (a *Attempt) End(ctx context.Context) {
	if !a.failed {
		a.release(ctx)
	}
}

func (a *Attempt) release(ctx context.Context) {
	for _, k := range a.keys {
		if err := a.g.Limiter.Release(ctx, k); err != nil {
			slog.Warn("auth rate limiter release error", "error", err)
		}
	}
	a.keys = nil
}

// Why a two-factor code was not accepted.
var (
	ErrCodeWrong = errors.New("wrong two-factor code")
	// ErrCodeUsed: the code is right, but it, or one after it, was accepted before.
	// Nobody guessed anything, and the person's app may still show it, so it does
	// not count as a failed attempt.
	ErrCodeUsed = errors.New("two-factor code used already")
	// ErrCodeUnchecked: the database did not take the code as used. It is refused,
	// but it says nothing against the person, so it does not count either.
	ErrCodeUnchecked = errors.New("two-factor code could not be checked")
)

// What the person is told after ErrCodeUsed and ErrCodeUnchecked.
const (
	CodeUsedMessage      = "This code was used already. Wait for the next one."
	CodeUncheckedMessage = "The code cannot be checked right now. Try again in a moment."
)

// CodeCounts reports whether a refused code is a failed attempt: only a wrong one is.
func CodeCounts(err error) bool {
	return !errors.Is(err, ErrCodeUsed) && !errors.Is(err, ErrCodeUnchecked)
}

// CheckTOTP accepts a valid TOTP code once: whoever saw it typed cannot use it for
// the rest of its time. Of two at once, on whichever replicas, one is accepted.
func (g *Guard) CheckTOTP(ctx context.Context, user *storage.User, code string) error {
	step, ok := auth.MFACodeStep(user.MFASecret, code, time.Now())
	if !ok {
		return ErrCodeWrong
	}
	first, err := g.Store.UseMFAStep(ctx, user.ID, step)
	if err != nil {
		slog.Error("could not record a two-factor code as used; refusing it", "user_id", user.ID, "error", err)
		return ErrCodeUnchecked
	}
	if !first {
		return ErrCodeUsed
	}
	return nil
}

// CheckMFA accepts a valid TOTP code (see CheckTOTP), or a backup code which it
// consumes and persists before accepting, so each code works once.
func (g *Guard) CheckMFA(ctx context.Context, user *storage.User, code string) error {
	if err := g.CheckTOTP(ctx, user, code); !errors.Is(err, ErrCodeWrong) {
		return err
	}
	idx := auth.ValidateBackupCode(code, user.BackupCodes)
	if idx < 0 {
		return ErrCodeWrong
	}
	// Remove exactly this code in storage, touching no other column: a full
	// UpdateUser from this request's copy of the user could overwrite a lockout
	// written meanwhile. A concurrent consume of the same code loses here.
	ok, err := g.Store.ConsumeBackupCode(ctx, user.ID, user.BackupCodes[idx])
	if err != nil {
		slog.Error("could not consume backup code; refusing it", "user_id", user.ID, "error", err)
		return ErrCodeUnchecked
	}
	if !ok {
		return ErrCodeWrong
	}
	user.BackupCodes = append(user.BackupCodes[:idx:idx], user.BackupCodes[idx+1:]...)
	user.BackupCodesUsed++
	return nil
}

// Account settings that a signed-in session can reach and that check a code
// or a password (password change, MFA enable and disable) share ONE budget per
// account and one per IP, separate from sign-in's:
//
//   - Separate, because a wrong value here must not count toward the sign-in
//     lockout: whoever holds a stolen session could otherwise lock the owner
//     out of signing in.
//   - Shared across these endpoints, so moving between them gives no extra
//     guesses.
//   - FAIL CLOSED. Unlike sign-in, these can wait: when the limiter store
//     cannot be reached (or none is configured) the attempt is refused, so an
//     outage never turns into unlimited guessing.
//   - Checked BEFORE the password or code, and reserved atomically up front, so
//     the right value is refused while the budget is spent and a parallel burst
//     cannot overshoot.
const (
	SettingsAttemptsPerAccount = 5
	SettingsAttemptsPerIP      = 30
)

// SettingsStatus is why BeginSettings refused: 429 for a spent budget, 503
// when the limiter cannot be consulted.
type SettingsStatus int

const (
	SettingsOK          SettingsStatus = 0
	SettingsLimited     SettingsStatus = http.StatusTooManyRequests
	SettingsUnavailable SettingsStatus = http.StatusServiceUnavailable
)

// BeginSettings reserves one attempt for an account-settings check by userID.
// On refusal it returns a nil Attempt and the HTTP status to answer.
func (g *Guard) BeginSettings(r *http.Request, userID string) (*Attempt, SettingsStatus) {
	if g.Limiter == nil {
		slog.Warn("account settings check refused: no attempt limiter configured")
		return nil, SettingsUnavailable
	}
	if !ratelimit.Shared(g.Limiter) {
		// A per-replica count multiplies the budget by the number of pods.
		slog.Error("account settings check refused: attempt limiter is per replica, not shared (set CACHE_URL)")
		return nil, SettingsUnavailable
	}
	ctx := r.Context()
	window := time.Duration(g.Cfg.Auth.AttemptWindowMinutes) * time.Minute
	if window <= 0 {
		window = 15 * time.Minute
	}
	a := &Attempt{g: g}
	key := "settings:acct:" + ratelimit.HashKey(userID)
	allowed, err := g.Limiter.Allow(ctx, key, SettingsAttemptsPerAccount, window)
	a.keys = append(a.keys, key)
	if err != nil {
		slog.Warn("account settings check refused: attempt limiter unreachable", "error", err)
		a.release(ctx)
		return nil, SettingsUnavailable
	}
	if !allowed {
		a.release(ctx)
		return nil, SettingsLimited
	}
	if g.IPHasher != nil && g.Cfg.Recovery.TrustedProxyHeader != "" {
		raw := r.Header.Get(g.Cfg.Recovery.TrustedProxyHeader)
		if ip := strings.TrimSpace(strings.SplitN(raw, ",", 2)[0]); ip != "" {
			allowed, ipKey, err := ratelimit.AllowIP(ctx, g.Limiter, g.IPHasher, "settings:ip:", ip, SettingsAttemptsPerIP, window)
			if ipKey != "" {
				a.keys = append(a.keys, ipKey)
			}
			if err != nil {
				slog.Warn("account settings check refused: attempt limiter unreachable", "error", err)
				a.release(ctx)
				return nil, SettingsUnavailable
			}
			if !allowed {
				a.release(ctx)
				return nil, SettingsLimited
			}
		}
	}
	return a, SettingsOK
}

// Wrong records a wrong value in a settings check: the reservation is kept,
// and NOTHING is added to the sign-in lockout (see BeginSettings).
func (a *Attempt) Wrong() { a.failed = true }

// ConfirmSession is the last step of a password sign-in, after its session is
// stored: is the password that was checked still the account's? If not, or if
// that cannot be read, the session is deleted again and it returns false.
//
// A password change writes the password first and ends the sessions after that.
// So either it finds this session, or this finds the new password.
func (g *Guard) ConfirmSession(ctx context.Context, user *storage.User, sessionID string) bool {
	now, err := g.Store.GetUser(ctx, user.ID)
	if err == nil && now.PasswordHash == user.PasswordHash {
		return true
	}
	slog.Warn("sign-in dropped: the password changed meanwhile, or could not be read again", "user_id", user.ID, "error", err)
	if err := g.Store.DeleteUserSession(context.WithoutCancel(ctx), sessionID); err != nil {
		slog.Error("sign-in dropped, but its session was not deleted", "user_id", user.ID, "session_id", shorten.To(sessionID, 8), "error", err)
	}
	return false
}
