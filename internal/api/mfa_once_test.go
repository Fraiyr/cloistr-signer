package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/authguard"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A two-factor code signs in once. Of two sign-ins with it at the same moment one
// gets in, and a later one within the code's time does not.
func TestLogin_ATwoFactorCodeWorksOnce(t *testing.T) {
	f := newExportFixture(t, nil)
	secret := f.enableMFA(t)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signsIn := func(code string) bool {
		rr := f.login(t, exportUsername, exportPassword, code, "")
		return rr.Code == http.StatusOK && strings.Contains(rr.Body.String(), `"token":"`)
	}
	var in atomic.Int32
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if signsIn(code) {
				in.Add(1)
			}
		})
	}
	wg.Wait()
	if n := in.Load(); n != 1 {
		t.Fatalf("%d of two sign-ins at once got in, want 1", n)
	}
	// The app still shows the code: say what to do, and do not lock anybody out.
	for range 2 * f.h.authConfig.MaxFailedAttempts {
		rr := f.login(t, exportUsername, exportPassword, code, "")
		if rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Body.String(), "was used already") || !strings.Contains(rr.Body.String(), "mfa_code_used") {
			t.Fatalf("the same code again: %d %s", rr.Code, rr.Body)
		}
	}
	if n := f.failedAttempts(t); n != 0 {
		t.Errorf("%d failed attempts were counted for a right code", n)
	}
	next, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if next != code && !signsIn(next) {
		t.Error("the next code was refused")
	}
}

// The code that turned two-factor off is used up as well: a page that shows it, or
// somebody who saw it, cannot use it for anything else.
func TestSettings_ATwoFactorCodeWorksOnce(t *testing.T) {
	f := newSettingsFixture(t, newSharedMemory())
	code := f.validCode(t)
	if got := f.disable(t, code, "203.0.113.9"); got != http.StatusOK {
		t.Fatalf("status %d", got)
	}
	u, err := f.store.GetUser(t.Context(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	u.MFAEnabled, u.MFASecret = true, f.secret
	if err := f.store.UpdateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	if err := f.h.authGuard().CheckMFA(t.Context(), u, code); !errors.Is(err, authguard.ErrCodeUsed) {
		t.Errorf("a second time: %v, want ErrCodeUsed", err)
	}
	if got := f.disable(t, code, "203.0.113.9"); got != http.StatusUnauthorized {
		t.Errorf("turned off with a used code: %d", got)
	}
}

type noSteps struct{ storage.Storage }

func (noSteps) UseMFAStep(context.Context, string, int64) (bool, error) {
	return false, errors.New("database away")
}

// A right code that cannot be recorded as used is refused, but not held against the
// person.
func TestLogin_ACodeThatCannotBeCheckedIsNotCounted(t *testing.T) {
	f := newExportFixture(t, nil)
	secret := f.enableMFA(t)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.h.storage = noSteps{f.h.storage}
	rr := f.login(t, exportUsername, exportPassword, code, "")
	if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), `"token":"`) {
		t.Errorf("answered %d %s, want 503", rr.Code, rr.Body)
	}
	if n := f.failedAttempts(t); n != 0 {
		t.Errorf("%d failed attempts were counted", n)
	}
}
