package auth

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// Codes of an empty secret can be computed by anybody, and a sealed secret that
// was not opened is none.
func TestMFACodeStep_RefusesWhatIsNoSecret(t *testing.T) {
	good := "JBSWY3DPEHPK3PXP"
	code, err := totp.GenerateCode(good, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := MFACodeStep(good, code, time.Now()); !ok {
		t.Fatal("the right code was refused")
	}
	empty, err := totp.GenerateCode("", time.Now())
	if err != nil {
		t.Skipf("no code for an empty secret: %v", err)
	}
	if _, ok := MFACodeStep("", empty, time.Now()); ok {
		t.Error("an empty secret accepted its code")
	}
	for _, c := range []string{"", empty, code, "000000"} {
		if _, ok := MFACodeStep("enc2:AAAA", c, time.Now()); ok {
			t.Errorf("a sealed secret accepted %q", c)
		}
	}
}

// A code is good in its own step, the one before and the one after, as before, and
// the step it belongs to is told.
func TestMFACodeStep_Window(t *testing.T) {
	secret, at := "JBSWY3DPEHPK3PXP", time.Unix(1_800_000_000, 0)
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	for shift, want := range map[int]bool{-60: false, -30: true, 0: true, 30: true, 60: false} {
		step, ok := MFACodeStep(secret, code, at.Add(time.Duration(shift)*time.Second))
		if ok != want || (ok && step != at.Unix()/30) {
			t.Errorf("%d s off: step %d, %v; want %v", shift, step, ok, want)
		}
	}
}
