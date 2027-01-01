package auth

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// Codes of an empty secret can be computed by anybody, and a sealed secret that
// was not opened is none.
func TestValidateMFACode_RefusesWhatIsNoSecret(t *testing.T) {
	good := "JBSWY3DPEHPK3PXP"
	code, err := totp.GenerateCode(good, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !ValidateMFACode(good, code) {
		t.Fatal("the right code was refused")
	}
	empty, err := totp.GenerateCode("", time.Now())
	if err != nil {
		t.Skipf("no code for an empty secret: %v", err)
	}
	if ValidateMFACode("", empty) {
		t.Error("an empty secret accepted its code")
	}
	for _, c := range []string{"", empty, code, "000000"} {
		if ValidateMFACode("enc2:AAAA", c) {
			t.Errorf("a sealed secret accepted %q", c)
		}
	}
}
