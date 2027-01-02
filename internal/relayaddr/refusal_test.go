package relayaddr

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRefused(t *testing.T) {
	for in, want := range map[string]string{
		"msg: blocked: no posts by alice": "relay refused: blocked",
		"msg: alice is not welcome":       "relay refused: other",
		"failed to dial: timeout":         "failed to dial: timeout",
	} {
		err := fmt.Errorf("publish: %w", Refused(errors.New(in)))
		if got := err.Error(); got != "publish: "+want {
			t.Errorf("%q is printed as %q, want %q", in, got, want)
		}
		if got := Text(err); !strings.Contains(got, in) {
			t.Errorf("Text = %q, want it to hold %q", got, in)
		}
	}
	if Refused(nil) != nil {
		t.Error("no error became one")
	}
}
