package shorten

import (
	"strings"
	"testing"
)

func TestShorten(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{ID(""), ""}, {ID("abc"), "abc"}, {ID("0123456789abcdef"), "0123456789abcdef"}, {ID("0123456789abcdefX"), "0123456789abcdef..."},
		{To("abc", 8), "abc"}, {To("0123456789", 8), "01234567"},
		{Tail("abc", 8), "abc"}, {Tail("0123456789", 8), "23456789"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

func TestReason(t *testing.T) {
	for in, want := range map[string]string{
		"auth-required: sign in first":    "auth-required",
		"blocked: no posts by alice":      "blocked",
		"restricted:":                     "restricted",
		"alice is not welcome here":       "other",
		"Alice Example: not welcome":      "other",
		"alice@example.com: not welcome":  "other",
		"":                                "other",
		": no prefix":                     "other",
		strings.Repeat("a", 33) + ": long": "other",
	} {
		if got := Reason(in); got != want {
			t.Errorf("Reason(%q) = %q, want %q", in, got, want)
		}
	}
}
