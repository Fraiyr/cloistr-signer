package crypto

import (
	"strings"
	"testing"
)

func TestBound_OpensOnlyForItsColumnRowAndKey(t *testing.T) {
	a, err := NewEncryptor(strings.Repeat("aa", 32))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEncryptor(strings.Repeat("bb", 32))
	if err != nil {
		t.Fatal(err)
	}
	v, err := a.SealBound("t.c", "row1", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if !IsBound(v) || IsEncrypted(v) || strings.Contains(v, "secret") {
		t.Fatalf("sealed as %q", v)
	}
	if got, err := a.OpenBound("t.c", "row1", v); err != nil || got != "secret" {
		t.Fatalf("opened %q, %v", got, err)
	}
	for name, open := range map[string]func() (string, error){
		"another row":                  func() (string, error) { return a.OpenBound("t.c", "row2", v) },
		"another column":               func() (string, error) { return a.OpenBound("t.d", "row1", v) },
		"column and row cut elsewhere": func() (string, error) { return a.OpenBound("t.cr", "ow1", v) },
		"another key":                  func() (string, error) { return b.OpenBound("t.c", "row1", v) },
		"no mark":                      func() (string, error) { return a.OpenBound("t.c", "row1", strings.TrimPrefix(v, BoundPrefix)) },
		"cut short":                    func() (string, error) { return a.OpenBound("t.c", "row1", BoundPrefix+"AAAA") },
	} {
		if got, err := open(); err == nil {
			t.Errorf("%s: opened %q", name, got)
		}
	}
}
