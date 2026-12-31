package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every function that stores a grant, or stores or removes a key, notes it: one that
// does not is a way to connect an app, or to add or remove a key, unseen.
func TestSecurityEvents_EveryGrantAndKeyIsNoted(t *testing.T) {
	grants, keys := regexp.MustCompile(`\.SetPermission(IfSlotFree)?\b`), regexp.MustCompile(`storage\.Create(Frost)?Key\(`)
	removals := regexp.MustCompile(`storage\.Delete(Frost)?Key\(`)
	// No owner yet, or nobody's: the key made with the account, and a key that an
	// admin makes over a message.
	noNote := regexp.MustCompile(`^(\(h \*Handler\) createInitialSigningKey|\(h \*Handler\) [a-zA-Z]*CreateKey\(ctx)`)
	found := 0
	for _, dir := range []string{"../api", "../web", "../signer", "../admin", "../bunker", "../../cmd/signer"} {
		files, err := filepath.Glob(dir + "/*.go")
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no files (%v)", dir, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, fn := range strings.Split(string(src), "\nfunc ")[1:] {
				name := strings.SplitN(fn, "\n", 2)[0]
				for _, want := range []struct {
					stores *regexp.Regexp
					note   string
				}{{grants, "SecurityAppConnected"}, {keys, "SecurityKeyAdded"}, {removals, "SecurityKeyRemoved"}} {
					if !want.stores.MatchString(fn) || noNote.MatchString(name) {
						continue
					}
					// A function that stores a key may remove it again when a later
					// step fails. It says "added" only after that.
					if want.stores == removals && keys.MatchString(fn) {
						undo := removals.FindAllStringIndex(fn, -1)
						if strings.Index(fn, "SecurityKeyAdded") < undo[len(undo)-1][0] {
							t.Errorf("%s: %s notes the key before it is sure to stay", f, name)
						}
						continue
					}
					found++
					if !strings.Contains(fn, want.note) {
						t.Errorf("%s: %s does not note %s", f, name, want.note)
					}
				}
			}
		}
	}
	if found < 10 {
		t.Fatalf("found only %d functions that store a grant or a key: has the call changed?", found)
	}
}
