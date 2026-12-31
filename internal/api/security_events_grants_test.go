package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every function that stores a grant notes that an app was connected: one that
// does not is a way to connect an app unseen.
func TestSecurityEvents_EveryGrantIsNoted(t *testing.T) {
	grants := regexp.MustCompile(`\.SetPermission(IfSlotFree)?\b`)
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
				if !grants.MatchString(fn) {
					continue
				}
				found++
				if !strings.Contains(fn, "SecurityAppConnected") {
					t.Errorf("%s: %s stores a grant and notes nothing", f, strings.SplitN(fn, "\n", 2)[0])
				}
			}
		}
	}
	if found < 5 {
		t.Fatalf("found only %d functions that store a grant: has the call changed?", found)
	}
}
