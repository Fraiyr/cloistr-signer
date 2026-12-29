package signer

import (
	"os"
	"strings"
	"testing"
)

// The nostrconnect response carries the app's connect secret, so its JSON must
// never be logged. A source check: the send path has no test seam for the
// relay client, and this keeps the field from coming back anywhere in the
// package.
func TestConnectResponseIsNeverLogged(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), `"response_json"`) {
			t.Errorf("%s logs response_json, which contains the connect secret", name)
		}
	}
}
