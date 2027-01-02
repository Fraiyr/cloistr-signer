package vault

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A Vault error response is read into the error message; an oversized one must
// be capped instead of being read whole into memory and into the log.
func TestVaultErrorBodyIsCapped(t *testing.T) {
	huge := strings.Repeat("x", 1<<20)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"errors":["` + huge + `"]}`))
	}))
	defer server.Close()
	client, _ := NewClient(&Config{Address: server.URL, Token: "t"})
	ctx := context.Background()

	calls := map[string]func() error{
		"TransitDecryptWithToken": func() error {
			_, err := client.TransitDecryptWithToken(ctx, "tok", "k", "vault:v1:x")
			return err
		},
		"TransitDecrypt": func() error {
			_, err := client.TransitDecrypt(ctx, "k", "vault:v1:x")
			return err
		},
		"TransitEncryptWithToken": func() error {
			_, err := client.TransitEncryptWithToken(ctx, "tok", "k", "eA==")
			return err
		},
	}
	for name, call := range calls {
		err := call()
		if err == nil {
			t.Errorf("%s: want error on 500", name)
			continue
		}
		if n := len(err.Error()); n > 200+64 {
			t.Errorf("%s: error message is %d bytes, want at most ~%d", name, n, 200)
		}
	}
}

func TestFirstErrorLine(t *testing.T) {
	for in, want := range map[string]string{
		`{"errors":["permission denied"]}`:                                     "permission denied",
		`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`:          "permission denied",
		`{"errors":["no handler for route \"auth/userpass/users/alice\". x"]}`: "no handler for route [...]. x",
		`{"errors":["cannot find 'alice' or 'bob' here"]}`:                     "cannot find [...] here",
		`{"errors":["can't find it"]}`:                                         "can't find it",
		`{"errors":["cut off at \"alice"]}`:                                    "cut off at [...]",
		`{"errors":["first","second alice"]}`:                                  "first",
		`{"errors":[]}`:                                                        "no error text",
		`<html>alice</html>`:                                                   "no error text",
	} {
		if got := firstErrorLine([]byte(in)); got != want {
			t.Errorf("%s gives %q, want %q", in, got, want)
		}
	}
}
