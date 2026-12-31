package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
)

// One failed health check at start must not leave the process without Vault.
func TestNewVaultClient(t *testing.T) {
	sealed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer sealed.Close()
	for name, c := range map[string]struct {
		cfg  config.VaultConfig
		want bool
	}{
		"off":           {config.VaultConfig{Address: sealed.URL, Token: "t"}, false},
		"sealed":        {config.VaultConfig{Enabled: true, Address: sealed.URL, Token: "t"}, true},
		"not reachable": {config.VaultConfig{Enabled: true, Address: "http://127.0.0.1:1", Token: "t"}, true},
	} {
		got, err := newVaultClient(c.cfg)
		if err != nil || (got != nil) != c.want {
			t.Errorf("%s: client %v, error %v, want a client: %v", name, got != nil, err, c.want)
		}
	}
}
