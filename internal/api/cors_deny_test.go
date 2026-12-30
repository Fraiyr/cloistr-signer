package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
)

// A production signer configured with CORS_DENY_SUFFIXES=.staging.cloistr.xyz
// refuses staging origins and still allows production ones. The match is on a
// label boundary.
func TestIsAllowedOrigin_DenySuffixes(t *testing.T) {
	cfg := &config.Config{Auth: config.AuthConfig{
		CORSDenySuffixes: []string{".staging.cloistr.xyz"},
		AllowedOrigins:   []string{"https://me.staging.cloistr.xyz"}, // deny wins over the escape hatch
	}}
	for origin, want := range map[string]bool{
		"https://me.staging.cloistr.xyz":     false,
		"https://a.b.staging.cloistr.xyz":    false,
		"https://staging.cloistr.xyz":        false,
		"https://ME.STAGING.cloistr.xyz":     false,
		"https://me.staging.cloistr.xyz:443": false,
		"https://evilstaging.cloistr.xyz":    true, // not on a label boundary
		"https://staging-x.cloistr.xyz":      true,
		"https://me.cloistr.xyz":             true,
		"https://cloistr.xyz":                true,
		"https://signer.cloistr.xyz":         true,
		"http://localhost:5173":              true,
	} {
		if got := isAllowedOrigin(origin, cfg); got != want {
			t.Errorf("isAllowedOrigin(%q) = %v, want %v", origin, got, want)
		}
	}
}

// Empty by default: staging origins stay allowed, as today.
func TestIsAllowedOrigin_NoDenySuffixesByDefault(t *testing.T) {
	if !isAllowedOrigin("https://me.staging.cloistr.xyz", &config.Config{}) {
		t.Fatal("staging origin refused with no deny list")
	}
}

// Through the middleware: a denied origin's preflight and request get no
// Access-Control-Allow-Origin, so the browser blocks them.
func TestCORSMiddleware_DeniedSuffixGetsNoACAO(t *testing.T) {
	cfg := &config.Config{Auth: config.AuthConfig{CORSDenySuffixes: []string{"staging.cloistr.xyz"}}}
	h := CORSMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, m := range []string{http.MethodOptions, http.MethodGet} {
		req := httptest.NewRequest(m, "/api/v1/users/me", nil)
		req.Header.Set("Origin", "https://me.staging.cloistr.xyz")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if v := rr.Header().Get("Access-Control-Allow-Origin"); v != "" {
			t.Errorf("%s from a denied origin: ACAO %q, want none", m, v)
		}
	}
}

func TestLoadConfig_CORSDenySuffixes(t *testing.T) {
	t.Setenv("CORS_DENY_SUFFIXES", " .staging.cloistr.xyz , ,dev.cloistr.xyz")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Auth.CORSDenySuffixes
	if len(got) != 2 || got[0] != "staging.cloistr.xyz" || got[1] != "dev.cloistr.xyz" {
		t.Fatalf("CORSDenySuffixes = %q, want [staging.cloistr.xyz dev.cloistr.xyz]", got)
	}
}
