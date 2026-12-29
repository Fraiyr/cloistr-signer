package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/retired"
)

// The retired API routes are still registered on the signer's mux, so
// without the guard an in-cluster caller reaches them. With it, they answer
// 404 before any handler runs.
func TestRetiredAPIRoutes_LiveWithoutGuard_RefusedWithIt(t *testing.T) {
	h, _ := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	guarded := retired.Middleware(false)(mux)

	for _, p := range append([]string{
		"/api/v1/policies", "/api/v1/policies/x",
		"/api/v1/tokens", "/api/v1/tokens/x",
		"/api/v1/frost/dkg", "/api/v1/frost/dkg/x",
	}, retired.FrostMigrateBPaths...) {
		bare := httptest.NewRecorder()
		mux.ServeHTTP(bare, httptest.NewRequest(http.MethodPost, p, nil))
		t.Logf("POST %s without the guard: %d", p, bare.Code)
		rr := httptest.NewRecorder()
		guarded.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, p, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("POST %s through the guard: status %d, want 404", p, rr.Code)
		}
	}
}
