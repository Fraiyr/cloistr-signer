package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/retired"
)

// The retired /web/api routes are still registered, so without the guard an
// in-cluster caller reaches them. With it, they answer 404.
func TestRetiredWebRoutes_LiveWithoutGuard_RefusedWithIt(t *testing.T) {
	h, _, _ := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	guarded := retired.Middleware(false)(mux)

	for _, p := range retired.Paths {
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
