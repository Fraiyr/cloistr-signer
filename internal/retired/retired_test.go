package retired

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// serve parses a raw request line exactly as the server does, so encoded and
// dot-segment forms reach the middleware as they would in production.
func serve(t *testing.T, method, target string, openFrost bool) int {
	t.Helper()
	raw := method + " " + target + " HTTP/1.1\r\nHost: signer\r\nContent-Length: 0\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("parse %q: %v", target, err)
	}
	reached := false
	h := Middleware(openFrost)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusTeapot)
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code == http.StatusNotFound && reached {
		t.Fatalf("%s %s: refused but the route still ran", method, target)
	}
	return rr.Code
}

// forms gives each path in the shapes a caller could use to slip past a
// literal match.
func forms(p string) []string {
	enc := strings.ReplaceAll(p, "/", "%2F")
	last := strings.LastIndex(p, "/")
	return []string{
		p,
		p + "/",
		p + "//",
		"/" + p,                               // doubled leading slash
		strings.Replace(p, "/", "//", 2),      // doubled inner slash
		p[:last] + "/./" + p[last+1:],         // dot segment
		p[:last] + "/x/../" + p[last+1:],      // dot-dot segment
		p[:last] + "/x/%2e%2e/" + p[last+1:],  // encoded dot-dot
		"/" + enc[3:],                         // encoded slashes
		p[:last] + "%2F" + p[last+1:],         // one encoded slash
		strings.Replace(p, "v1", "%76%31", 1), // encoded letters
		p + "?a=b",
	}
}

func TestRetiredPathsRefused(t *testing.T) {
	all := append(append([]string{}, Paths...), Subtrees...)
	for _, p := range all {
		for _, f := range forms(p) {
			for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
				if c := serve(t, m, f, true); c != http.StatusNotFound {
					t.Errorf("%s %s: status %d, want 404", m, f, c)
				}
			}
		}
	}
}

func TestRetiredSubtreesRefuseBelow(t *testing.T) {
	for _, s := range Subtrees {
		for _, f := range []string{s + "/abc", s + "/abc/def", s + "//abc", s + "/x/../y"} {
			if c := serve(t, "POST", f, true); c != http.StatusNotFound {
				t.Errorf("POST %s: status %d, want 404", f, c)
			}
		}
	}
}

func TestFrostMigrateB_ClosedByDefault_OpenWhenAsked(t *testing.T) {
	for _, p := range FrostMigrateBPaths {
		for _, f := range forms(p) {
			if c := serve(t, "POST", f, false); c != http.StatusNotFound {
				t.Errorf("closed: POST %s: status %d, want 404", f, c)
			}
		}
		if c := serve(t, "POST", p, true); c != http.StatusTeapot {
			t.Errorf("open: POST %s: status %d, want it to reach the route", p, c)
		}
	}
}

func TestNeighboursStillReachTheirRoutes(t *testing.T) {
	for _, f := range []string{
		"/api/v1/tokens-x",
		"/api/v1/policiesx",
		"/api/v1/keys",
		"/api/v1/keys/abc",
		"/api/v1/frost",
		"/api/v1/frost/dkgx",
		"/api/v1/keys/frost-migrate-b/other",
		"/web/api/login",
		"/web/api/login/nip07x",
		"/web/api/register/extra",
		"/api/v1/nostrconnect/session",
		"/health",
	} {
		if c := serve(t, "POST", f, false); c != http.StatusTeapot {
			t.Errorf("POST %s: status %d, want it to reach its route", f, c)
		}
	}
}
