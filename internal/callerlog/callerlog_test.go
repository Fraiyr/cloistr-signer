package callerlog

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type rec struct{ lines []string }

func (r *rec) log(addr, segment string) { r.lines = append(r.lines, addr+" "+segment) }

func run(h http.Handler, remote, target string, hdr map[string]string) {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = remote
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	h.ServeHTTP(httptest.NewRecorder(), req)
}

var ok = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

func TestOffByDefault(t *testing.T) {
	r := &rec{}
	h := newMiddleware(false, time.Hour, time.Now, r.log)(ok)
	run(h, "10.1.2.3:5555", "/api/v1/keys", nil)
	if len(r.lines) != 0 {
		t.Fatalf("logged while off: %v", r.lines)
	}
}

func TestLogsOnlyConnectingAddressAndFirstSegment(t *testing.T) {
	r := &rec{}
	h := newMiddleware(true, time.Hour, time.Now, r.log)(ok)
	run(h, "10.1.2.3:5555", "/api/v1/keys/secret-key-id?token=abc", map[string]string{
		"X-Real-IP": "203.0.113.7", "X-Forwarded-For": "198.51.100.9", "Authorization": "Bearer zzz",
	})
	if len(r.lines) != 1 || r.lines[0] != "10.1.2.3 /api" {
		t.Fatalf("lines = %v, want [10.1.2.3 /api]", r.lines)
	}
	for _, bad := range []string{"203.0.113.7", "198.51.100.9", "zzz", "secret", "token", "abc"} {
		if strings.Contains(r.lines[0], bad) {
			t.Fatalf("line %q contains %q", r.lines[0], bad)
		}
	}
}

func TestOncePerPairPerWindow(t *testing.T) {
	r := &rec{}
	now := time.Unix(0, 0)
	h := newMiddleware(true, time.Hour, func() time.Time { return now }, r.log)(ok)
	for i := 0; i < 5; i++ {
		run(h, "10.1.2.3:1", "/api/x", nil)
	}
	run(h, "10.1.2.3:2", "/health", nil)
	run(h, "10.9.9.9:2", "/api/y", nil)
	if len(r.lines) != 3 {
		t.Fatalf("lines = %v, want 3 distinct pairs", r.lines)
	}
	now = now.Add(time.Hour)
	run(h, "10.1.2.3:1", "/api/x", nil)
	if len(r.lines) != 4 {
		t.Fatalf("pair not logged again in a new window: %v", r.lines)
	}
}

func TestSegmentIsSanitizedAndBounded(t *testing.T) {
	for in, want := range map[string]string{
		"/":                            "/",
		"/.well-known/nostr.json":      "/.well-known",
		"/%3Cscript%3E/x":              "/?",
		"/" + strings.Repeat("a", 100): "/" + strings.Repeat("a", 32),
		"//api//v1":                    "/api",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://h"+in, nil)
		if got := firstSegment(req.URL.Path); got != want {
			t.Errorf("firstSegment(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMemoryIsBounded(t *testing.T) {
	r := &rec{}
	h := newMiddleware(true, time.Hour, time.Now, r.log)(ok)
	for i := 0; i < maxEntries+100; i++ {
		run(h, "10.0."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250)+":1", "/api", nil)
	}
	if len(r.lines) != maxEntries {
		t.Fatalf("logged %d, want the cap %d", len(r.lines), maxEntries)
	}
}
