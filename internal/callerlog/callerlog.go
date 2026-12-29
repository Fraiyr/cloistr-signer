// Package callerlog records which network addresses call the signer, so the
// signer's NetworkPolicy can be narrowed to its real callers.
//
// It logs only the TCP connecting address (r.RemoteAddr) and the first path
// segment, once per pair per hour. It never reads X-Real-IP, X-Forwarded-For
// or any other header, so a visitor's address cannot end up in it: behind
// the router, the connecting address is the router's. Off unless
// SIGNER_CALLER_LOG=true; switch it off once the caller list is made.
package callerlog

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxEntries bounds memory: past it, new pairs are not logged until the
// window resets.
const maxEntries = 4096

type logger struct {
	window time.Duration
	now    func() time.Time
	log    func(addr, segment string)

	mu    sync.Mutex
	start time.Time
	seen  map[string]struct{}
}

// Middleware logs callers when enabled; disabled, it returns next unchanged.
func Middleware(enabled bool) func(http.Handler) http.Handler {
	return newMiddleware(enabled, time.Hour, time.Now, func(addr, segment string) {
		slog.Info("signer caller", "addr", addr, "segment", segment)
	})
}

func newMiddleware(enabled bool, window time.Duration, now func() time.Time, log func(addr, segment string)) func(http.Handler) http.Handler {
	if !enabled {
		return func(next http.Handler) http.Handler { return next }
	}
	l := &logger{window: window, now: now, log: log, seen: map[string]struct{}{}}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			l.observe(r)
			next.ServeHTTP(w, r)
		})
	}
}

func (l *logger) observe(r *http.Request) {
	addr := r.RemoteAddr
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	segment := firstSegment(r.URL.Path)
	key := addr + " " + segment

	l.mu.Lock()
	if t := l.now(); t.Sub(l.start) >= l.window {
		l.start = t
		l.seen = map[string]struct{}{}
	}
	_, dup := l.seen[key]
	if !dup && len(l.seen) < maxEntries {
		l.seen[key] = struct{}{}
	} else {
		dup = true
	}
	l.mu.Unlock()
	if !dup {
		l.log(addr, segment)
	}
}

// firstSegment is "/" plus the first path segment, bounded and limited to a
// safe character set, so nothing a caller typed beyond it is kept.
func firstSegment(p string) string {
	p = strings.TrimLeft(p, "/")
	if i := strings.IndexByte(p, '/'); i >= 0 {
		p = p[:i]
	}
	if len(p) > 32 {
		p = p[:32]
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return "/?"
		}
	}
	return "/" + p
}
