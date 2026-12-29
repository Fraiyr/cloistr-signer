package api

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// defaultRouteBudget is how long a wrapped handler may run before the caller
// is told the signer is busy. It must stay under the server's 15 s
// WriteTimeout: past that the server cuts the connection, the edge answers a
// bare 502 with no CORS headers, and a browser reports it as a CORS failure
// with no status at all, which is what cross-app sign-in showed.
const defaultRouteBudget = 12 * time.Second

// beforeAnswer runs just before answerInTime picks its answer. Tests use it to
// make the handler finish AND the deadline pass first, so both are ready.
var beforeAnswer = func() {}

func (h *Handler) budget() time.Duration {
	if h.routeBudget > 0 {
		return h.routeBudget
	}
	return defaultRouteBudget
}

// bufferedWriter holds a handler's response until it is known to have
// finished in time. After the budget it is abandoned: later writes go nowhere.
type bufferedWriter struct {
	mu        sync.Mutex
	header    http.Header
	status    int
	body      bytes.Buffer
	abandoned bool
}

func (b *bufferedWriter) Header() http.Header { return b.header }

func (b *bufferedWriter) WriteHeader(code int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.status == 0 {
		b.status = code
	}
}

func (b *bufferedWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.status == 0 {
		b.status = http.StatusOK
	}
	if b.abandoned {
		return len(p), nil
	}
	return b.body.Write(p)
}

// answerInTime runs next with a deadline, answers the caller before the
// server's write timeout (a JSON 503 "signer busy" when next is still busy),
// and logs every call's status and duration so a failure leaves a trace.
// Headers set by outer middleware (CORS) are already on w, so the busy answer
// carries them. Work next started may still finish after the busy answer; the
// routes wrapped here are safe to retry.
func (h *Handler) answerInTime(route string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), h.budget())
		defer cancel()

		buf := &bufferedWriter{header: http.Header{}}
		done := make(chan struct{})
		panicked := false
		go func() {
			defer close(done)
			defer func() {
				if rec := recover(); rec != nil {
					panicked = true
					slog.Error("handler panicked", "route", route, "panic", rec)
				}
			}()
			next(buf, r.WithContext(ctx))
		}()

		beforeAnswer()
		finished := false
		select {
		case <-done:
			// Both can be ready at once. An answer produced after the deadline
			// may describe work that was cancelled (a revoke that deleted
			// nothing), so it is never passed on as success.
			finished = ctx.Err() == nil
		case <-ctx.Done():
		}

		if finished {
			status := buf.status
			if panicked {
				h.errorResponse(w, http.StatusInternalServerError, "internal error")
				status = http.StatusInternalServerError
			} else {
				if status == 0 {
					status = http.StatusOK
				}
				for k, v := range buf.header {
					w.Header()[k] = v
				}
				w.WriteHeader(status)
				_, _ = w.Write(buf.body.Bytes())
			}
			slog.Info("api request", "route", route, "method", r.Method, "status", status,
				"duration_ms", time.Since(start).Milliseconds())
		} else {
			buf.mu.Lock()
			buf.abandoned = true
			buf.mu.Unlock()
			clientGone := r.Context().Err() != nil
			w.Header().Set("Retry-After", "5")
			h.errorResponseCode(w, http.StatusServiceUnavailable, "signer_busy", "the signer is busy; try again in a few seconds")
			slog.Warn("api request answered busy", "route", route, "method", r.Method, "status", http.StatusServiceUnavailable,
				"duration_ms", time.Since(start).Milliseconds(), "client_gone", clientGone)
		}
	}
}
