package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
)

const testOrigin = "https://staging.example.net"

func corsWrapped(h http.Handler) http.Handler {
	cfg := &config.Config{Auth: config.AuthConfig{AllowedOrigins: []string{testOrigin}}}
	return CORSMiddleware(cfg)(h)
}

// A handler still busy at the budget is answered with a JSON 503 that carries
// the CORS headers, long before the server's write timeout would cut it off
// (which a browser reports as a CORS failure with no status).
func TestAnswerInTime_SlowHandlerGetsJSON503WithCORS(t *testing.T) {
	h, _ := testHandler(t)
	h.routeBudget = 50 * time.Millisecond
	release := make(chan struct{})
	defer close(release)
	slow := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		h.jsonResponse(w, http.StatusOK, map[string]string{"late": "yes"})
	}
	srv := corsWrapped(h.answerInTime("nostrconnect", slow))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/nostrconnect", nil)
	req.Header.Set("Origin", testOrigin)
	rr := httptest.NewRecorder()
	start := time.Now()
	srv.ServeHTTP(rr, req)

	if took := time.Since(start); took > time.Second {
		t.Fatalf("answered after %v, want about the 50ms budget", took)
	}
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rr.Code)
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != testOrigin {
		t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, testOrigin)
	}
	var body map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body["code"] != "signer_busy" {
		t.Fatalf("body %q, want JSON with code signer_busy", rr.Body.String())
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After on the busy answer")
	}
}

func TestAnswerInTime_FastHandlerPassesThrough(t *testing.T) {
	h, _ := testHandler(t)
	fast := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "1")
		h.jsonResponse(w, http.StatusCreated, map[string]string{"ok": "yes"})
	}
	rr := httptest.NewRecorder()
	h.answerInTime("nostrconnect", fast)(rr, httptest.NewRequest(http.MethodPost, "/api/v1/nostrconnect", nil))
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Test") != "1" || !strings.Contains(rr.Body.String(), `"ok":"yes"`) {
		t.Fatalf("got %d %v %q", rr.Code, rr.Header(), rr.Body.String())
	}
}

// Every call leaves a line with its status and duration, so a failure is visible.
func TestAnswerInTime_LogsStatusAndDuration(t *testing.T) {
	h, _ := testHandler(t)
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	h.answerInTime("nostrconnect", func(w http.ResponseWriter, r *http.Request) {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
	})(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/nostrconnect", nil))

	line := logs.String()
	for _, want := range []string{`"route":"nostrconnect"`, `"status":401`, `"duration_ms":`} {
		if !strings.Contains(line, want) {
			t.Fatalf("log %q lacks %s", line, want)
		}
	}
}

func TestAnswerInTime_PanicIsA500NotACrash(t *testing.T) {
	h, _ := testHandler(t)
	rr := httptest.NewRecorder()
	h.answerInTime("nostrconnect", func(http.ResponseWriter, *http.Request) { panic("boom") })(rr, httptest.NewRequest(http.MethodPost, "/", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", rr.Code)
	}
}

// A handler that answers only after its deadline has passed (it saw the
// cancellation) must never have that answer passed on as success: it may say
// "revoked" when nothing was deleted. Both outcomes are ready at once here, so
// this repeats to catch the race.
func TestAnswerInTime_AnswerAfterDeadlineIsBusy(t *testing.T) {
	h, _ := testHandler(t)
	h.routeBudget = 5 * time.Millisecond
	finished := make(chan struct{}, 1)
	late := func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		h.jsonResponse(w, http.StatusOK, map[string]string{"revoked": "yes"})
		finished <- struct{}{}
	}
	prev := beforeAnswer
	beforeAnswer = func() { <-finished; time.Sleep(time.Millisecond) } // handler done, deadline passed
	defer func() { beforeAnswer = prev }()
	for i := 0; i < 50; i++ {
		rr := httptest.NewRecorder()
		h.answerInTime("nostrconnect/revoke", late)(rr, httptest.NewRequest(http.MethodPost, "/", nil))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("run %d: status %d after the deadline, want 503", i, rr.Code)
		}
	}
}
