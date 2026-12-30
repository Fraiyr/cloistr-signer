package signer

import (
	"bytes"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func newReadySigner(t *testing.T, cfg *config.Config) *Signer {
	t.Helper()
	if cfg == nil {
		cfg = &config.Config{}
	}
	return New(cfg, storage.NewMemoryStorage(), relay.NewClient(nil), nil, nil, nil, nil)
}

// Before the startup load pass finishes, the signer is never ready.
func TestIsReady_NotReadyBeforeLoadDone(t *testing.T) {
	s := newReadySigner(t, nil)
	if s.IsReady() {
		t.Error("IsReady() = true before startupLoadDone, want false")
	}
}

// Once load is done but a key's subscription hasn't opened yet, not ready;
// once every expected key has opened, ready.
func TestIsReady_ReadyOnceAllSubscriptionsOpen(t *testing.T) {
	s := newReadySigner(t, nil)
	s.startedAt = time.Now()
	s.startupLoadDone.Store(true)
	s.expectedSubs.Store("pk-a", struct{}{})
	s.expectedSubs.Store("pk-b", struct{}{})
	s.openedSubs.Store("pk-a", struct{}{})

	if s.IsReady() {
		t.Error("IsReady() = true with one key not yet subscribed, want false")
	}

	s.openedSubs.Store("pk-b", struct{}{})
	if !s.IsReady() {
		t.Error("IsReady() = false once all expected keys have subscribed, want true")
	}
}

// After the deadline elapses, the signer reports ready even with a key that
// never subscribed, and logs exactly one WARN naming the count -- even when
// IsReady is polled many times afterward.
func TestIsReady_DeadlineFallback_WarnsExactlyOnce(t *testing.T) {
	logs := &bytes.Buffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	s := newReadySigner(t, &config.Config{ReadyDeadlineSeconds: 1})
	s.startupLoadDone.Store(true)
	s.startedAt = time.Now().Add(-2 * time.Second) // already past the 1s deadline
	s.expectedSubs.Store("pk-a", struct{}{})
	s.expectedSubs.Store("pk-b", struct{}{})
	s.openedSubs.Store("pk-a", struct{}{}) // pk-b never subscribes

	for i := 0; i < 5; i++ {
		if !s.IsReady() {
			t.Fatalf("IsReady() call %d = false after the deadline, want true", i)
		}
	}

	warnCount := strings.Count(logs.String(), "readiness deadline reached")
	if warnCount != 1 {
		t.Errorf("WARN logged %d times across %d polls, want exactly 1\nlogs:\n%s", warnCount, 5, logs.String())
	}
	if !strings.Contains(logs.String(), "not_subscribed="+strconv.Itoa(1)) {
		t.Errorf("WARN did not name the not-subscribed count:\n%s", logs.String())
	}
}
