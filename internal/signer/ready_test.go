package signer

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func newReadySigner(cfg *config.Config) *Signer {
	s := New(cfg, storage.NewMemoryStorage(), relay.NewClient(nil), nil, nil, nil, nil)
	s.startedAt = time.Now()
	return s
}

// Ready needs both: restores finished, and every key confirmed by a relay.
func TestIsReady_NeedsLoadAndSubscriptions(t *testing.T) {
	s := newReadySigner(&config.Config{})
	if s.IsReady() {
		t.Error("ready before the key restore finished")
	}
	s.subscriptionPending("a")
	s.MarkStartupLoadDone()
	if s.IsReady() {
		t.Error("ready with a key not subscribed")
	}
	s.subscriptionSettled("a")
	if !s.IsReady() {
		t.Error("not ready with everything restored and subscribed")
	}
	// A later sign-in opens a subscription; that must not take the pod out.
	s.subscriptionPending("b")
	if !s.IsReady() {
		t.Error("a later sign-in undid readiness")
	}
}

// One key that never subscribes, or a restore that hangs, holds the replica
// back only until the deadline, with one WARN.
func TestIsReady_Deadline(t *testing.T) {
	for name, loadDone := range map[string]bool{"key never subscribes": true, "restore hangs": false} {
		t.Run(name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			s := newReadySigner(&config.Config{ReadyDeadlineSeconds: 60})
			s.subscriptionPending("a")
			if loadDone {
				s.MarkStartupLoadDone()
			}
			if s.IsReady() {
				t.Fatal("ready before the deadline")
			}
			s.startedAt = time.Now().Add(-61 * time.Second)
			for range 5 {
				if !s.IsReady() {
					t.Fatal("not ready after the deadline")
				}
			}
			if n := strings.Count(logs.String(), "readiness deadline reached"); n != 1 {
				t.Errorf("%d warnings, want 1\n%s", n, logs)
			}
			if !strings.Contains(logs.String(), "keys_not_subscribed=1") {
				t.Errorf("warning does not say how many keys are missing:\n%s", logs)
			}
		})
	}
}
