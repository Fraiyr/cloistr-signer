package api

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// slowDisk makes each write of a connect wait, as production's database does under
// load.
type slowDisk struct {
	storage.Storage
	wait time.Duration
}

func (s slowDisk) RecordAppConsent(ctx context.Context, user, app, name string) error {
	time.Sleep(s.wait)
	return s.Storage.RecordAppConsent(ctx, user, app, name)
}

func (s slowDisk) SetPermission(ctx context.Context, p *storage.Permission) error {
	time.Sleep(s.wait)
	return s.Storage.SetPermission(ctx, p)
}

// A first connect waits for the disk once, not twice, and a slow one says in the
// log where the time went.
func TestConnect_WaitsForTheDiskOnce(t *testing.T) {
	const wait = 1100 * time.Millisecond
	h, store := testHandler(t)
	key := seedUserAndKey(t, store)
	unlockKey(h, key)
	h.storage = slowDisk{store, wait}
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	start := time.Now()
	if rr := sessionPOST(t, h); rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	if took := time.Since(start); took > wait*3/2 {
		t.Errorf("took %v: the two writes waited one after the other", took)
	}
	if ok, _ := store.HasAppConsent(t.Context(), testUserIDSess, testClientPubkey); !ok {
		t.Error("answered before the consent was stored")
	}

	log.Reset()
	h.storage = slowDisk{store, 2 * wait}
	if rr := sessionPOST(t, h); rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	for _, want := range []string{`"slow connect"`, "outcome=success", "auth_ms=", "key_unlock_ms=", "ack_ms="} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %s:\n%s", want, log.String())
		}
	}
	// At least the time the disk took; more on a busy machine.
	m := regexp.MustCompile(`grant_write_ms=(\d+)`).FindStringSubmatch(log.String())
	if m == nil {
		t.Fatalf("the log does not say grant_write_ms:\n%s", log.String())
	}
	if ms, _ := strconv.Atoi(m[1]); ms < int((2 * wait).Milliseconds()) {
		t.Errorf("grant_write_ms=%d, want at least %d", ms, (2 * wait).Milliseconds())
	}
}
