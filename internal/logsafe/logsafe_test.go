package logsafe

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"strings"
	"testing"
)

const key = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"

// What the signer adds to the shared handler, and what it relies on.
func TestNew(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, slog.LevelInfo).Info("line", "pubkey", key, "app", "her-app", "cred_name", "her-phone", "d_tag", "my-page",
		"username", "alice-name", "relay_host", "wss://relay.example/inbox/alice?auth=abc", "user_id", "u1")
	s := buf.String()
	for _, never := range []string{key[:9], "her-app", "her-phone", "my-page", "alice"} {
		if strings.Contains(s, never) {
			t.Errorf("%q is in the line: %s", never, s)
		}
	}
	for _, want := range []string{key[:8], "wss://relay.example", `"user_id":"u1"`} {
		if !strings.Contains(s, want) {
			t.Errorf("%q is missing, and a fault cannot be traced: %s", want, s)
		}
	}
}

// What libraries print by themselves is cleaned as well.
func TestInstall_LibrariesToo(t *testing.T) {
	var buf bytes.Buffer
	prev, out, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(out)
		log.SetFlags(flags)
	})
	Install(&buf, "loud")
	log.Printf("NOTICE from wss://r.example/inbox: '%s is not welcome'", key)
	log.Printf("http: panic serving 203.0.113.77:5555: %s", key)
	redisLog{slog.Default()}.Printf(context.Background(), "dial %s", "203.0.113.77:6379")
	s := buf.String()
	if strings.Count(s, "\n") != 4 || strings.Contains(s, key) || strings.Contains(s, "203.0.113.77") || !strings.Contains(s, "LOG_LEVEL") {
		t.Errorf("want a warning about the level and three cleaned lines:\n%s", s)
	}
}
