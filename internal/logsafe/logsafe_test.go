package logsafe

import (
	"bytes"
	"context"
	"errors"
	"log"
	"log/slog"
	"strings"
	"testing"
)

const key = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"

func TestMask(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain text stays", "key not loaded: 3 of 5", "key not loaded: 3 of 5"},
		{"whole key", "key " + key + " gone", "key 3bf0c63f gone"},
		{"half a key", key[:16] + "...", "3bf0c63f"},
		{"nanoseconds stay", "1767300000000000000-12", "1767300000000000000-12"},
		{"uuid stays", "0b6e2d1c-8a52-4a56-9d7e-3a1f5c9b7e42", "0b6e2d1c-8a52-4a56-9d7e-3a1f5c9b7e42"},
		{"time stays", "2027-01-01T20:30:15Z 20:30:15", "2027-01-01T20:30:15Z 20:30:15"},
		{"email", "mail to alice.b@example.com failed", "mail to [email] failed"},
		{"relay", "wss://relay.cloistr.xyz", "wss://relay.cloistr.xyz"},
		{"relay with colon after it", "dial wss://relay.cloistr.xyz: refused", "dial wss://relay.cloistr.xyz: refused"},
		{"url path and query", `Get "https://x.example/u/alice?token=abc": EOF`, `Get "https://x.example/...": EOF`},
		{"url login", "postgres://signer:hunter2@db.example:5432/signer", "postgres://db.example:5432/..."},
		{"key as login of a url", "bunker://" + key + "?relay=wss://r.example&secret=abc", "bunker://3bf0c63f/..."},
		{"bearer", "Authorization: Bearer abcdefghijklmnopqrstuv", "Authorization: Bearer [masked]"},
		{"jwt", "bad eyJhbGciOi.eyJzdWIi.c2ln", "bad [token]"},
		{"vault token", "token hvs.CAESIJabcdefghijklmnopqrstuvwxyz0123 refused", "token [token] refused"},
		{"dsn", "host=db password=hunter2 user=x", "host=db password=[masked] user=x"},
		{"nsec", "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5", "[secret key]"},
		{"npub", "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6", "npub180cvv07t"},
		{"key after an underscore", "user_" + key + "_x", "user_3bf0c63f_x"},
		{"nsec after an underscore", "k_nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5", "k_[secret key]"},
		{"field in a longer name", "client_secret=abc db_password=x", "client_secret=[masked] db_password=[masked]"},
		{"address after an underscore", "ip_203.0.113.77", "ip_203.0.113.0/24"},
		{"public IPv4", "dial tcp 203.0.113.77:443", "dial tcp 203.0.113.0/24:443"},
		{"private IPv4", "dial tcp 10.42.3.9:8200", "dial tcp 10.42.3.9:8200"},
		{"public IPv6", "from 2001:db8:1:2:3:4:5:6", "from 2001:db8:1::/48"},
		{"long text", strings.Repeat("x ", 400), strings.Repeat("x ", 150) + "..."},
	} {
		if got := Mask(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// Every way a value can reach a line goes through the mask.
func TestHandler_EveryWayIn(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, slog.LevelDebug)
	l.Info("a "+key, "pubkey", key, "username", "alice-name", "d_tag", "my-page", "request_id", "client-chosen-id")
	l.With("pubkey", key, "name", "alice-name").Warn("b", "error", errors.New("no "+key))
	l.WithGroup("g").Debug("c", slog.Group("h", "pubkey", key, "email", "alice-name@example.com"), "list", []string{key})
	l.Error("d", "any", struct{ K []string }{[]string{key}})
	out := buf.String()
	if strings.Count(out, "\n") != 4 {
		t.Fatalf("lines missing:\n%s", out)
	}
	for _, never := range []string{key, key[:9], "alice-name", "my-page", "client-chosen-id"} {
		if strings.Contains(out, never) {
			t.Errorf("%q is in the log:\n%s", never, out)
		}
	}
	if n := strings.Count(out, key[:8]); n != 7 {
		t.Errorf("the short key appears %d times, want 7:\n%s", n, out)
	}
}

// What libraries print by themselves is masked as well.
func TestInstall_LibrariesToo(t *testing.T) {
	var buf bytes.Buffer
	prev, out, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(out)
		log.SetFlags(flags)
	})
	Install(&buf, slog.LevelInfo)
	log.Printf("NOTICE from wss://r.example/inbox: '%s is not welcome'", key)
	log.Printf("http: panic serving 203.0.113.77:5555: %s", key)
	redisLog{slog.Default()}.Printf(context.Background(), "dial %s", "203.0.113.77:6379")
	s := buf.String()
	if strings.Count(s, "\n") != 3 || strings.Contains(s, key) || strings.Contains(s, "203.0.113.77") {
		t.Errorf("want three masked lines:\n%s", s)
	}
}

func TestLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"": slog.LevelInfo, "debug": slog.LevelDebug, "WARN": slog.LevelWarn, "loud": slog.LevelInfo} {
		t.Setenv("LOG_LEVEL", in)
		if got := Level(); got != want {
			t.Errorf("LOG_LEVEL=%q: %v, want %v", in, got, want)
		}
	}
}
