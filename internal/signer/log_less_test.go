package signer

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/audit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/logsafe"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// The proof for the rule "log less", on the signing side: one request from the
// relay to the answer, one refused, every line at every level.
func TestLogs_HoldNothingAboutARequest(t *testing.T) {
	logs := &lockedLog{}
	prev := slog.Default()
	slog.SetDefault(logsafe.New(logs, slog.LevelDebug))
	t.Cleanup(func() { slog.SetDefault(prev) })

	store := storage.NewMemoryStorage()
	s := New(&config.Config{}, store, relay.NewClient(nil), nil, nil, nil, audit.NewMemoryLogger(100))
	sk, clientSK := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	client, _ := nostr.GetPublicKey(clientSK)
	s.keys[pk] = sk
	if err := store.CreateKey(t.Context(), &storage.Key{ID: "k1", Name: "k", Pubkey: pk, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPermission(t.Context(), &storage.Permission{KeyID: pk, UserPubkey: client, Methods: []string{"sign_event"}, AllowedKinds: []int{1, 30023}, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	conv, err := nip44.GenerateConversationKey(pk, clientSK)
	if err != nil {
		t.Fatal(err)
	}
	const (
		content = "nobody may read this sentence"
		page    = "her-secret-page"
		reqID   = "request-id-chosen-by-the-app"
	)
	var ids []string
	for _, kind := range []int{1, 30023, 7} {
		inner, _ := json.Marshal(map[string]any{"kind": kind, "content": content, "created_at": time.Now().Unix(), "tags": [][]string{{"d", page}}})
		req, _ := json.Marshal(map[string]any{"id": reqID, "method": "sign_event", "params": []string{string(inner)}})
		enc, err := nip44.Encrypt(string(req), conv)
		if err != nil {
			t.Fatal(err)
		}
		ev := &nostr.Event{Kind: KindNIP46Request, CreatedAt: nostr.Now(), Content: enc, Tags: nostr.Tags{{"p", pk}}}
		if err := ev.Sign(clientSK); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, ev.ID)
		s.handleEventWithRelay(ev, "wss://relay.example/inbox/alice?auth=abc")
	}
	// Requests are worked on in the background.
	for end := time.Now().Add(10 * time.Second); strings.Count(logs.String(), `"msg":"audit"`) < 3 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	for end := time.Now().Add(10 * time.Second); s.inFlight.Load() > 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond) // the last lines come after the audit line
	}
	out := logs.String()
	for _, want := range []string{`"outcome":"signed"`, `"outcome":"failed"`, "received NIP-46 request", "wss://relay.example"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s in the log: the step is not covered:\n%s", want, out)
		}
	}
	for what, v := range map[string]string{
		"content": content, "page": page, "request id": reqID, "account key": pk[:9], "client key": client[:9], "secret key": sk[:9],
		"relay path": "inbox", "event id 1": ids[0][:9], "event id 2": ids[1][:9], "event id 3": ids[2][:9],
	} {
		if strings.Contains(out, v) {
			t.Errorf("the %s is in the log:\n%s", what, out)
		}
	}
}

// Sending and reading a private message leaves no line that names the account,
// the app or what was done: not for the encryption, not for the seal, and not
// for a refused one. That two requests came, at some time, is all that stays.
func TestLogs_APrivateMessageNamesNobody(t *testing.T) {
	logs := &lockedLog{}
	prev := slog.Default()
	slog.SetDefault(logsafe.New(logs, slog.LevelDebug))
	t.Cleanup(func() { slog.SetDefault(prev) })

	store := storage.NewMemoryStorage()
	s := New(&config.Config{}, store, relay.NewClient(nil), nil, nil, nil, audit.NewMemoryLogger(100))
	sk, clientSK := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	client, _ := nostr.GetPublicKey(clientSK)
	friend, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	s.keys[pk] = sk
	if err := store.CreateKey(t.Context(), &storage.Key{ID: "k1", Name: "k", Pubkey: pk, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPermission(t.Context(), &storage.Permission{KeyID: pk, UserPubkey: client, CreatedAt: time.Now(),
		Methods: []string{"sign_event", "batch_sign", "nip04_encrypt", "nip44_encrypt", "nip44_decrypt"}, AllowedKinds: []int{4, 13}}); err != nil {
		t.Fatal(err)
	}
	conv, err := nip44.GenerateConversationKey(pk, clientSK)
	if err != nil {
		t.Fatal(err)
	}
	event := func(kind int) string {
		b, _ := json.Marshal(map[string]any{"kind": kind, "content": "sealed", "created_at": time.Now().Unix(), "tags": [][]string{}})
		return string(b)
	}
	// The first request of a key opens its relay connection, which has a line with
	// the key; here as in production that is done before.
	s.keyRelayManager.GetClient(t.Context(), pk, sk, nil)
	before := len(logs.String())
	// The log is the whole process's: a request of another test may end in it.
	const completed = `"msg":"request completed","request_id":"own"`
	calls := []NIP46Request{
		{Method: "nip44_encrypt", Params: []string{friend, "hello"}},
		{Method: "nip04_encrypt", Params: []string{friend, "hello"}},
		{Method: "nip44_decrypt", Params: []string{friend, "not a message"}},
		{Method: "sign_event", Params: []string{event(13)}},
		{Method: "sign_event", Params: []string{event(4)}},
		{Method: "sign_event", Params: []string{event(1059)}}, // refused by the grant
		{Method: "batch_sign", Params: []string{event(13), event(4)}},
		{Method: "nip04_decrypt", Params: []string{friend, "x"}}, // refused: not in the grant
	}
	for _, c := range calls {
		c.ID = "own"
		req, _ := json.Marshal(c)
		enc, err := nip44.Encrypt(string(req), conv)
		if err != nil {
			t.Fatal(err)
		}
		ev := &nostr.Event{Kind: KindNIP46Request, CreatedAt: nostr.Now(), Content: enc, Tags: nostr.Tags{{"p", pk}}}
		if err := ev.Sign(clientSK); err != nil {
			t.Fatal(err)
		}
		s.handleEventWithRelay(ev, "")
	}
	for end := time.Now().Add(10 * time.Second); strings.Count(logs.String(), completed) < len(calls) && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	out := logs.String()[before:]
	if n := strings.Count(out, completed); n != len(calls) {
		t.Fatalf("%d of %d requests completed:\n%s", n, len(calls), out)
	}
	if n, _ := s.auditLogger.Query(t.Context(), &audit.Filter{Types: []audit.EventType{audit.EventSignCompleted}}); len(n) < 4 {
		t.Errorf("signatures recorded = %d, want at least the 4 seals and old messages", len(n))
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, client[:8]) && !strings.Contains(l, `"msg":"method not allowed"`) {
			t.Errorf("the app is in a line: %s", l)
		}
	}
	for what, v := range map[string]string{"account": pk[:8], "friend": friend[:8], "an encryption": "nip44_", "an old encryption": "nip04_", "the audit line": `"msg":"audit"`, "the signing method": "sign_event"} {
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, v) {
				t.Errorf("%s is in a line: %s", what, l)
			}
		}
	}
}
