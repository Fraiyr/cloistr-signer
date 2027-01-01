package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

const (
	acct   = "041a7196234085aaa0b6c0ffee00000000000000000000000000000000000001"
	client = "4ae29c0ba74316541d7c0ffee000000000000000000000000000000000000002"
)

// The sign.completed log line says when what was signed, and with what outcome,
// and holds only the first characters of both keys: no event id, no d tag.
func TestSignLine_CarriesAccountabilityFields(t *testing.T) {
	buf := captureSlog(t)
	e := NewSignEvent(EventSignCompleted, client, acct, "sign_event", 1, true, "")
	e.Details["event_id"] = "eeee"
	e.Details["d_tag"] = "my-page"
	if err := NewMemoryLogger(10).Log(context.Background(), e); err != nil {
		t.Fatal(err)
	}

	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("log line not JSON: %v: %s", err, buf.String())
	}
	want := map[string]any{
		"type": "sign.completed", "account_pubkey": acct[:8], "client_pubkey": client[:8],
		"method": "sign_event", "event_kind": float64(1), "outcome": "signed",
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v, want %v", k, line[k], v)
		}
	}
	for _, never := range []string{acct, client, "eeee", "my-page"} {
		if strings.Contains(buf.String(), never) {
			t.Errorf("%q is in the line: %s", never, buf.String())
		}
	}
	for _, k := range []string{"pod", "at"} {
		if s, _ := line[k].(string); s == "" {
			t.Errorf("%s missing", k)
		}
	}
}

func TestSignLine_FailureCarriesReason(t *testing.T) {
	buf := captureSlog(t)
	e := NewSignEvent(EventSignFailed, client, acct, "sign_event", 7, false, "kind 7 not allowed")
	_ = NewMemoryLogger(10).Log(context.Background(), e)

	var line map[string]any
	_ = json.Unmarshal(buf.Bytes(), &line)
	if line["outcome"] != "failed" || line["reason"] != "kind 7 not allowed" {
		t.Fatalf("outcome/reason = %v/%v, want failed/\"kind 4 not allowed\"", line["outcome"], line["reason"])
	}
}

// Non-sign events keep the short form.
func TestNonSignLine_Unchanged(t *testing.T) {
	buf := captureSlog(t)
	_ = NewMemoryLogger(10).Log(context.Background(), NewUserEvent("user.login", "u1", "alice", "login", true, "", ""))
	if strings.Contains(buf.String(), "account_pubkey") || strings.Contains(buf.String(), "alice") {
		t.Fatalf("user event got sign fields or the username: %s", buf.String())
	}
}

// The key.exported line names the format (and key id) so the durable log
// shows what kind of export happened, never the key itself.
func TestKeyExportedLine_ShowsFormat(t *testing.T) {
	buf := captureSlog(t)
	e := &Event{Type: EventKeyExported, Actor: "u1", Target: acct, Success: true,
		Details: map[string]interface{}{"format": "ncryptsec", "key_id": "k1"}}
	_ = NewMemoryLogger(10).Log(context.Background(), e)
	var line map[string]any
	_ = json.Unmarshal(buf.Bytes(), &line)
	if line["format"] != "ncryptsec" || line["key_id"] != "k1" {
		t.Fatalf("format/key_id = %v/%v, want ncryptsec/k1: %s", line["format"], line["key_id"], buf.String())
	}
}

// The kinds of a private message: no line, signed or refused, but a record.
func TestSignLine_NoneForPrivateMessages(t *testing.T) {
	buf := captureSlog(t)
	l := NewMemoryLogger(100)
	for _, k := range []int{4, 13, 14, 15, 1059, 1060} {
		_ = l.Log(context.Background(), NewSignEvent(EventSignCompleted, client, acct, "sign_event", k, true, ""))
		_ = l.Log(context.Background(), NewSignEvent(EventSignFailed, client, acct, "batch_sign", k, false, "no"))
	}
	for _, m := range []string{"nip44_encrypt", "nip04_decrypt", "cloistr_ecdh_tag"} {
		_ = l.Log(context.Background(), NewSignEvent(EventSignCompleted, client, acct, m, 0, true, ""))
	}
	if buf.Len() != 0 {
		t.Errorf("logged: %s", buf.String())
	}
	_ = l.Log(context.Background(), NewSignEvent(EventSignFailed, client, acct, "batch_sign", 1, false, "kind 13 not allowed at index 2"))
	if s := buf.String(); s == "" || strings.Contains(s, "13 not allowed") {
		t.Errorf("refused batch: %s", s)
	}
	if got, _ := l.Query(context.Background(), &Filter{}); len(got) != 16 {
		t.Errorf("records = %d, want 16", len(got))
	}
}
