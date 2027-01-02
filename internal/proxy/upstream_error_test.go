package proxy

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

// What an upstream signer answers reaches the client whole and a log line not.
func TestSendRequest_UpstreamWordsAreForTheClient(t *testing.T) {
	r := testrelay.New(t)
	upstream, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	us := nostr.GeneratePrivateKey()
	usPK, _ := nostr.GetPublicKey(us)
	conn, err := NewClient(&config.Config{}).GetConnection(t.Context(), "bunker://"+upstream+"?relay="+r.URL(), us, usPK)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Close)

	const words = "alice has not approved this"
	failed := make(chan error, 1)
	go func() {
		_, err := conn.SendRequest(t.Context(), "sign_event", []string{"{}"})
		failed <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		conn.pendingMu.RLock()
		for id, p := range conn.pending {
			select {
			case p.respChan <- &NIP46Response{ID: id, Error: words}:
			default:
			}
		}
		conn.pendingMu.RUnlock()
		select {
		case err := <-failed:
			err = fmt.Errorf("upstream request failed: %w", err)
			if s := err.Error(); strings.Contains(s, "alice") {
				t.Errorf("a log line would say %q", s)
			}
			if got, want := ClientText(err), "upstream request failed: upstream error: "+words; got != want {
				t.Errorf("the client gets %q, want %q", got, want)
			}
			return
		default:
		}
	}
	t.Fatal("no answer")
}

func TestClientText_OtherErrors(t *testing.T) {
	if got := ClientText(errors.New("method not allowed")); got != "method not allowed" {
		t.Errorf("got %q", got)
	}
}
