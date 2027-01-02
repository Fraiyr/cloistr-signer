package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/signer"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

// A pod waits for its first relay. A relay that goes away later does not take it
// out: every pod would go at once, and sign-in with it.
func TestHandleReady_ARelayOutageKeepsThePod(t *testing.T) {
	h, store := testHandler(t)
	r := testrelay.New(t)
	c := relay.NewClient([]string{r.URL()})
	t.Cleanup(c.Disconnect)
	h.signer = signer.New(h.config, store, c, h.encryptor, nil, nil, nil)
	waitsForRelay := func() bool {
		rr := httptest.NewRecorder()
		h.handleReady(rr, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
		return strings.Contains(rr.Body.String(), "no relay connections")
	}

	if !waitsForRelay() {
		t.Error("ready without ever having reached a relay")
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if waitsForRelay() {
		t.Error("still waiting for a relay that is connected")
	}
	for end := time.Now().Add(2 * time.Second); r.Conns() == 0; time.Sleep(time.Millisecond) { // or the cut misses it
		if time.Now().After(end) {
			t.Fatal("the relay does not have the connection")
		}
	}
	r.Down(true)
	for end := time.Now().Add(2 * time.Second); len(c.GetConnectedRelays()) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the cut was not noticed")
		}
	}
	if waitsForRelay() {
		t.Error("the pod is taken out while the relay is away")
	}
}
