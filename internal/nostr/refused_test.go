package nostr

import (
	"testing"
	"time"

	nostr "github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

// A refusal for good ends the matter, "duplicate" means the relay has the event, and
// any other refusal is tried again. Both clients, one case per word.
func TestPublish_ARefusalForGoodIsNotRetried(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	clients := map[string]func(t *testing.T, r *testrelay.Relay) error{
		"shared client": func(t *testing.T, r *testrelay.Relay) error {
			return sharedClient(t, r).PublishWithAdaptivePow(t.Context(), signedAt(t, "x", 0), "")
		},
		"key client": func(t *testing.T, r *testrelay.Relay) error {
			c := NewKeyRelayManager([]string{r.URL()}, nil).GetClient(t.Context(), pk, sk, nil)
			return c.PublishToRelay(t.Context(), r.URL(), signedAt(t, "x", 0))
		},
	}
	for name, publish := range clients {
		for _, tt := range []struct {
			reason       string
			retried, err bool
		}{
			{"blocked: not you", false, true},
			{"invalid: bad event", false, true},
			{"duplicate: have it", false, false},
			{"rate-limited: slow down", true, false},
			{"error: try later", true, false},
			{"no prefix", true, false},
		} {
			t.Run(name+"/"+tt.reason, func(t *testing.T) {
				t.Parallel()
				r := testrelay.New(t)
				r.RefuseEvents(tt.reason)
				done := make(chan error, 1)
				go func() { done <- publish(t, r) }()
				within(t, 5*time.Second, "the first try", func() bool { return r.Events() >= 1 })
				if tt.retried {
					r.RefuseEvents("") // the next try succeeds
				}
				select {
				case err := <-done:
					if (err != nil) != tt.err {
						t.Errorf("error %v, want one: %v", err, tt.err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("still trying")
				}
				want := 1
				if tt.retried {
					want = 2
				}
				if n := r.Events(); n != want {
					t.Errorf("sent %d times, want %d", n, want)
				}
			})
		}
	}
}
