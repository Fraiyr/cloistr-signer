package nostr

import (
	"slices"
	"sync"
	"testing"
	"time"

	nostr "github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

// A relay that hangs up without an answer may have the event or not: the same one is
// sent again over a new connection, with the sign-in or the work asked for there, and
// never a second one.
func TestPublish_AfterARelayHungUp(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	clients := map[string]func(t *testing.T, r *testrelay.Relay, ev *nostr.Event) error{
		"shared client": func(t *testing.T, r *testrelay.Relay, ev *nostr.Event) error {
			return sharedClient(t, r).PublishWithAdaptivePow(t.Context(), ev, sk)
		},
		"key client": func(t *testing.T, r *testrelay.Relay, ev *nostr.Event) error {
			return NewKeyRelayManager([]string{r.URL()}, nil).GetClient(t.Context(), pk, sk, nil).PublishToRelay(t.Context(), r.URL(), ev)
		},
	}
	mined := func(ev *nostr.Event) bool { return ev.Tags.Find("nonce") != nil }
	for name, publish := range clients {
		for _, tt := range []struct {
			name   string
			relay  func(nth int, ev *nostr.Event) (string, bool)
			events int // different ones
		}{
			{"takes it then", func(nth int, _ *nostr.Event) (string, bool) { return "", nth == 1 }, 1},
			{"wants a sign-in then", func(nth int, _ *nostr.Event) (string, bool) { return "auth-required", nth == 1 }, 1},
			{"hung up on the mined event", func(nth int, ev *nostr.Event) (string, bool) {
				if !mined(ev) {
					return "pow: 4 bits needed", false
				}
				return "", nth == 2 || nth == 3
			}, 2},
		} {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				r := testrelay.New(t)
				r.OnEvent(tt.relay)
				ev := &nostr.Event{Kind: 1, Content: "x", CreatedAt: nostr.Now(), Tags: nostr.Tags{}}
				if err := ev.Sign(sk); err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				if err := publish(t, r, ev); err != nil {
					t.Fatal(err)
				}
				if took := time.Since(start); took > 4*time.Second {
					t.Errorf("took %v", took)
				}
				ids := r.EventIDs()
				different := len(slices.Compact(slices.Sorted(slices.Values(ids))))
				if different != tt.events {
					t.Errorf("%d different events were sent in %d tries, want %d", different, len(ids), tt.events)
				}
			})
		}
	}
}

// While one relay is being retried, the others and the listeners go on.
func TestPublish_RetryingHoldsUpNobody(t *testing.T) {
	r := testrelay.New(t)
	c := sharedClient(t, r)
	r.RefuseEvents("error: later")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.PublishWithAdaptivePow(t.Context(), signedAt(t, "x", 0), "")
	}()
	within(t, 2*time.Second, "the first try", func() bool { return r.Events() >= 1 })
	free := make(chan struct{})
	go func() { c.mu.Lock(); c.mu.Unlock(); close(free) }() //nolint:staticcheck // only whether it is free
	select {
	case <-free:
	case <-time.After(500 * time.Millisecond):
		t.Error("the client is locked while it waits to try again")
	}
	r.RefuseEvents("")
	<-done
}

// A relay that wants more work than it got gets an event with one nonce, not two.
func TestPublish_MoreWorkIsMinedAnew(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	r := testrelay.New(t)
	var mu sync.Mutex
	most := 0
	r.OnEvent(func(nth int, ev *nostr.Event) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, tag := range ev.Tags {
			if tag[0] == "nonce" {
				n++
			}
		}
		most = max(most, n)
		// The third is the second again; only then is more work done.
		if nth <= 3 {
			return []string{"pow: 2 bits needed", "pow: 4 bits needed", "pow: 4 bits needed"}[nth-1], false
		}
		return "", false
	})
	ev := &nostr.Event{Kind: 1, Content: "x", CreatedAt: nostr.Now(), Tags: nostr.Tags{{"t", "a"}}}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	if err := NewKeyRelayManager([]string{r.URL()}, nil).GetClient(t.Context(), pk, sk, nil).PublishToRelay(t.Context(), r.URL(), ev); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if most != 1 {
		t.Errorf("an event had %d nonce tags, want 1", most)
	}
}

// A relay that never answers holds up the event for no other relay.
func TestPublish_ASilentRelayHoldsUpNoOther(t *testing.T) {
	silent, good := testrelay.New(t), testrelay.New(t)
	release := make(chan struct{})
	silent.OnEvent(func(int, *nostr.Event) (string, bool) { <-release; return "", true })
	c := NewClient([]string{silent.URL(), good.URL()})
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Disconnect)
	for _, publish := range []func(*nostr.Event) error{
		func(ev *nostr.Event) error { return c.Publish(t.Context(), ev) },
		func(ev *nostr.Event) error { return c.PublishWithAdaptivePow(t.Context(), ev, "") },
	} {
		before := good.Events()
		go func() { _ = publish(signedAt(t, "x", 0)) }()
		within(t, 2*time.Second, "the event at the other relay", func() bool { return good.Events() == before+1 })
	}
	close(release)
}
