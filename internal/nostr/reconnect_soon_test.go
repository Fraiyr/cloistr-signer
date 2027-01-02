package nostr

import (
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

func within(t *testing.T, d time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > d {
			t.Fatalf("not within %v: %s", d, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// A relay that restarts is listened to again within seconds, also when it goes
// twice, and also beside a relay that is down for good.
func TestReconnect_SoonAfterADrop(t *testing.T) {
	r := testrelay.New(t)
	got := make(chan string, 8)
	subscribeTestKey(t, got, r.URL(), "ws://127.0.0.1:1")
	within(t, 5*time.Second, "first subscription", func() bool { return r.Subs() == 1 })
	for range 2 {
		r.Down(true)
		within(t, time.Second, "the cut", func() bool { return r.Subs() == 0 })
		r.Down(false)
		took := within(t, 8*time.Second, "listening again", func() bool { return r.Subs() == 1 })
		t.Logf("listening again after %v", took)
	}
	r.Broadcast(signedAt(t, "after", 0))
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Error("a request after the restarts was not heard")
	}
}

// A reply sent while the relay is away opens a connection; the key must still
// listen afterwards.
func TestReconnect_AReplyInTheGapDoesNotDeafenTheKey(t *testing.T) {
	r := testrelay.New(t)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	c := NewKeyRelayManager([]string{r.URL()}, nil).GetClient(t.Context(), pk, sk, nil)
	c.WaitReady(t.Context())
	got := make(chan string, 8)
	c.SubscribeWithAuth(t.Context(), nostr.Filters{{Kinds: []int{24133}}}, func(ev *nostr.Event, _ string) { got <- ev.Content })
	within(t, 5*time.Second, "first subscription", func() bool { return r.Subs() == 1 })
	r.Down(true)
	within(t, time.Second, "the cut", func() bool { return r.Subs() == 0 && len(c.GetConnectedRelays()) == 0 })
	r.Down(false)
	if err := c.PublishToRelay(t.Context(), r.URL(), signedAt(t, "reply", 0)); err != nil {
		t.Fatal(err)
	}
	within(t, 8*time.Second, "listening again", func() bool { return r.Subs() == 1 })
	r.Broadcast(signedAt(t, "request", 0))
	late := time.After(2 * time.Second)
	for {
		select {
		case s := <-got:
			if s == "request" {
				return
			}
			// The key may be back in time to hear the reply too.
		case <-late:
			t.Fatal("the key does not hear the request")
		}
	}
}

// A relay that ends subscriptions but not connections is not left with one more
// open connection at every try.
func TestReconnect_ClosesTheConnectionItGivesUp(t *testing.T) {
	r := testrelay.New(t)
	subscribeTestKey(t, make(chan string, 1), r.URL())
	within(t, 5*time.Second, "first subscription", func() bool { return r.Subs() == 1 })
	before := r.Dials()
	r.Refuse("error: shutting down idle subscription")
	within(t, 15*time.Second, "two more tries", func() bool { return r.Dials() >= before+2 })
	within(t, 2*time.Second, "at most one open connection", func() bool { return r.Conns() <= 1 })
	r.Refuse("")
	within(t, 20*time.Second, "listening again", func() bool { return r.Subs() == 1 })
	if n := r.Conns(); n != 1 {
		t.Errorf("%d connections are open, want the one in use", n)
	}
}

// A reply that is on its way over a connection given up at that moment is sent
// again over a new one.
func TestReconnect_AReplyOutlivesTheGivenUpConnection(t *testing.T) {
	r := testrelay.New(t)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	c := NewKeyRelayManager([]string{r.URL()}, nil).GetClient(t.Context(), pk, sk, nil)
	c.WaitReady(t.Context())
	c.mu.RLock()
	relay := c.relays[r.URL()]
	c.mu.RUnlock()
	_ = relay.Close()
	start := time.Now()
	if err := c.PublishToRelay(t.Context(), r.URL(), signedAt(t, "reply", 0)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("took %v, so it waited instead of dialling", d)
	}
}

// A relay that stays away is asked ever more rarely.
func TestReconnect_BacksOff(t *testing.T) {
	// Not put back: the loop may still read it when the test ends.
	reconnectSteps = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond}
	r := testrelay.New(t)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	c := NewKeyRelayManager([]string{r.URL()}, nil).GetClient(t.Context(), pk, sk, nil)
	c.WaitReady(t.Context())
	c.SubscribeWithAuth(t.Context(), nostr.Filters{{Kinds: []int{24133}}}, func(*nostr.Event, string) {})
	within(t, 5*time.Second, "first subscription", func() bool { return r.Subs() == 1 })
	before := r.Dials()
	r.Down(true)
	time.Sleep(time.Second)
	if n := r.Dials() - before; n < 2 || n > 4 {
		t.Errorf("%d tries in a second, want the three steps and then a rest", n)
	}
}
