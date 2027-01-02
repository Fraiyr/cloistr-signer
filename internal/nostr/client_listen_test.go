package nostr

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	nostr "github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
	dto "github.com/prometheus/client_model/go"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/metrics"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

var requests = nostr.Filters{{Kinds: []int{24133}}}

// sharedClient is connected to r; its listeners end with the test.
func sharedClient(t *testing.T, r *testrelay.Relay) *Client {
	t.Helper()
	c := NewClient([]string{r.URL()})
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Disconnect)
	return c
}

func listener(ctx context.Context, c *Client) chan string {
	got := make(chan string, 10)
	go c.SubscribeWithRelayInfoReconnect(ctx, requests, func(ev *nostr.Event, _ string) { got <- ev.Content })
	return got
}

func hears(t *testing.T, got chan string, who, want string) {
	t.Helper()
	select {
	case s := <-got:
		if s != want {
			t.Errorf("%s heard %q, want %q", who, s, want)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("%s did not hear %q", who, want)
	}
}

// After a relay restart every listener is back, not only the first, and they
// share one connection.
func TestClient_AllListenersComeBack(t *testing.T) {
	r := testrelay.New(t)
	c := sharedClient(t, r)
	first, second := listener(t.Context(), c), listener(t.Context(), c)
	admin := make(chan string, 10)
	go c.SubscribeWithReconnect(t.Context(), requests, func(ev *nostr.Event) { admin <- ev.Content })
	within(t, 5*time.Second, "three subscriptions", func() bool { return r.Subs() == 3 })

	r.Down(true)
	within(t, 5*time.Second, "all gone", func() bool { return r.Subs() == 0 })
	r.Down(false)
	within(t, 15*time.Second, "three subscriptions again", func() bool { return r.Subs() == 3 })
	if n := r.Conns(); n != 1 {
		t.Errorf("%d connections are open, want one", n)
	}
	r.Broadcast(signedAt(t, "after the restart", 0))
	hears(t, first, "the first", "after the restart")
	hears(t, second, "the second", "after the restart")
	hears(t, admin, "the admin listener", "after the restart")
}

// A listener that ends, as when its key is removed, takes nothing from the others.
func TestClient_AnEndedListenerLeavesTheOthers(t *testing.T) {
	r := testrelay.New(t)
	c := sharedClient(t, r)
	ctx, removeKey := context.WithCancel(t.Context())
	listener(ctx, c)
	within(t, 5*time.Second, "the first subscription", func() bool { return r.Subs() == 1 })
	second := listener(t.Context(), c)
	within(t, 5*time.Second, "both subscriptions", func() bool { return r.Subs() == 2 })

	removeKey()
	within(t, 5*time.Second, "one subscription", func() bool { return r.Subs() == 1 })
	if len(c.GetConnectedRelays()) != 1 {
		t.Error("the shared connection was given up")
	}
	r.Down(true)
	within(t, 5*time.Second, "none", func() bool { return r.Subs() == 0 })
	r.Down(false)
	within(t, 15*time.Second, "the other one again", func() bool { return r.Subs() == 1 })
	r.Broadcast(signedAt(t, "still here", 0))
	hears(t, second, "the other", "still here")
}

// A relay that ends subscriptions but not connections is asked again over the
// same connection.
func TestClient_ARefusalOpensNoFurtherConnection(t *testing.T) {
	defer func(d time.Duration) { listenRetryFirst = d }(listenRetryFirst)
	listenRetryFirst = 20 * time.Millisecond
	r := testrelay.New(t)
	c := NewClient([]string{r.URL()})
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepTrying(ctx, r.URL(), func() error { return c.listenOnce(ctx, r.URL(), requests, func(*nostr.Event, string) {}) })
	}()
	defer func() { stop(); <-done; c.Disconnect() }()
	within(t, 5*time.Second, "the subscription", func() bool { return r.Subs() == 1 })

	r.Refuse("error: shutting down idle subscription")
	time.Sleep(time.Second) // several tries
	r.Refuse("")
	within(t, 10*time.Second, "listening again", func() bool { return r.Subs() == 1 })
	if d, n := r.Dials(), r.Conns(); d != 1 || n != 1 {
		t.Errorf("%d connections were opened and %d are open, want the first one only", d, n)
	}
}

// After Disconnect nothing dials again.
func TestClient_DisconnectIsFinal(t *testing.T) {
	r := testrelay.New(t)
	c := sharedClient(t, r)
	listener(t.Context(), c)
	within(t, 5*time.Second, "the subscription", func() bool { return r.Subs() == 1 })
	c.Disconnect()
	time.Sleep(2500 * time.Millisecond)
	if d, n := r.Dials(), r.Conns(); d != 1 || n != 0 {
		t.Errorf("%d connections were opened and %d are open, want 1 and 0", d, n)
	}
}

// Direct messages are listened for again too, over the connection the others use,
// and one that comes twice is taken once.
func TestClient_DirectMessagesComeBack(t *testing.T) {
	r := testrelay.New(t)
	c := sharedClient(t, r)
	listener(t.Context(), c)
	us, them := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	usPK, _ := nostr.GetPublicKey(us)
	got := make(chan string, 10)
	go func() { _ = c.SubscribeDMs(t.Context(), us, func(_ string, m *DMMessage) { got <- m.Type }) }()
	within(t, 5*time.Second, "two subscriptions", func() bool { return r.Subs() == 2 })

	send := func(kind string) *nostr.Event {
		shared, err := nip04.ComputeSharedSecret(usPK, them)
		if err != nil {
			t.Fatal(err)
		}
		content, err := nip04.Encrypt(`{"type":"`+kind+`"}`, shared)
		if err != nil {
			t.Fatal(err)
		}
		ev := &nostr.Event{Kind: 4, Content: content, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", usPK}}}
		if err := ev.Sign(them); err != nil {
			t.Fatal(err)
		}
		r.Broadcast(ev)
		return ev
	}
	first := send("one")
	hears(t, got, "the DM listener", "one")

	r.Down(true)
	within(t, 5*time.Second, "none", func() bool { return r.Subs() == 0 })
	r.Down(false)
	within(t, 15*time.Second, "two subscriptions again", func() bool { return r.Subs() == 2 })
	if n := r.Conns(); n != 1 {
		t.Errorf("%d connections are open, want one", n)
	}
	r.Broadcast(first)
	time.Sleep(200 * time.Millisecond) // the order of two events is not kept
	send("two")
	hears(t, got, "the DM listener", "two")
}

func TestRecentIDs(t *testing.T) {
	var r recentIDs
	for i := range 3 * recentIDsKept {
		if !r.first(strconv.Itoa(i)) {
			t.Fatalf("%d is new", i)
		}
	}
	if r.first(strconv.Itoa(2*recentIDsKept + 1)) {
		t.Error("a recent ID was forgotten")
	}
	if n := len(r.now) + len(r.old); n > 2*recentIDsKept {
		t.Errorf("%d IDs are kept", n)
	}
}

// While the relay is away nothing says "connected", and the client is back by
// itself, also when nobody listens.
func TestClient_SaysWhatIsConnected(t *testing.T) {
	r := testrelay.New(t)
	c := NewClient([]string{r.URL()})
	if c.Reached() {
		t.Error("reached before the first connection")
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Disconnect)
	shown := func(n int) func() bool {
		return func() bool {
			var m dto.Metric
			_ = metrics.ActiveRelayConnections.Write(&m)
			return len(c.GetConnectedRelays()) == n && m.GetGauge().GetValue() == float64(n)
		}
	}
	within(t, time.Second, "one connection", shown(1))
	within(t, time.Second, "the relay has it too", func() bool { return r.Conns() == 1 }) // or the cut misses it
	r.Down(true)
	within(t, 2*time.Second, "no connection", shown(0))
	if !c.Reached() {
		t.Error("forgot that the relay was reached")
	}
	r.Down(false)
	within(t, 10*time.Second, "one connection again", shown(1))
	if err := c.Publish(t.Context(), signedAt(t, "x", 0)); err != nil || r.Events() != 1 {
		t.Errorf("publishing after the outage: %v, %d events", err, r.Events())
	}
}

// A relay that takes the connection and then says nothing holds up its own
// listeners only.
func TestClient_ASilentRelayHoldsUpNobodyElse(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	r := testrelay.New(t)
	c := NewClient([]string{"ws://" + silent.Addr().String(), r.URL()})
	t.Cleanup(c.Disconnect)
	listener(t.Context(), c)
	took := within(t, 20*time.Second, "listening on the other", func() bool { return r.Subs() == 1 })
	for range 2 {
		r.Down(true)
		within(t, 2*time.Second, "the cut", func() bool { return r.Subs() == 0 })
		r.Down(false)
		took = max(took, within(t, 20*time.Second, "listening again", func() bool { return r.Subs() == 1 }))
	}
	if took > 5*time.Second {
		t.Errorf("it took up to %v", took)
	}
}
