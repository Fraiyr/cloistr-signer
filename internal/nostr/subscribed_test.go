package nostr

import (
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

func subscribeTestKey(t *testing.T, got chan string, urls ...string) <-chan struct{} {
	t.Helper()
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	c := NewKeyRelayManager(urls, nil).GetClient(t.Context(), pk, sk, nil)
	c.WaitReady(t.Context())
	return c.SubscribeWithAuth(t.Context(), nostr.Filters{{Kinds: []int{24133}}},
		func(ev *nostr.Event, _ string) { got <- ev.Content })
}

func isClosed(ch <-chan struct{}, within time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(within):
		return false
	}
}

func signedAt(t *testing.T, content string, age time.Duration) *nostr.Event {
	t.Helper()
	ev := &nostr.Event{Kind: 24133, Content: content, CreatedAt: nostr.Timestamp(time.Now().Add(-age).Unix()), Tags: nostr.Tags{}}
	if err := ev.Sign(nostr.GeneratePrivateKey()); err != nil {
		t.Fatal(err)
	}
	return ev
}

// A key counts as subscribed once the relay confirms, not once the request is sent.
func TestSubscribed_WaitsForTheRelay(t *testing.T) {
	r := testrelay.New(t)
	r.HoldEOSE(true)
	subscribed := subscribeTestKey(t, make(chan string, 8), r.URL())
	if isClosed(subscribed, 300*time.Millisecond) {
		t.Fatal("subscribed before the relay confirmed")
	}
	r.HoldEOSE(false)
	if !isClosed(subscribed, 5*time.Second) {
		t.Fatal("not subscribed after the relay confirmed")
	}
}

// An unreachable relay is no reason to wait, unless it is the only one.
func TestSubscribed_UnreachableRelay(t *testing.T) {
	const dead = "ws://127.0.0.1:1"
	if !isClosed(subscribeTestKey(t, make(chan string, 8), dead, testrelay.New(t).URL()), 5*time.Second) {
		t.Error("one dead relay blocks a key another relay serves")
	}
	if isClosed(subscribeTestKey(t, make(chan string, 8), dead), 300*time.Millisecond) {
		t.Error("subscribed with no relay at all")
	}
}

// Age matters only for what a relay replays: a live request from a client with
// a slow clock is delivered.
func TestSubscribe_StoredRequestAge(t *testing.T) {
	r := testrelay.New(t)
	r.Stored = []*nostr.Event{signedAt(t, "stored-old", 5*time.Minute), signedAt(t, "stored-recent", 20*time.Second)}
	got := make(chan string, 8)
	if !isClosed(subscribeTestKey(t, got, r.URL()), 5*time.Second) {
		t.Fatal("not subscribed")
	}
	r.Broadcast(signedAt(t, "live-slow-clock", 5*time.Minute))
	for _, want := range []string{"stored-recent", "live-slow-clock"} {
		select {
		case c := <-got:
			if c != want {
				t.Fatalf("got %q, want %q", c, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%q never delivered", want)
		}
	}
}
