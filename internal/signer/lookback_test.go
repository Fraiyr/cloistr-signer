package signer

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/claim"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// countingStore counts calls to GetPermission, which decryptAndDispatch
// reaches only after a successful decrypt -- i.e. only on real dispatch.
type countingStore struct {
	storage.Storage
	count *int64
}

func (c countingStore) GetPermission(ctx context.Context, keyID, userPubkey string) (*storage.Permission, error) {
	atomic.AddInt64(c.count, 1)
	return c.Storage.GetPermission(ctx, keyID, userPubkey)
}

// buildPingEvent makes a signed, NIP-44 encrypted "ping" NIP-46 request
// addressed to pk, authored at the given age, with optional extra tags.
func buildPingEvent(t *testing.T, pk string, age time.Duration, extraTags nostr.Tags) *nostr.Event {
	t.Helper()
	clientSK := nostr.GeneratePrivateKey()
	key, err := nip44.GenerateConversationKey(pk, clientSK)
	if err != nil {
		t.Fatal(err)
	}
	content, err := nip44.Encrypt(`{"id":"1","method":"ping","params":[]}`, key)
	if err != nil {
		t.Fatal(err)
	}
	clientPK, _ := nostr.GetPublicKey(clientSK)
	ev := &nostr.Event{
		PubKey:    clientPK,
		Kind:      KindNIP46Request,
		Content:   content,
		CreatedAt: nostr.Timestamp(time.Now().Add(-age).Unix()),
		Tags:      append(nostr.Tags{{"p", pk}}, extraTags...),
	}
	if err := ev.Sign(clientSK); err != nil {
		t.Fatal(err)
	}
	return ev
}

func newCountedKeyedSigner(t *testing.T) (s *Signer, pk string, count *int64) {
	t.Helper()
	s, store, _, pk := newKeyedSigner(t)
	count = new(int64)
	s.storage = countingStore{Storage: store, count: count}
	return s, pk, count
}

// Request created within the lookback window is answered exactly once.
func TestHandleEvent_WithinLookback_Dispatched(t *testing.T) {
	s, pk, count := newCountedKeyedSigner(t)
	ev := buildPingEvent(t, pk, 60*time.Second, nil)
	s.handleEventWithRelay(ev, "")
	if got := atomic.LoadInt64(count); got != 1 {
		t.Errorf("dispatch count = %d, want 1", got)
	}
}

// Request older than the lookback window is skipped, never dispatched.
func TestHandleEvent_OlderThanLookback_Skipped(t *testing.T) {
	s, pk, count := newCountedKeyedSigner(t)
	ev := buildPingEvent(t, pk, 5*time.Minute, nil)
	s.handleEventWithRelay(ev, "")
	if got := atomic.LoadInt64(count); got != 0 {
		t.Errorf("dispatch count = %d, want 0 (stale request must not be dispatched)", got)
	}
}

// A request with a past NIP-40 expiration tag is skipped regardless of age.
func TestHandleEvent_PastExpiration_Skipped(t *testing.T) {
	s, pk, count := newCountedKeyedSigner(t)
	pastExp := time.Now().Add(-1 * time.Minute).Unix()
	ev := buildPingEvent(t, pk, 10*time.Second, nostr.Tags{{"expiration", strconv.FormatInt(pastExp, 10)}})
	s.handleEventWithRelay(ev, "")
	if got := atomic.LoadInt64(count); got != 0 {
		t.Errorf("dispatch count = %d, want 0 (expired request must not be dispatched)", got)
	}
}

// Two replicas sharing one claim coordinator, both receiving the same
// within-window request, answer it exactly once in total.
func TestHandleEvent_TwoReplicas_OneAnswers(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mr.Close()
	url := "redis://" + mr.Addr()

	claimerA, err := claim.New(url, 60*time.Second)
	if err != nil {
		t.Fatalf("claim.New A: %v", err)
	}
	defer claimerA.Close()
	claimerB, err := claim.New(url, 60*time.Second)
	if err != nil {
		t.Fatalf("claim.New B: %v", err)
	}
	defer claimerB.Close()

	count := new(int64)

	a, storeA, sk, pk := newKeyedSigner(t)
	a.storage = countingStore{Storage: storeA, count: count}
	a.SetClaimer(claimerA)

	b, storeB, _, _ := newKeyedSigner(t)
	b.storage = countingStore{Storage: storeB, count: count}
	b.keysLock.Lock()
	b.keys[pk] = sk
	b.keysLock.Unlock()
	b.SetClaimer(claimerB)

	ev := buildPingEvent(t, pk, 30*time.Second, nil)

	done := make(chan struct{}, 2)
	go func() { a.handleEventWithRelay(ev, ""); done <- struct{}{} }()
	go func() { b.handleEventWithRelay(ev, ""); done <- struct{}{} }()

	timeout := time.After(10 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-timeout:
			t.Fatal("timed out waiting for both replicas to finish handling the event")
		}
	}

	// Coordinate's takeover watcher polls at ~1s; give it a moment to settle
	// in case one replica is still finishing a takeover run.
	time.Sleep(1500 * time.Millisecond)

	if got := atomic.LoadInt64(count); got != 1 {
		t.Errorf("dispatch count across both replicas = %d, want exactly 1", got)
	}
}
