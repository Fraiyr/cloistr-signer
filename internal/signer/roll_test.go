package signer

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/claim"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/testrelay"
)

// A rolling update: a new replica starts, restores its keys slowly, and the old
// one stops some time after the new one reports ready. A client that keeps
// asking gets every request answered, each exactly once.
func TestRoll_NoRequestUnanswered(t *testing.T) {
	r := testrelay.New(t)
	r.SubDelay = 300 * time.Millisecond // a subscription takes time to open
	mr := miniredis.RunT(t)

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	clientSK := nostr.GeneratePrivateKey()
	clientPK, _ := nostr.GetPublicKey(clientSK)
	store := storage.NewMemoryStorage()
	// A user-held key: Start cannot open it, the restore after it does.
	if err := store.CreateKey(t.Context(), &storage.Key{ID: pk, Name: "k", Pubkey: pk, EncryptedNsec: "vault:v1:x", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPermission(t.Context(), &storage.Permission{KeyID: pk, UserPubkey: clientPK, Methods: []string{"*"}, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	// Like main: Start, then the key restore, which only then says it is done.
	start := func(restore time.Duration) *Signer {
		s := New(&config.Config{Relays: []string{r.URL()}}, store, relay.NewClient([]string{r.URL()}), nil, nil, nil, nil)
		c, err := claim.New("redis://"+mr.Addr(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		s.SetClaimer(c)
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		go func() {
			time.Sleep(restore)
			s.RegisterKey(pk, sk)
			s.MarkStartupLoadDone()
		}()
		return s
	}
	waitReady := func(s *Signer) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !s.IsReady(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("never ready")
			}
		}
	}

	// The client: sends a request every 50 ms and counts the answers to each.
	conn, err := nostr.RelayConnect(t.Context(), r.URL())
	if err != nil {
		t.Fatal(err)
	}
	sub, err := conn.Subscribe(t.Context(), nostr.Filters{{Kinds: []int{KindNIP46Response}, Tags: nostr.TagMap{"p": {clientPK}}}})
	if err != nil {
		t.Fatal(err)
	}
	<-sub.EndOfStoredEvents
	key, err := nip44.GenerateConversationKey(pk, clientSK)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	answers := map[string]int{}
	go func() {
		for ev := range sub.Events {
			plain, err := nip44.Decrypt(ev.Content, key)
			if err != nil {
				continue
			}
			var resp NIP46Response
			if json.Unmarshal([]byte(plain), &resp) == nil && resp.Result == "pong" {
				mu.Lock()
				answers[resp.ID]++
				mu.Unlock()
			}
		}
	}()
	stop, sent := make(chan struct{}), make(chan int)
	send := func() {
		n := 0
		for {
			select {
			case <-stop:
				sent <- n
				return
			case <-time.After(50 * time.Millisecond):
			}
			content, _ := nip44.Encrypt(fmt.Sprintf(`{"id":"%d","method":"ping","params":[]}`, n), key)
			ev := nostr.Event{Kind: KindNIP46Request, Content: content, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", pk}}}
			_ = ev.Sign(clientSK)
			if err := conn.Publish(context.Background(), ev); err != nil {
				t.Errorf("publish %d: %v", n, err)
			}
			n++
		}
	}

	old := start(0)
	waitReady(old)
	go send()
	time.Sleep(300 * time.Millisecond)
	next := start(700 * time.Millisecond)
	t.Cleanup(next.Stop)
	waitReady(next)
	// The drain in main (15 s, after a 5 s preStop). The relay may have handed a
	// request to the old replica alone, just before the new one's subscription
	// opened; it is still on its way when the new one reports ready.
	time.Sleep(3 * time.Second)
	old.Stop()
	time.Sleep(700 * time.Millisecond)
	close(stop)
	total := <-sent

	missing := func() (ids []string) {
		mu.Lock()
		defer mu.Unlock()
		for i := range total {
			if answers[strconv.Itoa(i)] == 0 {
				ids = append(ids, strconv.Itoa(i))
			}
		}
		return ids
	}
	for end := time.Now().Add(12 * time.Second); len(missing()) > 0 && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	if m := missing(); len(m) > 0 {
		t.Errorf("%d of %d requests never answered: %v", len(m), total, m)
	}
	mu.Lock()
	defer mu.Unlock()
	for id, n := range answers {
		if n > 1 {
			t.Errorf("request %s answered %d times", id, n)
		}
	}
}

// A request past its own NIP-40 expiration is not answered; without one, or
// with one still ahead, it is, even from a client whose clock runs slow.
func TestHandleEvent_Expiration(t *testing.T) {
	exp := func(d time.Duration) nostr.Tags {
		return nostr.Tags{{"expiration", strconv.FormatInt(time.Now().Add(d).Unix(), 10)}}
	}
	for name, c := range map[string]struct {
		extra nostr.Tags
		want  bool
	}{
		"expired":           {exp(-time.Minute), false},
		"expires later":     {exp(time.Minute), true},
		"no tag, old clock": {nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _, pk := newKeyedSigner(t)
			ev := &nostr.Event{Kind: KindNIP46Request, Content: "x", CreatedAt: nostr.Timestamp(time.Now().Add(-5 * time.Minute).Unix()),
				Tags: append(nostr.Tags{{"p", pk}}, c.extra...)}
			if err := ev.Sign(nostr.GeneratePrivateKey()); err != nil {
				t.Fatal(err)
			}
			s.handleEventWithRelay(ev, "")
			// seenEvents records exactly the events that got past the checks.
			if _, taken := s.seenEvents[ev.ID]; taken != c.want {
				t.Errorf("taken in = %v, want %v", taken, c.want)
			}
		})
	}
}
