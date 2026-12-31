package signer

import (
	"context"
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

// slowStore holds up the permission check, which comes after the request is
// claimed and before it is answered.
type slowStore struct {
	storage.Storage
	entered, release chan struct{}
}

func (s slowStore) GetPermission(ctx context.Context, keyID, user string) (*storage.Permission, error) {
	close(s.entered)
	<-s.release
	return s.Storage.GetPermission(ctx, keyID, user)
}

// Stop returns only when a request taken before it is answered: the process ends
// right after Stop, and no other replica answers while this one holds the claim.
func TestStop_FinishesWhatItTook(t *testing.T) {
	r := testrelay.New(t)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	clientSK := nostr.GeneratePrivateKey()
	clientPK, _ := nostr.GetPublicKey(clientSK)
	mem := storage.NewMemoryStorage()
	if err := mem.CreateKey(t.Context(), &storage.Key{ID: pk, Name: "k", Pubkey: pk, EncryptedNsec: "vault:v1:x", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := mem.SetPermission(t.Context(), &storage.Permission{KeyID: pk, UserPubkey: clientPK, Methods: []string{"*"}, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	store := slowStore{mem, make(chan struct{}), make(chan struct{})}
	s := New(&config.Config{Relays: []string{r.URL()}}, store, relay.NewClient([]string{r.URL()}), nil, nil, nil, nil)
	mr := miniredis.RunT(t)
	c, err := claim.New("redis://"+mr.Addr(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s.SetClaimer(c)
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.RegisterKey(pk, sk)
	s.MarkStartupLoadDone()
	for end := time.Now().Add(10 * time.Second); !s.IsReady(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never ready")
		}
	}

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
	content, _ := nip44.Encrypt(`{"id":"1","method":"ping","params":[]}`, key)
	ev := nostr.Event{Kind: KindNIP46Request, Content: content, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", pk}}}
	_ = ev.Sign(clientSK)
	if err := conn.Publish(t.Context(), ev); err != nil {
		t.Fatal(err)
	}

	<-store.entered
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Error("Stop returned with a request unanswered")
	case <-time.After(300 * time.Millisecond):
	}
	close(store.release)
	select {
	case <-stopped:
	case <-time.After(stopFinishTimeout + 2*time.Second):
		t.Fatal("Stop did not return")
	}
	// Marked by now, or another replica would answer it a second time.
	if v, _ := mr.Get("nip46:claim:" + ev.ID); v != "done" {
		t.Errorf("claim = %q after Stop, want done", v)
	}
	select {
	case <-sub.Events:
	case <-time.After(5 * time.Second):
		t.Error("the request was taken and never answered")
	}
}
