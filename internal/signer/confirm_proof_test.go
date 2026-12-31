package signer

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// No signing path signs a confirmation, whatever the grant allows and whatever
// kind of key it is.
func TestConfirmProofIsNeverSigned(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	event := func(kind int, tags ...nostr.Tag) string {
		b, err := json.Marshal(nostr.Event{Kind: kind, CreatedAt: nostr.Now(), Tags: tags})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	challenge := nostr.Tag{"challenge", "c"}
	plain := event(27235, challenge)
	marked := event(27235, challenge, nostr.Tag{ConfirmTag, ConfirmRecovery})
	const twice = `{"kind":27235,"created_at":1,"content":"","tags":[["cloistr\u002dconfirm","recover-account"]],"tags":[]}`

	newSigner := func(t *testing.T) (*Signer, *storage.MemoryStorage) {
		store := storage.NewMemoryStorage()
		s := New(&config.Config{}, store, relay.NewClient(nil), nil, nil, nil, nil)
		s.RegisterKey(pk, sk)
		return s, store
	}
	ask := func(s *Signer, method string, params ...string) error {
		_, err := s.handleRequest(t.Context(), pk, sk, "app", &NIP46Request{ID: "1", Method: method, Params: params},
			&storage.Permission{Methods: []string{"*"}})
		return err
	}

	t.Run("a local key", func(t *testing.T) {
		s, _ := newSigner(t)
		for _, e := range []string{marked, event(1, nostr.Tag{ConfirmTag, "another-action"}), event(1, nostr.Tag{ConfirmTag})} {
			if err := ask(s, "sign_event", e); !errors.Is(err, errConfirmProof) {
				t.Errorf("sign_event %s: %v", e, err)
			}
		}
		if err := ask(s, "batch_sign", plain, marked); !errors.Is(err, errConfirmProof) {
			t.Errorf("batch_sign: %v", err)
		}
		// An app's own sign-in uses this kind too, and may carry a challenge.
		for _, method := range []string{"sign_event", "batch_sign"} {
			if err := ask(s, method, plain); err != nil {
				t.Errorf("%s without the mark: %v", method, err)
			}
		}
	})
	t.Run("a threshold key", func(t *testing.T) {
		s, store := newSigner(t)
		if err := store.CreateKey(t.Context(), &storage.Key{ID: "k", Name: "k", Pubkey: pk, KeyType: storage.KeyTypeFrostUser}); err != nil {
			t.Fatal(err)
		}
		if err := ask(s, "sign_event", marked); !errors.Is(err, errConfirmProof) {
			t.Errorf("sign_event: %v", err)
		}
	})
	t.Run("a proxy key", func(t *testing.T) {
		s, _ := newSigner(t)
		s.RegisterProxyKey(pk, sk, "bunker://"+pk+"?relay=ws://127.0.0.1:1")
		for _, p := range []string{marked, twice} {
			if err := ask(s, "sign_event", p); !errors.Is(err, errConfirmProof) {
				t.Errorf("sign_event %s: %v", p, err)
			}
		}
		if err := refuseForwardedConfirmProof([]string{plain}); err != nil {
			t.Errorf("without the mark: %v", err)
		}
	})
}
