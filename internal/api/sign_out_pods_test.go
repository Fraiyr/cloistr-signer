package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// podRegistry stands in for the Dragonfly registry: which replicas there are,
// and who signed out. A key's location is never known, as when another replica
// has overwritten the record.
type podRegistry struct {
	peers []string
	outs  map[string]int64
}

func (*podRegistry) Lookup(context.Context, string) (string, bool) { return "", false }
func (p *podRegistry) Peers(context.Context) ([]string, error)     { return p.peers, nil }
func (p *podRegistry) RecordSignOut(_ context.Context, id string) error {
	p.outs[id] = time.Now().UnixNano()
	return nil
}
func (p *podRegistry) SignOuts(context.Context) (map[string]int64, error) { return p.outs, nil }

// twoPods: both hold the user's keys, as after a start. The request comes to b.
func twoPods(t *testing.T) (a, b *Handler, store storage.Storage, regA, regB *podRegistry, keys []string) {
	t.Helper()
	a, mem := testHandler(t)
	b, _ = testHandler(t)
	b.storage = mem
	outs := map[string]int64{}
	regA, regB = &podRegistry{outs: outs}, &podRegistry{outs: outs}
	if err := a.SetForwarding(testForwardSecret, regA); err != nil {
		t.Fatal(err)
	}
	if err := b.SetForwarding(testForwardSecret, regB); err != nil {
		t.Fatal(err)
	}
	b.forward.allowAnyAddr = true
	srv := httptest.NewServer(a.ForwardHandler())
	t.Cleanup(srv.Close)
	regB.peers = []string{strings.TrimPrefix(srv.URL, "http://")}

	vaultKey := addVaultKey(t, mem, "u")
	other := addVaultKey(t, mem, "someone-else")
	pass := strings.Repeat("ab", 32)
	if err := mem.CreateKey(t.Context(), &storage.Key{ID: pass, Name: "pass", Pubkey: pass, OwnerID: "u", EncryptedNsec: "pbk:x", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	keys = []string{vaultKey, pass}
	for _, h := range []*Handler{a, b} {
		for _, pk := range append(keys, other) {
			h.signer.RegisterKey(pk, strings.Repeat("11", 32))
		}
	}
	t.Cleanup(func() {
		if !a.signer.IsKeyLoaded(other) || !b.signer.IsKeyLoaded(other) {
			t.Error("another user's key was unloaded")
		}
	})
	return a, b, mem, regA, regB, keys
}

func signOutOn(t *testing.T, h *Handler, handler http.HandlerFunc, method string) {
	t.Helper()
	token, _, err := sessionJWT(h, "u", "u")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
}

// Signing out on one replica unloads the keys on both.
func TestSignOut_BothPods(t *testing.T) {
	for name, route := range map[string]func(*Handler) (http.HandlerFunc, string){
		"logout":               func(h *Handler) (http.HandlerFunc, string) { return h.handleUserLogout, http.MethodPost },
		"delete sessions":      func(h *Handler) (http.HandlerFunc, string) { return h.handleUserSessions, http.MethodDelete },
		"last session, logout": func(h *Handler) (http.HandlerFunc, string) { return h.handleSessionLogout, http.MethodPost },
	} {
		t.Run(name, func(t *testing.T) {
			a, b, _, _, _, keys := twoPods(t)
			handler, method := route(b)
			signOutOn(t, b, handler, method)
			for _, pk := range keys {
				if b.signer.IsKeyLoaded(pk) {
					t.Errorf("the replica that answered still holds %s", pk[:8])
				}
				if a.signer.IsKeyLoaded(pk) {
					t.Errorf("the other replica still holds %s", pk[:8])
				}
			}
		})
	}
}

// A replica the message did not reach finds out from the record, unless the user
// is signed in again. A user who merely has no session is left alone.
func TestSignOutSweep(t *testing.T) {
	a, b, _, _, regB, keys := twoPods(t)
	regB.peers = nil // the message goes nowhere
	done := map[string]int64{}
	a.sweepSignOuts(t.Context(), done)
	if !a.signer.IsKeyLoaded(keys[0]) {
		t.Fatal("unloaded although nobody signed out")
	}
	signOutOn(t, b, b.handleUserLogout, http.MethodPost)
	if !a.signer.IsKeyLoaded(keys[0]) {
		t.Fatal("setup: the message was not lost")
	}
	a.sweepSignOuts(t.Context(), done)
	if a.signer.IsKeyLoaded(keys[0]) {
		t.Error("still loaded after the sweep")
	}

	// Signed in again: the old sign-out must not unload the key again, and a new
	// one, answered elsewhere while the user is back, neither.
	if _, _, err := sessionJWT(a, "u", "u"); err != nil {
		t.Fatal(err)
	}
	a.signer.RegisterKey(keys[0], strings.Repeat("11", 32))
	a.sweepSignOuts(t.Context(), done)
	regB.outs["u"]++
	a.sweepSignOuts(t.Context(), done)
	if !a.signer.IsKeyLoaded(keys[0]) {
		t.Error("the key of a user who signed in again was unloaded")
	}
}
