package signer

import (
	"context"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// NIP-46 clients (Space, Mail) send "disconnect" when the person signs out.
// It is a courtesy that changes nothing here, so it is answered "ack" under any
// grant, never "method not allowed" or "unknown method".
func TestDisconnect_IsAckUnderAnyGrant(t *testing.T) {
	s := approvalSigner(t, false, false)
	for name, methods := range map[string][]string{
		"scoped grant": {"sign_event"},
		"full grant":   {"*"},
	} {
		perm := &storage.Permission{KeyID: approvalKeyPubkey, UserPubkey: approvalClientPubkey, Methods: methods}
		if !s.isMethodAllowed(perm, "disconnect") {
			t.Errorf("%s: disconnect refused as not allowed", name)
		}
		got, err := s.handleRequest(context.Background(), approvalKeyPubkey, "", approvalClientPubkey,
			&NIP46Request{ID: "d1", Method: "disconnect"}, perm)
		if err != nil || got != "ack" {
			t.Errorf("%s: disconnect = %q, %v; want ack", name, got, err)
		}
	}
}

// Allowing disconnect must not widen anything else.
func TestDisconnect_DoesNotWidenAGrant(t *testing.T) {
	s := approvalSigner(t, false, false)
	perm := &storage.Permission{KeyID: approvalKeyPubkey, UserPubkey: approvalClientPubkey, Methods: []string{"sign_event"}}
	for _, m := range []string{"nip44_decrypt", "get_public_key", "batch_sign", "disconnectx"} {
		if s.isMethodAllowed(perm, m) {
			t.Errorf("%s allowed under a sign_event-only grant", m)
		}
	}
}
