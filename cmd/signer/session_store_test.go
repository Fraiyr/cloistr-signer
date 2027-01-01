package main

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/sessionstore"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Without its cache the signer waits, and then does not start; it does not go on
// with the database instead.
func TestOpenSessionStore(t *testing.T) {
	mr := miniredis.RunT(t)
	addr := mr.Addr()
	mr.Close()
	if s, err := openSessionStore(storage.NewMemoryStorage(), "redis://"+addr, 50*time.Millisecond); err == nil || s != nil {
		t.Fatalf("started without the cache: %T, %v", s, err)
	}
	time.AfterFunc(100*time.Millisecond, func() { _ = mr.StartAddr(addr) })
	s, err := openSessionStore(storage.NewMemoryStorage(), "redis://"+addr, 10*time.Second)
	if err != nil {
		t.Fatalf("gave up although the cache came back: %v", err)
	}
	if _, ok := s.(*sessionstore.Store); !ok {
		t.Errorf("sessions are kept in %T", s)
	}
}
