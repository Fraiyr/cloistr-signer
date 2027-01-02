package reencrypt

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/sessionstore"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func TestCache_MoveAndOpen(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	url := "redis://" + mr.Addr()
	old, new := key(t, "11"), key(t, "22")
	store, err := sessionstore.New(storage.NewMemoryStorage(), url)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, id := range []string{"sealed", "readable", "none"} {
		s := &storage.UserSession{ID: id, UserID: "u", Token: "t", UserAgent: "agent", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		switch id {
		case "sealed":
			if s.VaultToken, err = old.SealBound(storage.SecretWebSession, id, "token"); err != nil {
				t.Fatal(err)
			}
		case "readable":
			s.VaultToken = "token"
		}
		if err := store.CreateUserSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	raw := func(id string) string {
		t.Helper()
		v, err := mr.Get("signer:sess:" + id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// A field of a later build must survive.
	if err := mr.Set("signer:sess:sealed", strings.Replace(raw("sealed"), "{", `{"later":1,`, 1)); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL("signer:sess:sealed", time.Hour)
	lives := map[string]time.Duration{}
	for _, id := range []string{"sealed", "readable", "none"} {
		lives[id] = mr.TTL("signer:sess:" + id)
	}
	check := func(when string, e *crypto.Encryptor, sealed bool) {
		t.Helper()
		if e != nil {
			store.(storage.SecretHolder).SetEncryptor(e)
		}
		for id, want := range map[string]string{"sealed": "token", "readable": "token", "none": ""} {
			s, err := store.GetUserSession(ctx, id)
			if err != nil || s.VaultToken != want || s.UserAgent != "agent" {
				t.Errorf("%s: %s is %+v, %v", when, id, s, err)
			}
			if strings.Contains(raw(id), crypto.BoundPrefix) != (sealed && id == "sealed") {
				t.Errorf("%s: %s is stored as %s", when, id, raw(id))
			}
			if ttl := mr.TTL("signer:sess:" + id); ttl <= 0 || ttl != lives[id] {
				t.Errorf("%s: %s lives %v, had %v", when, id, ttl, lives[id])
			}
		}
		if !strings.Contains(raw("sealed"), `"later":1`) {
			t.Errorf("%s: a field was lost: %s", when, raw("sealed"))
		}
	}
	check("before", old, true)
	if _, err := RunCache(ctx, url, old, new, true); err != nil {
		t.Fatal(err)
	}
	check("dry run", old, true)
	rep, err := RunCache(ctx, url, old, new, false)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Columns[0]; c.Rewritten != 1 || c.Counts[OldKey] != 1 || c.Counts[Other] != 1 || c.Counts[Empty] != 1 {
		t.Errorf("counts: %+v", c)
	}
	check("moved", new, true)
	if _, err := OpenCache(ctx, url, old, false); !errors.Is(err, ErrBlocked) {
		t.Errorf("the wrong key was not stopped: %v", err)
	}
	check("after the wrong key", new, true)
	if _, err := OpenCache(ctx, url, new, false); err != nil {
		t.Fatal(err)
	}
	check("way back", nil, false)
	if _, err := OpenCache(ctx, "redis://:hunter2@bad host", new, true); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a wrong address: %v", err)
	}
}
