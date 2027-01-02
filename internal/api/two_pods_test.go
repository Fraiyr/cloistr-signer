package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/seal"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// whereKeys is the registry two replicas share; podKeys is one replica's end of it.
type whereKeys struct {
	mu sync.Mutex
	at map[string]string
}

type podKeys struct {
	*whereKeys
	self string
}

func (p podKeys) Lookup(_ context.Context, pk string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	addr, ok := p.at[pk]
	return addr, ok && addr != p.self
}

func (p podKeys) Publish(_ context.Context, pks ...string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pk := range pks {
		p.at[pk] = p.self
	}
	return nil
}

func (p podKeys) Forget(_ context.Context, pk string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.at, pk)
	return nil
}

type slowSealer struct {
	seal.Sealer
	sealing chan struct{}
	release chan struct{}
	once    *sync.Once
}

func (s slowSealer) Seal(ctx context.Context, plain []byte, b seal.Binding) ([]byte, error) {
	s.once.Do(func() { close(s.sealing) })
	<-s.release
	return s.Sealer.Seal(ctx, plain, b)
}

// A person signs in at one pod and the next question goes to the other: it says
// "live" while the first is still opening the key, and while it is still sealing it.
func TestSessionState_TheOtherPodKnowsAtOnce(t *testing.T) {
	f := newStayFixture(t)
	where := &whereKeys{at: map[string]string{}}
	sealer := slowSealer{f.keyfileSealer(t), make(chan struct{}), make(chan struct{}), new(sync.Once)}
	a, b := f.replica(t, sealer), f.replica(t, f.keyfileSealer(t))
	for h, self := range map[*Handler]string{a: "10.0.0.1:1", b: "10.0.0.2:1"} {
		if err := h.SetForwarding(testForwardSecret, podKeys{where, self}); err != nil {
			t.Fatal(err)
		}
	}
	rr := httptest.NewRecorder()
	a.handleUserLogin(rr, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		`{"username":"`+exportUsername+`","password":"`+exportPassword+`","stay_signed_in":"until_signout"}`)))
	token := rr.Result().Cookies()[0].Value
	code, body := sessionState(t, b, token) // no wait: A has only just answered
	wantState(t, code, body, sessionStateLive)
	select {
	case <-sealer.sealing:
	case <-time.After(5 * time.Second):
		t.Fatal("setup: nothing was sealed")
	}
	if _, ok := (podKeys{where, "10.0.0.2:1"}).Lookup(t.Context(), f.key.Pubkey); !ok {
		t.Error("the other pod is told only after the sealing")
	}
	close(sealer.release)
	a.keyLoads.wait(t.Context(), exportUserID, 5*time.Second)
}

// Nobody holds the key. A passkey sign-in opens none, and a password sign-in of a
// minute ago is done opening: the answer does not wait.
func TestSessionState_ALockedKeyIsSaidAtOnce(t *testing.T) {
	for name, change := range map[string]func(*storage.UserSession, *Handler){
		"passkey, just now": func(s *storage.UserSession, _ *Handler) { s.OpensKey = false },
		"password, a minute ago": func(_ *storage.UserSession, b *Handler) {
			b.stayNow = func() time.Time { return time.Now().Add(time.Minute) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStayFixture(t)
			resp, _ := f.loginWith(t, f.h, "", false)
			b := f.replica(t, f.keyfileSealer(t))
			if err := b.SetForwarding(testForwardSecret, podKeys{&whereKeys{at: map[string]string{}}, "b"}); err != nil {
				t.Fatal(err)
			}
			sess, err := f.store.GetUserSession(t.Context(), claimsOf(t, f.h, resp.Token).SessionID)
			if err != nil {
				t.Fatal(err)
			}
			change(sess, b)
			if err := f.store.CreateUserSession(t.Context(), sess); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			code, body := sessionState(t, b, resp.Token)
			wantState(t, code, body, sessionStateKeyLocked)
			if took := time.Since(start); took > time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

// The other pod does not answer the first time: a second try, and no ten seconds.
func TestEvict_ALostAnswerIsAskedForAgain(t *testing.T) {
	f := newStayFixture(t)
	var asked atomic.Int32
	gone := make(chan struct{})
	pod := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1) == 1 {
			select {
			case <-r.Context().Done():
			case <-gone:
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer pod.Close()
	defer close(gone)
	if err := f.h.SetForwarding(testForwardSecret, &staticLocator{addr: strings.TrimPrefix(pod.URL, "http://")}); err != nil {
		t.Fatal(err)
	}
	f.h.forward.allowAnyAddr = true
	start := time.Now()
	f.h.forward.evictAt(t.Context(), strings.TrimPrefix(pod.URL, "http://"), []string{f.key.Pubkey})
	if n := asked.Load(); n != 2 {
		t.Errorf("asked %d times, want 2", n)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("took %v", took)
	}
}
