// Package testrelay is a small in-process Nostr relay for tests. Like
// cloistr-relay it stores no ephemeral events: a request reaches only the
// subscriptions open at that moment.
package testrelay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

type Relay struct {
	srv *httptest.Server

	// Set before use.
	SubDelay time.Duration  // time until a REQ takes effect
	Stored   []*nostr.Event // replayed to every REQ before its EOSE

	mu       sync.Mutex
	holdEOSE bool
	held     []func()
	subs     map[*sub]struct{}
	conns    map[*conn]struct{}
	down     bool
	refuse   string
	refuseEv string
	events   int
	dials    int
}

type sub struct {
	id      string
	filters nostr.Filters
	conn    *conn
}

type conn struct {
	ws *websocket.Conn
}

func (c *conn) send(env nostr.Envelope) {
	b, err := env.MarshalJSON()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.ws.Write(ctx, websocket.MessageText, b)
}

func New(t testing.TB) *Relay {
	r := &Relay{subs: make(map[*sub]struct{}), conns: make(map[*conn]struct{})}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *Relay) URL() string { return "ws" + strings.TrimPrefix(r.srv.URL, "http") }

// Down cuts every connection and refuses new ones until it is called with false.
func (r *Relay) Down(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = down
	if down {
		for c := range r.conns {
			_ = c.ws.CloseNow()
		}
	}
}

// Refuse ends every subscription with a CLOSED that gives the reason, and answers
// new ones the same way, until it is called with "". Connections stay open.
func (r *Relay) Refuse(reason string) {
	r.mu.Lock()
	r.refuse = reason
	var ended []*sub
	if reason != "" {
		for s := range r.subs {
			ended = append(ended, s)
			delete(r.subs, s)
		}
	}
	r.mu.Unlock()
	for _, s := range ended {
		s.conn.send(&nostr.ClosedEnvelope{SubscriptionID: s.id, Reason: reason})
	}
}

// RefuseEvents answers every event with an OK false that gives the reason, until it
// is called with "".
func (r *Relay) RefuseEvents(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refuseEv = reason
}

// Events is how many events were sent to the relay.
func (r *Relay) Events() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.events
}

// Conns is how many connections are open.
func (r *Relay) Conns() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// Dials is how many connections were asked for.
func (r *Relay) Dials() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dials
}

// Subs is how many subscriptions are open.
func (r *Relay) Subs() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.subs)
}

// HoldEOSE makes the relay leave subscriptions unconfirmed until released.
func (r *Relay) HoldEOSE(hold bool) {
	r.mu.Lock()
	r.holdEOSE = hold
	held := r.held
	if !hold {
		r.held = nil
	}
	r.mu.Unlock()
	if !hold {
		for _, f := range held {
			f()
		}
	}
}

func (r *Relay) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.dials++
	down := r.down
	r.mu.Unlock()
	if down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	ws, err := websocket.Accept(w, req, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	c := &conn{ws: ws}
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.conns, c)
		for s := range r.subs {
			if s.conn == c {
				delete(r.subs, s)
			}
		}
	}()
	for {
		_, msg, err := ws.Read(req.Context())
		if err != nil {
			return
		}
		switch env := nostr.ParseMessage(string(msg)).(type) {
		case *nostr.ReqEnvelope:
			s := &sub{id: env.SubscriptionID, filters: env.Filters, conn: c}
			go r.open(s)
		case *nostr.CloseEnvelope:
			r.mu.Lock()
			for s := range r.subs {
				if s.conn == c && s.id == string(*env) {
					delete(r.subs, s)
				}
			}
			r.mu.Unlock()
		case *nostr.EventEnvelope:
			ev := env.Event
			r.mu.Lock()
			r.events++
			reason := r.refuseEv
			r.mu.Unlock()
			if reason != "" {
				c.send(&nostr.OKEnvelope{EventID: ev.ID, OK: false, Reason: reason})
				continue
			}
			c.send(&nostr.OKEnvelope{EventID: ev.ID, OK: true})
			r.Broadcast(&ev)
		}
	}
}

func (r *Relay) open(s *sub) {
	time.Sleep(r.SubDelay)
	r.mu.Lock()
	refuse := r.refuse
	r.mu.Unlock()
	if refuse != "" {
		s.conn.send(&nostr.ClosedEnvelope{SubscriptionID: s.id, Reason: refuse})
		return
	}
	for _, ev := range r.Stored {
		s.conn.send(&nostr.EventEnvelope{SubscriptionID: &s.id, Event: *ev})
	}
	eose := func() { e := nostr.EOSEEnvelope(s.id); s.conn.send(&e) }
	r.mu.Lock()
	r.subs[s] = struct{}{}
	hold := r.holdEOSE
	if hold {
		r.held = append(r.held, eose)
	}
	r.mu.Unlock()
	if !hold {
		eose()
	}
}

// Broadcast hands ev to every open subscription it matches.
func (r *Relay) Broadcast(ev *nostr.Event) {
	r.mu.Lock()
	var to []*sub
	for s := range r.subs {
		if s.filters.Match(ev) {
			to = append(to, s)
		}
	}
	r.mu.Unlock()
	for _, s := range to {
		s.conn.send(&nostr.EventEnvelope{SubscriptionID: &s.id, Event: *ev})
	}
}
