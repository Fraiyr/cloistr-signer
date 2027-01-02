package nostr

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip13"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/safe"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
)

// KeyRelayManager manages per-key relay connections.
// Each signing key gets its own set of relay connections, authenticated as that key.
// This isolates rate limits per key and ensures proper NIP-42 authentication.
type KeyRelayManager struct {
	mu                sync.RWMutex
	clients           map[string]*KeyRelayClient // pubkey -> client
	globalRelays      []string                   // fallback relays if key has none configured
	publicURLMappings map[string]string          // internal URL -> public URL for NIP-42 auth
	dialer            *relayDialer               // paced dials shared by all keys
}

// KeyRelayClient is a relay client dedicated to a specific signing key
type KeyRelayClient struct {
	pubkey            string
	privateKey        string
	relayURLs         []string
	relays            map[string]*nostr.Relay
	publicURLMappings map[string]string // internal URL -> public URL for NIP-42 auth
	dialer            *relayDialer
	mu                sync.RWMutex
	closed            bool          // set by Disconnect; late dials are closed, not stored
	ready             chan struct{} // closed when the initial Connect has finished
	readyOnce         sync.Once
}

// NewKeyRelayManager creates a new manager for per-key relay connections.
// publicURLMappings maps internal relay URLs to public URLs for NIP-42 authentication.
func NewKeyRelayManager(globalRelays []string, publicURLMappings map[string]string) *KeyRelayManager {
	return &KeyRelayManager{
		clients:           make(map[string]*KeyRelayClient),
		globalRelays:      globalRelays,
		publicURLMappings: publicURLMappings,
		dialer:            newRelayDialer(),
	}
}

// GetClient returns a relay client for the given key, creating one if needed.
// relayURLs are the key-specific relays; if empty, global relays are used.
//
// It never waits for a relay handshake: a new client connects in the
// background (paced, see relayDialer) and the manager-wide lock is held only
// to look up or insert the client. Callers that need the initial connections
// wait with WaitReady; a publish dials on demand if its relay is not up yet.
func (m *KeyRelayManager) GetClient(ctx context.Context, pubkey, privateKey string, relayURLs []string) *KeyRelayClient {
	m.mu.RLock()
	client, exists := m.clients[pubkey]
	m.mu.RUnlock()

	if exists {
		return client
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Double-check after acquiring write lock
	if client, exists = m.clients[pubkey]; exists {
		return client
	}

	// Use key-specific relays if configured, otherwise fall back to global relays
	// This respects user intent - if they configure specific relays, use only those
	var urls []string

	if len(relayURLs) > 0 {
		// Key has specific relays configured - use only those
		urlSet := make(map[string]bool)
		for _, url := range relayURLs {
			if !urlSet[url] {
				urlSet[url] = true
				urls = append(urls, url)
			}
		}
		slog.Debug("using key-specific relays", "pubkey", shorten.ID(pubkey), "relays", urls)
	} else {
		// No key-specific relays - use global relays as default
		urls = m.globalRelays
		slog.Debug("using global relays (no key-specific config)", "pubkey", shorten.ID(pubkey), "relays", urls)
	}

	client = &KeyRelayClient{
		pubkey:            pubkey,
		privateKey:        privateKey,
		relayURLs:         urls,
		relays:            make(map[string]*nostr.Relay),
		publicURLMappings: m.publicURLMappings,
		dialer:            m.dialer,
		ready:             make(chan struct{}),
	}
	m.clients[pubkey] = client
	slog.Info("created per-key relay client", "pubkey", shorten.ID(pubkey), "relays", len(urls))

	go client.Connect(ctx)

	return client
}

// RemoveClient disconnects and removes a client for a key
func (m *KeyRelayManager) RemoveClient(pubkey string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if client, exists := m.clients[pubkey]; exists {
		client.Disconnect()
		delete(m.clients, pubkey)
		slog.Info("removed per-key relay client", "pubkey", shorten.ID(pubkey))
	}
}

// Connect establishes connections to all configured relays for this key. The
// dials happen without holding c.mu, so a publish for this key is never stuck
// behind a paced warm-up dial; it dials on demand instead.
func (c *KeyRelayClient) Connect(ctx context.Context) {
	defer c.markReady()
	for _, url := range c.relayURLs {
		c.mu.RLock()
		_, have := c.relays[url]
		c.mu.RUnlock()
		if have {
			continue
		}
		relay, err := c.dialer.dial(ctx, url)
		if err != nil {
			slog.Warn("failed to connect per-key relay", "pubkey", shorten.ID(c.pubkey), "relay_host", url, "error", err)
			continue
		}
		c.storeRelay(url, relay)
		slog.Debug("per-key relay connected", "pubkey", shorten.ID(c.pubkey), "relay_host", url)
		// Don't proactively auth - will auth reactively when publish fails with auth-required
	}
}

// storeRelay records a freshly dialed connection and returns the one to use.
// If another dial for the same URL won the race, or the client was
// disconnected meanwhile, the new connection is closed.
func (c *KeyRelayClient) storeRelay(url string, relay *nostr.Relay) *nostr.Relay {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		relay.Close()
		return nil
	}
	if existing, ok := c.relays[url]; ok && existing != relay {
		relay.Close()
		return existing
	}
	c.relays[url] = relay
	return relay
}

func (c *KeyRelayClient) markReady() {
	if c.ready == nil {
		return
	}
	c.readyOnce.Do(func() { close(c.ready) })
}

// WaitReady blocks until the client's initial Connect has finished (each
// relay connected or given up on) or ctx is done.
func (c *KeyRelayClient) WaitReady(ctx context.Context) {
	if c.ready == nil {
		return
	}
	select {
	case <-c.ready:
	case <-ctx.Done():
	}
}

// Disconnect closes all relay connections for this key
func (c *KeyRelayClient) Disconnect() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.closed = true
	for url, relay := range c.relays {
		relay.Close()
		slog.Debug("per-key relay disconnected", "pubkey", shorten.ID(c.pubkey), "relay_host", url)
	}
	c.relays = make(map[string]*nostr.Relay)
}

// getPublicURL returns the public URL for a relay URL.
// This maps internal K8s service URLs to public URLs for NIP-42 authentication.
func (c *KeyRelayClient) getPublicURL(internalURL string) string {
	if c.publicURLMappings != nil {
		if public, ok := c.publicURLMappings[internalURL]; ok {
			return public
		}
	}
	return internalURL
}

// authenticateRelay performs NIP-42 authentication with this key.
// Uses the public URL mapping for the relay tag in the AUTH event.
func (c *KeyRelayClient) authenticateRelay(ctx context.Context, relay *nostr.Relay) error {
	if c.privateKey == "" {
		return nil
	}

	// Get the public URL for this relay (for AUTH event relay tag)
	publicURL := c.getPublicURL(relay.URL)

	// Short timeout - if relay doesn't respond to AUTH quickly, continue without it.
	// Derived from the caller's context so a cancelled login or Disconnect
	// stops waiting at once instead of running out the full timeout.
	authCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	return relayaddr.Refused(relay.Auth(authCtx, func(event *nostr.Event) error {
		event.PubKey = c.pubkey
		// Replace the relay tag with the public URL
		// go-nostr sets this to relay.URL (internal), but we need the public URL
		for i, tag := range event.Tags {
			if len(tag) >= 2 && tag[0] == "relay" {
				event.Tags[i] = nostr.Tag{"relay", publicURL}
				break
			}
		}
		return event.Sign(c.privateKey)
	}))
}

// PublishToRelay publishes an event to a specific relay with rate-limit retry
func (c *KeyRelayClient) PublishToRelay(ctx context.Context, relayURL string, event *nostr.Event) error {
	c.mu.RLock()
	relay, exists := c.relays[relayURL]
	c.mu.RUnlock()

	// A publish delivers a response: its dials go ahead of warm-up dials.
	ctx = WithUrgentDial(ctx)

	if !exists {
		// Try to connect to this relay on-demand
		dialed, err := c.dialer.dial(ctx, relayURL)
		if err != nil {
			return err
		}
		if relay = c.storeRelay(relayURL, dialed); relay == nil {
			return fmt.Errorf("relay client for %s... was closed", shorten.To(c.pubkey, 16))
		}
		// Don't proactively auth - publishWithRetry handles auth-required errors
	}

	// Publish with rate-limit retry and adaptive POW
	return c.publishWithRetry(ctx, relay, event, relayURL)
}

// isConnectionError checks if an error indicates a dead connection that needs reconnect
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(relayaddr.Text(err))
	return strings.Contains(errStr, "connection closed") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "use of closed") ||
		strings.Contains(errStr, "eof")
}

// publishWithRetry handles rate-limiting, POW, auth retry, and connection recovery
func (c *KeyRelayClient) publishWithRetry(ctx context.Context, relay *nostr.Relay, event *nostr.Event, url string) error {
	var err error
	backoff := 1 * time.Second   // Start with 1s backoff (was 500ms)
	maxRetries := 5              // More retries for longer rate windows (was 3)
	currentRelay := relay        // May be replaced on reconnection

	for attempt := 0; attempt <= maxRetries; attempt++ {
		publishStart := time.Now()
		err = relayaddr.Refused(currentRelay.Publish(ctx, *event))
		if err == nil {
			if attempt > 0 {
				slog.Info("publish succeeded after retry",
					"relay_host", url,
					"attempt", attempt+1,
					"publish_ms", time.Since(publishStart).Milliseconds(),
					"event_kind", event.Kind,
				)
			}
			return nil
		}

		// Log the actual error for debugging rate limit issues
		slog.Info("publish attempt failed",
			"relay_host", url,
			"attempt", attempt+1,
			"max_attempts", maxRetries+1,
			"error", err.Error(),
			"is_rate_limited", isRateLimited(err),
			"is_auth_required", isAuthRequired(err),
			"is_connection_error", isConnectionError(err),
			"event_kind", event.Kind,
		)

		// Handle connection errors by reconnecting
		if isConnectionError(err) {
			slog.Info("connection error detected, reconnecting", "relay_host", url)
			c.mu.Lock()
			if c.relays[url] == currentRelay {
				delete(c.relays, url) // Remove stale relay
			}
			c.mu.Unlock()
			newRelay, connectErr := c.dialer.dial(ctx, url)
			if connectErr != nil {
				slog.Warn("failed to reconnect to relay", "relay_host", url, "error", connectErr)
				// Continue with backoff, maybe next attempt will succeed
			} else if stored := c.storeRelay(url, newRelay); stored != nil {
				currentRelay = stored
				// Don't proactively auth - if auth is needed, publish will fail
				// with auth-required and we'll handle it below
				continue
			}
		}

		// Handle auth required
		if isAuthRequired(err) || isRestricted(err) {
			slog.Debug("auth required, authenticating", "relay_host", url)
			if authErr := c.authenticateRelay(ctx, currentRelay); authErr == nil {
				err = relayaddr.Refused(currentRelay.Publish(ctx, *event))
				if err == nil {
					return nil
				}
			}
		}

		// Handle POW required
		difficulty := parsePowRequirement(relayaddr.Text(err))
		if difficulty > 0 {
			slog.Info("relay requires POW, mining...", "relay_host", url, "difficulty", difficulty)
			powEvent, powErr := c.mineAndSignPow(ctx, event, difficulty)
			if powErr != nil {
				return powErr
			}
			// From here on this one is sent: a second one would be another event,
			// and the relay may have this one without having said so.
			event = powEvent
			err = relayaddr.Refused(currentRelay.Publish(ctx, *event))
			if err == nil {
				return nil
			}

			// POW event might still need auth
			if isAuthRequired(err) || isRestricted(err) {
				if authErr := c.authenticateRelay(ctx, currentRelay); authErr == nil {
					err = relayaddr.Refused(currentRelay.Publish(ctx, *event))
					if err == nil {
						return nil
					}
				}
			}
		}

		// Retry any error that isn't definitively non-retryable
		// This is more permissive - we assume network/rate issues are transient
		if !isRetryableError(err) || attempt == maxRetries {
			return err
		}

		slog.Info("retrying after backoff", "relay_host", url, "backoff_ms", backoff.Milliseconds(), "next_attempt", attempt+2, "error", err.Error())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second  // Allow longer waits for aggressive rate limiters (was 5s)
		}
	}

	return err
}

// mineAndSignPow mines POW and signs the event
func (c *KeyRelayClient) mineAndSignPow(ctx context.Context, event *nostr.Event, difficulty int) (*nostr.Event, error) {
	// Create a fresh unsigned event for POW mining
	unsignedEvent := nostr.Event{
		Kind:      event.Kind,
		Content:   event.Content,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      withoutNonce(event.Tags),
		PubKey:    event.PubKey,
	}

	// Mine POW with 60 second timeout
	powCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	start := time.Now()
	nonceTag, err := nip13.DoWork(powCtx, unsignedEvent, difficulty)
	if err != nil {
		return nil, err
	}

	unsignedEvent.Tags = append(unsignedEvent.Tags, nonceTag)
	slog.Info("POW mined", "difficulty", difficulty, "duration", time.Since(start))

	if err := unsignedEvent.Sign(c.privateKey); err != nil {
		return nil, err
	}

	return &unsignedEvent, nil
}

// GetConnectedRelays returns the list of connected relay URLs
func (c *KeyRelayClient) GetConnectedRelays() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	urls := make([]string, 0, len(c.relays))
	for url := range c.relays {
		urls = append(urls, url)
	}
	return urls
}

// SubscribeWithAuth authenticates as this key and subscribes to the given filters.
// This is required for HAVEN-enabled relays where inbox events can only be read
// by the authenticated owner of that inbox.
//
// The returned channel closes once the key is being listened for: every relay
// connected right now has confirmed the subscription (EOSE) or failed, and at
// least one confirmed. If all of them failed, the first reconnect that is
// confirmed closes it.
func (c *KeyRelayClient) SubscribeWithAuth(ctx context.Context, filters nostr.Filters, handler func(*nostr.Event, string)) <-chan struct{} {
	c.mu.RLock()
	relaysCopy := make(map[string]*nostr.Relay)
	for url, relay := range c.relays {
		relaysCopy[url] = relay
	}
	c.mu.RUnlock()

	l := &listening{on: make(map[string]bool), dropped: make(chan struct{}, 1)}
	tr := &subTracker{waiting: len(relaysCopy), done: make(chan struct{})}
	for url, relay := range relaysCopy {
		l.start(url)
		go func() {
			var once sync.Once
			settle := func(confirmed bool) { once.Do(func() { tr.settle(confirmed, true) }) }
			defer settle(false)
			c.listen(ctx, l, url, relay, filters, handler, func() { settle(true) })
		}()
	}

	// Start reconnection loop
	go c.subscribeReconnectLoop(ctx, l, filters, handler, func() { tr.settle(true, false) })
	return tr.done
}

// subTracker decides when a key counts as subscribed, see SubscribeWithAuth.
type subTracker struct {
	mu        sync.Mutex
	waiting   int // initial relays neither confirmed nor failed yet
	confirmed bool
	closed    bool
	done      chan struct{}
}

func (t *subTracker) settle(confirmed, initial bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if initial {
		t.waiting--
	}
	t.confirmed = t.confirmed || confirmed
	if t.confirmed && t.waiting <= 0 && !t.closed {
		t.closed = true
		close(t.done)
	}
}

// storedRequestMaxAge is how old a request may be when a relay replays it from
// storage. Some relays keep ephemeral events for minutes, so a starting replica
// is handed requests from before it listened: a recent one is still worth
// answering, an older one was given up on by its client. It must not exceed the
// request-claim TTL (60s), which is what stops a second answer to a request
// another replica already handled. Live requests are not age-checked: a client
// clock may run slow.
const storedRequestMaxAge = 60 * time.Second

// subscribeToRelayWithAuth subscribes to a relay, authenticating if required.
// NIP-42 flow: subscribe first, if rejected with restricted/auth, authenticate and retry.
func (c *KeyRelayClient) subscribeToRelayWithAuth(ctx context.Context, url string, relay *nostr.Relay, filters nostr.Filters, handler func(*nostr.Event, string), onConfirmed func()) {
	// First attempt without auth
	sub, err := relay.Subscribe(ctx, filters)
	if err != nil {
		slog.Warn("initial subscribe failed", "pubkey", shorten.ID(c.pubkey), "relay_host", url, "error", err)
		// Check if it's an auth-related error
		if isAuthRequired(err) || isRestricted(err) {
			sub = c.authAndRetrySubscribe(ctx, url, relay, filters)
		}
		if sub == nil {
			return
		}
	}

	slog.Info("subscribed", "pubkey", shorten.ID(c.pubkey), "relay_host", url, "filters", filters)

	// Monitor for immediate CLOSED (auth rejection) vs normal event flow
	stored := true // until EOSE, events come from the relay's storage
	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.EndOfStoredEvents:
			stored = false
			onConfirmed()
		case reason, ok := <-sub.ClosedReason:
			if !ok {
				// Channel closed without reason
				slog.Warn("subscription closed (no reason)", "pubkey", shorten.ID(c.pubkey), "relay_host", url)
				return
			}
			slog.Info("subscription CLOSED received", "pubkey", shorten.ID(c.pubkey), "relay_host", url, "reason", shorten.Reason(reason))

			// Check if it's an auth-related rejection
			reasonLower := strings.ToLower(reason)
			if strings.Contains(reasonLower, "restricted") ||
				strings.Contains(reasonLower, "auth") ||
				strings.Contains(reasonLower, "owner") {
				// Authenticate and retry
				sub = c.authAndRetrySubscribe(ctx, url, relay, filters)
				if sub == nil {
					return
				}
				slog.Info("subscribed after auth", "pubkey", shorten.ID(c.pubkey), "relay_host", url)
				stored = true
				// Continue the loop with new subscription
				continue
			}
			// Closed for other reason - mark for reconnection
			return

		case ev, ok := <-sub.Events:
			if !ok {
				// Events channel closed
				slog.Warn("subscription events closed", "pubkey", shorten.ID(c.pubkey), "relay_host", url)
				return
			}
			if stored && time.Since(ev.CreatedAt.Time()) > storedRequestMaxAge {
				slog.Info("stale stored event skipped", "event_id", ev.ID, "created", ev.CreatedAt.Time().Format(time.RFC3339), "relay_host", url)
				continue
			}
			safe.Do("handling a relay event", func() { handler(ev, url) })
		}
	}
}

// authAndRetrySubscribe authenticates and retries subscription
func (c *KeyRelayClient) authAndRetrySubscribe(ctx context.Context, url string, relay *nostr.Relay, filters nostr.Filters) *nostr.Subscription {
	if err := c.authenticateRelay(ctx, relay); err != nil {
		slog.Warn("auth failed", "pubkey", shorten.ID(c.pubkey), "relay_host", url, "error", err)
		return nil
	}
	slog.Info("authenticated", "pubkey", shorten.ID(c.pubkey), "relay_host", url)

	sub, err := relay.Subscribe(ctx, filters)
	if err != nil {
		slog.Warn("subscribe failed after auth", "pubkey", shorten.ID(c.pubkey), "relay_host", url, "error", err)
		return nil
	}
	return sub
}

// listening is what one SubscribeWithAuth listens to. A connection alone says
// nothing: a reply sent while a relay is away opens one of its own, and a key
// that took it for its subscription would hear nothing from then on.
type listening struct {
	mu      sync.Mutex
	on      map[string]bool
	dropped chan struct{} // holds one signal
}

func (l *listening) start(url string) (started bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.on[url] {
		return false
	}
	l.on[url] = true
	return true
}

// forget takes back a start that came to nothing.
func (l *listening) forget(url string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.on, url)
}

func (l *listening) end(url string) {
	l.mu.Lock()
	delete(l.on, url)
	l.mu.Unlock()
	select {
	case l.dropped <- struct{}{}:
	default: // one is waiting already
	}
}

// listen subscribes at url over relay and returns when that has ended; then the
// reconnect loop is told.
func (c *KeyRelayClient) listen(ctx context.Context, l *listening, url string, relay *nostr.Relay, filters nostr.Filters, handler func(*nostr.Event, string), onConfirmed func()) {
	defer l.end(url)
	c.subscribeToRelayWithAuth(ctx, url, relay, filters, handler, onConfirmed)
	if ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	if c.relays[url] == relay {
		delete(c.relays, url) // a newer connection, opened for a reply, stays
	}
	c.mu.Unlock()
	// The relay may have ended only the subscription. The next try opens a
	// connection of its own, and the relay counts those that stay open.
	_ = relay.Close()
}

// reconnectEvery is how often a key looks for missing relays unprompted.
const reconnectEvery = 30 * time.Second

// reconnectSteps are the waits after a dropped connection: a rolling relay is
// back in seconds, and until then nobody can sign with the key. Variables for
// the tests.
var (
	reconnectSteps  = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second}
	reconnectStable = time.Minute // without a drop, the next one starts at the first step
)

// jittered spreads the keys: all of them lose a rolling relay at once.
func jittered(d time.Duration) time.Duration {
	return d/2 + rand.N(d)
}

// subscribeReconnectLoop reconnects dropped relays and re-subscribes: soon after a
// drop, then ever later, and every 30 seconds in any case.
func (c *KeyRelayClient) subscribeReconnectLoop(ctx context.Context, l *listening, filters nostr.Filters, handler func(*nostr.Event, string), onConfirmed func()) {
	timer := time.NewTimer(reconnectEvery)
	defer timer.Stop()
	step, soon := 0, false
	var lastDrop time.Time
	wait := func() time.Duration {
		if step >= len(reconnectSteps) {
			return reconnectEvery
		}
		step++
		return jittered(reconnectSteps[step-1])
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-l.dropped:
			// A relay that drops us again and again is asked ever more rarely.
			fresh := time.Since(lastDrop) > reconnectStable
			if fresh {
				step = 0
			}
			lastDrop = time.Now()
			if fresh || !soon { // else a try is due; another relay may be down for good
				soon = true
				timer.Reset(wait())
			}
		case <-timer.C:
			soon = false
			if c.reconnectAndSubscribe(ctx, l, filters, handler, onConfirmed) {
				timer.Reset(reconnectEvery)
			} else {
				soon = true
				timer.Reset(wait())
			}
		}
	}
}

// reconnectAndSubscribe subscribes at every relay of the key that is not listened
// to, over the connection there is or a new one. It reports whether every relay
// could be dialled.
func (c *KeyRelayClient) reconnectAndSubscribe(ctx context.Context, l *listening, filters nostr.Filters, handler func(*nostr.Event, string), onConfirmed func()) (all bool) {
	all = true
	for _, url := range c.relayURLs {
		if !l.start(url) {
			continue
		}
		c.mu.RLock()
		relay := c.relays[url]
		c.mu.RUnlock()
		if relay == nil {
			dialed, err := c.dialer.dial(ctx, url)
			if err != nil {
				slog.Debug("reconnect failed", "pubkey", shorten.ID(c.pubkey), "relay_host", url, "error", err)
				l.forget(url)
				all = false
				continue
			}
			if relay = c.storeRelay(url, dialed); relay == nil {
				return true // client disconnected
			}
			slog.Info("reconnected relay", "pubkey", shorten.ID(c.pubkey), "relay_host", url)
		}
		go c.listen(ctx, l, url, relay, filters, handler, onConfirmed)
	}
	return all
}
