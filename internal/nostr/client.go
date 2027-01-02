package nostr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip13"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/metrics"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/safe"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
)

// Client manages connections to Nostr relays
type Client struct {
	relayURLs         []string
	relays            map[string]*nostr.Relay
	authKey           string            // Private key for NIP-42 auth (hex)
	publicURLMappings map[string]string // internal URL -> public URL for NIP-42 auth
	mu                sync.RWMutex

	// dialing holds one lock per address: one caller at a time reopens a connection,
	// the others then use it. A relay that does not answer holds up only its own.
	dialing map[string]*sync.Mutex
	closed  bool   // set by Disconnect: nothing dials again
	reached bool   // a relay was connected once
	stop    func() // ends what Connect started
}

// NewClient creates a new relay client
func NewClient(relayURLs []string) *Client {
	return &Client{
		relayURLs: relayURLs,
		relays:    make(map[string]*nostr.Relay),
		dialing:   make(map[string]*sync.Mutex),
	}
}

// SetAuthKey sets the private key to use for NIP-42 authentication
func (c *Client) SetAuthKey(privateKeyHex string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.authKey = privateKeyHex
}

// SetPublicURLMappings sets the internal-to-public URL mappings for NIP-42 auth
// This maps internal K8s service URLs to public URLs for the AUTH event relay tag
func (c *Client) SetPublicURLMappings(mappings map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.publicURLMappings = mappings
}

// getPublicURL returns the public URL for a relay URL
func (c *Client) getPublicURL(internalURL string) string {
	if c.publicURLMappings != nil {
		if public, ok := c.publicURLMappings[internalURL]; ok {
			return public
		}
	}
	return internalURL
}

// internalURLFor maps a public relay URL back to the internal URL the signer
// holds a persistent connection to (the reverse of publicURLMappings). Clients
// advertise the public relay (e.g. wss://relay.cloistr.xyz) in nostrconnect
// URIs, but the signer should publish over its existing internal connection
// (e.g. ws://cloistr-relay.svc): it's already connected, avoids a fresh
// Tor-routed dial to the external hostname, and the relay's cross-pod pubsub
// delivers the event to the external subscriber regardless of pod/path.
// Returns the input unchanged when it isn't a known public URL.
func (c *Client) internalURLFor(url string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for internal, public := range c.publicURLMappings {
		if public == url {
			return internal
		}
	}
	return url
}

// DialURL reports the URL PublishToRelay actually connects to for relayURL:
// a known public relay URL is replaced by its internal URL, anything else is
// unchanged. For logging beside the URL a client asked for.
func (c *Client) DialURL(relayURL string) string {
	return c.internalURLFor(relayURL)
}

// Connect opens a connection to every configured relay, and keeps opening it again
// when it is lost until ctx ends or Disconnect is called.
func (c *Client) Connect(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	c.mu.Lock()
	if c.stop != nil {
		c.stop()
	}
	c.closed, c.stop = false, stop
	c.mu.Unlock()

	// Not authenticated here: NIP-42 has the relay send a challenge first. That
	// happens when an operation fails with auth-required.
	for _, url := range c.relayURLs {
		if _, err := c.liveRelay(ctx, url); err != nil {
			slog.Warn("failed to connect to relay", "relay_host", url, "error", err)
		}
		go keepTrying(ctx, url, func() error {
			relay, err := c.liveRelay(ctx, url)
			if err != nil {
				return err
			}
			select {
			case <-relay.Context().Done():
				c.countConnections()
				return errors.New("connection lost")
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}

	if len(c.GetConnectedRelays()) == 0 {
		slog.Warn("no relays connected")
	}
	return nil
}

// connected returns the addresses whose connection is up. c.mu is held.
func (c *Client) connected() []string {
	urls := make([]string, 0, len(c.relays))
	for url, relay := range c.relays {
		if relay.IsConnected() {
			urls = append(urls, url)
		}
	}
	return urls
}

// countConnections brings the metric up to date. It takes the full lock, so that an
// older count cannot overwrite a newer one.
func (c *Client) countConnections() {
	c.mu.Lock()
	defer c.mu.Unlock()
	metrics.SetRelayConnections(len(c.connected()))
}

// Reached reports whether any relay was connected since the start, also when it is
// away right now.
func (c *Client) Reached() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.reached
}

// authenticateRelay performs NIP-42 authentication with a relay using the client's auth key
func (c *Client) authenticateRelay(ctx context.Context, relay *nostr.Relay) error {
	return c.authenticateRelayWithKey(ctx, relay, c.authKey)
}

// authenticateRelayWithKey performs NIP-42 authentication with a relay using a specific private key
func (c *Client) authenticateRelayWithKey(ctx context.Context, relay *nostr.Relay, privateKey string) error {
	if privateKey == "" {
		return fmt.Errorf("no private key for authentication")
	}

	// Get the public URL for this relay (for AUTH event relay tag)
	publicURL := c.getPublicURL(relay.URL)

	// Use a dedicated context with sufficient timeout for auth
	// The parent context might have a tight deadline from HTTP handlers
	authCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := relayaddr.Refused(relay.Auth(authCtx, func(event *nostr.Event) error {
		pubkey, err := nostr.GetPublicKey(privateKey)
		if err != nil {
			return err
		}
		event.PubKey = pubkey
		// Replace the relay tag with the public URL
		// go-nostr sets this to relay.URL (internal), but we need the public URL
		for i, tag := range event.Tags {
			if len(tag) >= 2 && tag[0] == "relay" {
				event.Tags[i] = nostr.Tag{"relay", publicURL}
				break
			}
		}
		return event.Sign(privateKey)
	}))
	if err != nil {
		return err
	}
	slog.Info("authenticated with relay", "relay_host", relay.URL)
	return nil
}

// Disconnect closes all relay connections
func (c *Client) Disconnect() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for url, relay := range c.relays {
		relay.Close()
		slog.Info("disconnected from relay", "relay_host", url)
	}
	c.relays = make(map[string]*nostr.Relay)
	c.closed = true
	if c.stop != nil {
		c.stop()
	}
	metrics.SetRelayConnections(0)
}

// Publish publishes an event to all connected relays
func (c *Client) Publish(ctx context.Context, event *nostr.Event) error {
	return c.publishToAll(event, func(url string) error {
		relay, err := c.publishRetrying(ctx, url, *event, 1)
		if err != nil && relay != nil && c.authKey != "" && isAuthRequired(err) {
			slog.Info("auth required, authenticating", "relay_host", url)
			if authErr := c.authenticateRelay(ctx, relay); authErr != nil {
				slog.Warn("auth failed", "relay_host", url, "error", authErr)
			} else {
				err = relayaddr.Refused(relay.Publish(ctx, *event))
			}
		}
		return err
	})
}

// publishToAll publishes to every shared relay at the same time, so that one that does
// not answer holds up no other. It is done when all are, and fails if none took it.
func (c *Client) publishToAll(event *nostr.Event, publish func(url string) error) error {
	urls := c.sharedRelays()
	errs := make([]error, len(urls))
	var wg sync.WaitGroup
	for i, url := range urls {
		wg.Go(func() {
			if errs[i] = publish(url); errs[i] != nil {
				slog.Warn("failed to publish to relay", "relay_host", url, "error", errs[i])
				return
			}
			slog.Debug("published to relay", "relay_host", url, "event_id", event.ID)
		})
	}
	wg.Wait()
	if slices.Contains(errs, nil) || len(errs) == 0 {
		return nil
	}
	return errs[len(errs)-1]
}

// publishRetrying publishes an event to one of the shared relays, again after errors
// that may pass, and over a new connection when the old one is lost. It is always the
// same event: a relay that did not answer may have it. It returns the connection used.
func (c *Client) publishRetrying(ctx context.Context, url string, event nostr.Event, maxRetries int) (*nostr.Relay, error) {
	backoff := 1 * time.Second

	for attempt := 0; ; attempt++ {
		relay, err := c.liveRelay(ctx, url)
		if err == nil {
			if err = relayaddr.Refused(relay.Publish(ctx, event)); err == nil {
				return relay, nil
			}
		}

		// A relay that asks for a sign-in or for work asks again until it gets it.
		asks := isAuthRequired(err) || isRestricted(err) || parsePowRequirement(relayaddr.Text(err)) > 0
		if asks || !isRetryableError(err) || attempt == maxRetries {
			return relay, err
		}
		if attempt == 0 && isConnectionClosed(err) {
			continue // the relay restarted or closed an idle connection: dial at once
		}

		// Wait with exponential backoff before retrying
		slog.Debug("retryable error, waiting before retry", "relay_host", url, "backoff", backoff, "attempt", attempt+1, "error", err.Error())
		select {
		case <-ctx.Done():
			return relay, ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// sharedRelays returns the addresses that were connected at some time. The caller
// publishes without holding c.mu, which reopening a connection needs.
func (c *Client) sharedRelays() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Collect(maps.Keys(c.relays))
}

// PublishWithAdaptivePow publishes an event, automatically mining POW if required by relays.
// The privateKey is needed to re-sign the event after adding the POW nonce tag,
// and also for NIP-42 authentication (so event.pubkey matches authenticated identity).
func (c *Client) PublishWithAdaptivePow(ctx context.Context, event *nostr.Event, privateKey string) error {
	return c.publishToAll(event, func(url string) error { return c.publishOne(ctx, url, *event, privateKey) })
}

// publishOne publishes to one relay, signing in and mining as it asks.
func (c *Client) publishOne(ctx context.Context, url string, event nostr.Event, privateKey string) error {
	// Signed in as the event's key, not the global authKey, so that event.pubkey
	// matches the authenticated identity.
	publish := func(event nostr.Event) error {
		relay, err := c.publishRetrying(ctx, url, event, 3)
		if err == nil || relay == nil || privateKey == "" || !(isAuthRequired(err) || isRestricted(err)) {
			return err
		}
		slog.Info("auth required, authenticating with event key", "relay_host", url)
		if authErr := c.authenticateRelayWithKey(ctx, relay, privateKey); authErr != nil {
			slog.Warn("auth failed", "relay_host", url, "error", authErr)
			return err
		}
		_, err = c.publishRetrying(ctx, url, event, 3)
		return err
	}

	err := publish(event)
	if err == nil {
		return nil
	}
	difficulty := parsePowRequirement(relayaddr.Text(err))
	if difficulty == 0 || privateKey == "" {
		return err
	}
	slog.Info("relay requires POW, mining...", "relay_host", url, "difficulty", difficulty)

	unsignedEvent := nostr.Event{
		Kind:      event.Kind,
		Content:   event.Content,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      withoutNonce(event.Tags),
		PubKey:    event.PubKey,
	}
	powCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	start := time.Now()
	nonceTag, err := nip13.DoWork(powCtx, unsignedEvent, difficulty)
	if err != nil {
		return fmt.Errorf("POW mining failed: %w", err)
	}
	unsignedEvent.Tags = append(unsignedEvent.Tags, nonceTag)
	slog.Info("POW mined", "relay_host", url, "difficulty", difficulty, "duration", time.Since(start))
	if err := unsignedEvent.Sign(privateKey); err != nil {
		return fmt.Errorf("failed to sign POW event: %w", err)
	}
	return publish(unsignedEvent)
}

// withoutNonce returns a copy of an event's tags to mine from: the work of an earlier
// try goes, or the event would carry two.
func withoutNonce(tags nostr.Tags) nostr.Tags {
	return slices.DeleteFunc(slices.Clone(tags), func(tag nostr.Tag) bool { return len(tag) > 0 && tag[0] == "nonce" })
}

// parsePowRequirement extracts the required POW difficulty from a relay error message.
// Returns 0 if not a POW error.
func parsePowRequirement(errStr string) int {
	errLower := strings.ToLower(errStr)

	// Check for POW error indicators
	if !strings.Contains(errLower, "pow") {
		return 0
	}

	// Try to extract specific difficulty
	// Common patterns: "pow: 28 bits needed", "requires 20 bits of proof of work"
	for _, pattern := range []string{"pow: ", "pow:", "requires "} {
		if idx := strings.Index(errLower, pattern); idx >= 0 {
			numStart := idx + len(pattern)
			numEnd := numStart
			for numEnd < len(errLower) && errLower[numEnd] >= '0' && errLower[numEnd] <= '9' {
				numEnd++
			}
			if numEnd > numStart {
				if bits, err := strconv.Atoi(errLower[numStart:numEnd]); err == nil && bits > 0 {
					return bits
				}
			}
		}
	}

	// Generic POW error without specific difficulty - use default
	return 16
}

// PublishToRelay publishes an event to a specific relay, connecting if necessary
func (c *Client) PublishToRelay(ctx context.Context, relayURL string, event *nostr.Event) error {
	// A nostrconnect URI advertises the PUBLIC relay URL, but the signer holds a
	// persistent connection to the INTERNAL URL. Resolve to that so we publish
	// over the live internal connection instead of making a fresh (Tor-routed,
	// slow/failing) dial to the external hostname — the relay's cross-pod pubsub
	// still fans the event out to the external subscriber. Without this, the
	// NIP-46 connect response was never delivered and clients hit a 120s timeout.
	relayURL = c.internalURLFor(relayURL)

	c.mu.RLock()
	relay, exists := c.relays[relayURL]
	c.mu.RUnlock()

	// Only reuse the cached persistent connection if it is still live. A relay
	// pod restart (or any server-side close) leaves a dead *nostr.Relay in the
	// map, and the base client has no auto-reconnect for it (only per-key
	// KeyRelayManager connections reconnect). Reusing the dead connection makes
	// relay.Publish return "connection closed" on every attempt, which silently
	// broke all nostrconnect ack publishes (login) until the signer restarted.
	// When the cached connection is dead we fall through to a fresh temporary
	// dial — the same path an uncached relay takes.
	if exists && !relay.IsConnected() {
		exists = false
	}

	fresh := !exists
	if fresh {
		// Dial a fresh temporary connection (cached one absent or dead).
		var err error
		relay, err = relayConnect(ctx, relayURL)
		if err != nil {
			return fmt.Errorf("failed to connect to relay %s: %w", relayURL, err)
		}
		defer relay.Close()
	}

	err := relayaddr.Refused(relay.Publish(ctx, *event))

	// Guard the race where a cached connection passed the IsConnected() check
	// but died before/during the write: retry once on a fresh dial. Without this
	// the ack would fail with "connection closed" and the login would time out.
	if err != nil && !fresh && isConnectionClosed(err) {
		slog.Info("cached relay connection closed, redialing", "relay_host", relayURL)
		if redial, derr := relayConnect(ctx, relayURL); derr == nil {
			defer redial.Close()
			relay = redial
			fresh = true
			err = relayaddr.Refused(relay.Publish(ctx, *event))
		}
	}

	if err != nil {
		// Check if auth is required
		if c.authKey != "" && isAuthRequired(err) {
			slog.Info("auth required for target relay, authenticating", "relay_host", relayURL)
			if authErr := c.authenticateRelay(ctx, relay); authErr != nil {
				slog.Warn("auth failed for target relay", "relay_host", relayURL, "error", authErr)
			} else {
				// Retry publish after auth
				err = relayaddr.Refused(relay.Publish(ctx, *event))
			}
		}
	}

	if err != nil {
		return fmt.Errorf("failed to publish to %s: %w", relayURL, err)
	}

	slog.Debug("published to specific relay", "relay_host", relayURL, "event_id", event.ID)
	return nil
}

// isConnectionClosed reports whether an error indicates the relay websocket was
// closed (as opposed to an application-level rejection like auth-required or
// rate-limited). Used to trigger a reconnect-and-retry on a stale connection.
func isConnectionClosed(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(relayaddr.Text(err))
	return strings.Contains(errStr, "connection closed") ||
		strings.Contains(errStr, "use of closed") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "connection reset")
}

// isAuthRequired checks if an error indicates authentication is required
func isAuthRequired(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(relayaddr.Text(err))
	return strings.Contains(errStr, "auth-required") ||
		strings.Contains(errStr, "authentication required")
}

// isRestricted checks if an error indicates the relay restricts publishing to authenticated identity
func isRestricted(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(relayaddr.Text(err))
	return strings.Contains(errStr, "restricted") ||
		strings.Contains(errStr, "only publish events as your authenticated")
}

// isRateLimited checks if an error indicates rate limiting
// Uses NIP-01 standard prefix detection
func isRateLimited(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(relayaddr.Text(err))
	// NIP-01 defines standard prefixes for OK messages
	// go-nostr may prefix with "msg: " so we check for both prefix and contains
	return strings.HasPrefix(errStr, "rate-limited:") ||
		strings.HasPrefix(errStr, "rate-limited") ||
		strings.Contains(errStr, "rate-limited:")
}

// isRetryableError reports whether publishing again may help. It may for everything
// that is not refused for good: rate limits, proof of work, lost connections, unknown
// reasons.
func isRetryableError(err error) bool {
	return err != nil && !relayaddr.ForGood(err)
}

// Subscribe creates a subscription on all connected relays
func (c *Client) Subscribe(ctx context.Context, filters nostr.Filters, handler func(*nostr.Event)) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for url, relay := range c.relays {
		go func(url string, relay *nostr.Relay) {
			sub, err := relay.Subscribe(ctx, filters)
			if err != nil {
				slog.Warn("failed to subscribe to relay", "relay_host", url, "error", err)
				return
			}

			slog.Info("subscribed to relay", "relay_host", url, "filters", filters)

			for ev := range sub.Events {
				safe.Do("handling a relay event", func() { handler(ev) })
			}
		}(url, relay)
	}
}

// SubscribeWithReconnect listens on every configured relay until ctx ends.
func (c *Client) SubscribeWithReconnect(ctx context.Context, filters nostr.Filters, handler func(*nostr.Event)) {
	c.SubscribeWithRelayInfoReconnect(ctx, filters, func(ev *nostr.Event, _ string) { handler(ev) })
}

// SubscribeWithRelayInfoReconnect listens on every configured relay until ctx
// ends, and tells the handler which relay an event came from, so that the answer
// can go there. Each subscription looks after itself: it comes back after a lost
// connection whatever became of the others.
func (c *Client) SubscribeWithRelayInfoReconnect(ctx context.Context, filters nostr.Filters, handler func(*nostr.Event, string)) {
	for _, url := range c.relayURLs {
		go keepTrying(ctx, url, func() error { return c.listenOnce(ctx, url, filters, handler) })
	}
	<-ctx.Done()
}

// How long to wait before trying a relay again; doubled at each try in a row. A
// connection or subscription that lasted longer than the longest wait starts over.
var (
	listenRetryFirst = time.Second
	listenRetryMax   = 30 * time.Second
)

// keepTrying calls use, which returns when a connection or subscription has ended,
// until ctx ends.
func keepTrying(ctx context.Context, url string, use func() error) {
	wait := listenRetryFirst
	for {
		start := time.Now()
		err := use()
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > listenRetryMax {
			wait = listenRetryFirst
		}
		slog.Warn("relay connection or subscription lost, will try again", "relay_host", url, "wait_ms", wait.Milliseconds(), "error", err)
		// Spread, so that replicas and listeners do not all come back at once.
		t := time.NewTimer(wait/2 + rand.N(wait))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = min(wait*2, listenRetryMax)
	}
}

// listenOnce hands events over until the subscription ends. When the relay ends
// only the subscription, the connection stays: others may be listening on it, and
// the next try uses it again.
func (c *Client) listenOnce(ctx context.Context, url string, filters nostr.Filters, handler func(*nostr.Event, string)) error {
	relay, err := c.liveRelay(ctx, url)
	if err != nil {
		return err
	}
	sub, err := relay.Subscribe(ctx, filters)
	if err != nil {
		return err
	}
	defer sub.Unsub()
	slog.Info("subscribed to relay", "relay_host", url, "filters", filters)
	for {
		select {
		case ev, ok := <-sub.Events:
			if !ok {
				return errors.New("subscription ended")
			}
			safe.Do("handling a relay event", func() { handler(ev, url) })
		case reason := <-sub.ClosedReason:
			return fmt.Errorf("relay ended the subscription: %s", shorten.Reason(reason))
		}
	}
}

// liveRelay returns the shared connection to url, and opens it again if it is gone.
func (c *Client) liveRelay(ctx context.Context, url string) (*nostr.Relay, error) {
	c.mu.Lock()
	lock := c.dialing[url]
	if lock == nil {
		lock = new(sync.Mutex)
		c.dialing[url] = lock
	}
	c.mu.Unlock()
	lock.Lock()
	defer lock.Unlock()

	c.mu.RLock()
	old, closed := c.relays[url], c.closed
	c.mu.RUnlock()
	if closed {
		return nil, errors.New("client is disconnected")
	}
	if old != nil && old.IsConnected() {
		return old, nil
	}
	if old != nil {
		c.countConnections() // whoever finds it dead first says so
	}

	// Not under mu: answers go out over the other relays meanwhile.
	relay, err := relayConnect(ctx, url)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = relay.Close()
		return nil, errors.New("client is disconnected")
	}
	if old != nil {
		_ = old.Close()
	}
	c.relays[url] = relay
	c.reached = true
	metrics.SetRelayConnections(len(c.connected()))
	slog.Info("connected to relay", "relay_host", url)
	return relay, nil
}

// GetConnectedRelays returns the relays that are connected right now.
func (c *Client) GetConnectedRelays() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected()
}
