// Package sessionstore provides a Dragonfly/Redis-backed implementation of the
// user-session portion of storage.Storage.
//
// User sessions are ephemeral, high-churn, and latency-sensitive: they are
// created on every login and read on every authenticated request. Storing them
// in the shared camelot Postgres cluster puts a synchronous cross-node commit
// on the login critical path — under camelot's inherent write latency that
// stalls logins for many seconds and the edge returns 502. Dragonfly is
// in-cluster, HA, and sub-millisecond, which is the right home for this data.
//
// Store embeds a storage.Storage and overrides only the UserSession methods, so
// every other operation (keys, users, policies, …) still goes to the underlying
// Postgres store unchanged. Wrap the base store once at startup.
package sessionstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/redis/go-redis/v9"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

const (
	sessPrefix   = "signer:sess:"  // sessPrefix+<id> -> JSON sessionRecord (TTL = session expiry)
	userPrefix   = "signer:usess:" // userPrefix+<userID> -> SET of session IDs
	userIndexTTL = 31 * 24 * time.Hour
	opTimeout    = 3 * time.Second
	// endedKeep is how long a session stays after its end, for the signer to
	// revoke its Vault token (TakeEndedUserSessions, every six hours). Reads do
	// not return it meanwhile.
	endedKeep   = 24 * time.Hour
	connTimeout = 5 * time.Second
)

// Store is a storage.Storage whose user-session methods are served by Dragonfly.
type Store struct {
	storage.Storage // underlying store; all non-session methods delegate here
	rdb             *redis.Client
	secrets         *crypto.Encryptor // opens sealed Vault tokens; see SetEncryptor
}

// SetEncryptor lets this store and the one below it read sealed secrets.
func (s *Store) SetEncryptor(enc *crypto.Encryptor) {
	s.secrets = enc
	if below, ok := s.Storage.(storage.SecretHolder); ok {
		below.SetEncryptor(enc)
	}
}

// record returns what is stored for a session, its Vault token sealed.
func (s *Store) record(sess *storage.UserSession) sessionRecord {
	r := toRecord(sess)
	r.VaultToken = storage.SealSecret(s.secrets, storage.SecretWebSession, sess.ID, sess.VaultToken)
	return r
}

// SealStoredSecrets: see storage.SecretSealer. The sessions are found through
// their accounts, which needs no right to list the cache's keys.
func (s *Store) SealStoredSecrets(ctx context.Context, _ bool) (sealed, left int, err error) {
	if below, ok := s.Storage.(storage.SecretSealer); ok {
		if sealed, left, err = below.SealStoredSecrets(ctx, false); err != nil {
			return sealed, left, err
		}
	}
	users, err := s.ListUsers(ctx)
	if err != nil {
		return sealed, left, err
	}
	for _, u := range users {
		ids, err := s.rdb.SMembers(ctx, s.userKey(u.ID)).Result()
		if err != nil {
			return sealed, left, err
		}
		for batch := range slices.Chunk(ids, 500) {
			keys := make([]string, len(batch))
			for i, id := range batch {
				keys[i] = s.sessKey(id)
			}
			values, err := s.rdb.MGet(ctx, keys...).Result()
			if err != nil {
				return sealed, left, err
			}
			for i, v := range values {
				data, _ := v.(string)
				if !unsealed([]byte(data)) {
					continue
				}
				switch err := s.sealOne(ctx, keys[i]); {
				case err == nil:
					sealed++
				case errors.Is(err, redis.TxFailedErr):
					left++ // written meanwhile, most likely sealed
				default:
					return sealed, left, err
				}
			}
		}
	}
	return sealed, left, nil
}

func unsealed(data []byte) bool {
	var r sessionRecord
	return json.Unmarshal(data, &r) == nil && r.VaultToken != "" && !crypto.IsBound(r.VaultToken)
}

// sealOne rewrites one session, unless somebody else writes it meanwhile.
func (s *Store) sealOne(ctx context.Context, key string) error {
	return s.rdb.Watch(ctx, func(tx *redis.Tx) error {
		data, err := tx.Get(ctx, key).Bytes()
		if errors.Is(err, redis.Nil) || err == nil && !unsealed(data) {
			return nil
		}
		if err != nil {
			return err
		}
		var r sessionRecord
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		if data, err = json.Marshal(s.record(r.toSession())); err != nil {
			return err
		}
		_, err = tx.TxPipelined(ctx, func(p redis.Pipeliner) error {
			p.Set(ctx, key, data, redis.KeepTTL)
			return nil
		})
		return err
	}, key)
}

// session returns a record's session, its Vault token readable.
func (s *Store) session(r sessionRecord) *storage.UserSession {
	sess := r.toSession()
	sess.VaultToken = storage.OpenSecret(s.secrets, storage.SecretWebSession, r.ID, r.VaultToken)
	return sess
}

// New wraps underlying so that user sessions are stored in Dragonfly/Redis at
// url. When url is empty it returns underlying unchanged (sessions stay in
// Postgres — correct for local/dev without a cache). A connection failure is a
// hard error: sessions are auth-critical, so we surface it at startup rather
// than silently fall back to the slow path.
func New(underlying storage.Storage, url string) (storage.Storage, error) {
	if url == "" {
		return underlying, nil
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("invalid CACHE_URL: %w", err)
	}
	rdb := redis.NewClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), connTimeout)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		return nil, fmt.Errorf("failed to connect to Dragonfly at %s: %w", opts.Addr, err)
	}
	return &Store{Storage: underlying, rdb: rdb}, nil
}

type sessionRecord struct {
	ID                   string     `json:"id"`
	UserID               string     `json:"user_id"`
	Token                string     `json:"token"`
	VaultToken           string     `json:"vault_token"`
	CosignListenerPubkey string     `json:"cosign_listener_pubkey"`
	UserAgent            string     `json:"user_agent"`
	IPAddress            string     `json:"ip_address"`
	RememberDevice       bool       `json:"remember_device"`
	LastActivity         *time.Time `json:"last_activity"`
	ExpiresAt            time.Time  `json:"expires_at"`
	CreatedAt            time.Time  `json:"created_at"`
	VaultTokenDeadAt     *time.Time `json:"vault_token_dead_at,omitempty"`
	VaultTokenLeaseEnd   *time.Time `json:"vault_token_lease_end,omitempty"`
	OpensKey             bool       `json:"opens_key,omitempty"`
}

// toRecord captures every field, including the ones the storage struct marks
// json:"-" (Token, VaultToken, CosignListenerPubkey) which we must persist.
func toRecord(s *storage.UserSession) sessionRecord {
	return sessionRecord{
		ID: s.ID, UserID: s.UserID, Token: s.Token, VaultToken: s.VaultToken,
		CosignListenerPubkey: s.CosignListenerPubkey, UserAgent: s.UserAgent,
		IPAddress: s.IPAddress, RememberDevice: s.RememberDevice,
		LastActivity: s.LastActivity, ExpiresAt: s.ExpiresAt, CreatedAt: s.CreatedAt,
		VaultTokenDeadAt: s.VaultTokenDeadAt, VaultTokenLeaseEnd: s.VaultTokenLeaseEnd,
		OpensKey: s.OpensKey,
	}
}

func (r *sessionRecord) toSession() *storage.UserSession {
	return &storage.UserSession{
		ID: r.ID, UserID: r.UserID, Token: r.Token, VaultToken: r.VaultToken,
		CosignListenerPubkey: r.CosignListenerPubkey, UserAgent: r.UserAgent,
		IPAddress: r.IPAddress, RememberDevice: r.RememberDevice,
		LastActivity: r.LastActivity, ExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt,
		VaultTokenDeadAt: r.VaultTokenDeadAt, VaultTokenLeaseEnd: r.VaultTokenLeaseEnd,
		OpensKey: r.OpensKey,
	}
}

func (s *Store) sessKey(id string) string  { return sessPrefix + id }
func (s *Store) userKey(uid string) string { return userPrefix + uid }

func (s *Store) CreateUserSession(ctx context.Context, session *storage.UserSession) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	ttl := time.Until(session.ExpiresAt)
	if ttl <= 0 {
		ttl = time.Minute // never persist with a non-positive TTL (would be immortal)
	}
	data, err := json.Marshal(s.record(session))
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}
	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, s.sessKey(session.ID), data, ttl+endedKeep)
	pipe.SAdd(ctx, s.userKey(session.UserID), session.ID)
	if _, err = pipe.Exec(ctx); err != nil {
		return err
	}
	return s.raiseIndexTTL(ctx, session.UserID, max(userIndexTTL, ttl+endedKeep))
}

// raiseIndexTTL makes the user's session index live at least `want`, never
// shortening it: the index must outlive every session in it, or sign-out
// everywhere (DeleteUserSessions) can't find a long-lived sliding session.
func (s *Store) raiseIndexTTL(ctx context.Context, userID string, want time.Duration) error {
	key := s.userKey(userID)
	cur, err := s.rdb.TTL(ctx, key).Result()
	if err != nil {
		return err
	}
	if cur >= want {
		return nil
	}
	return s.rdb.Expire(ctx, key, want).Err()
}

func (s *Store) GetUserSession(ctx context.Context, id string) (*storage.UserSession, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	data, err := s.rdb.Get(ctx, s.sessKey(id)).Bytes()
	if err == redis.Nil {
		return nil, storage.ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	var r sessionRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("unmarshal session: %w", err)
	}
	if time.Now().After(r.ExpiresAt) {
		return nil, storage.ErrSessionNotFound
	}
	return s.session(r), nil
}

func (s *Store) ListUserSessions(ctx context.Context, userID string) ([]*storage.UserSession, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	ids, err := s.rdb.SMembers(ctx, s.userKey(userID)).Result()
	if err != nil {
		return nil, err
	}
	sessions := make([]*storage.UserSession, 0, len(ids))
	now := time.Now()
	var stale []string
	// In batches: an account can have thousands, and one by one they took longer
	// than opTimeout.
	for batch := range slices.Chunk(ids, 500) {
		keys := make([]string, len(batch))
		for i, id := range batch {
			keys[i] = s.sessKey(id)
		}
		values, err := s.rdb.MGet(ctx, keys...).Result()
		if err != nil {
			return nil, err
		}
		for i, id := range batch {
			data, ok := values[i].(string)
			if !ok {
				stale = append(stale, id) // session expired; prune from the index
				continue
			}
			var r sessionRecord
			if err := json.Unmarshal([]byte(data), &r); err != nil {
				continue
			}
			if now.After(r.ExpiresAt) {
				continue // stays in the index for TakeEndedUserSessions
			}
			sessions = append(sessions, s.session(r))
		}
	}
	if len(stale) > 0 {
		_ = s.rdb.SRem(ctx, s.userKey(userID), toAny(stale)...).Err()
	}
	return sessions, nil
}

// TakeEndedUserSessions removes the user's sessions that ran out and returns them.
// Deleting decides who gets one: with two replicas asking, one of them.
func (s *Store) TakeEndedUserSessions(ctx context.Context, userID string) ([]*storage.UserSession, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	ids, err := s.rdb.SMembers(ctx, s.userKey(userID)).Result()
	if err != nil {
		return nil, err
	}
	var ended []*storage.UserSession
	for batch := range slices.Chunk(ids, 500) {
		keys := make([]string, len(batch))
		for i, id := range batch {
			keys[i] = s.sessKey(id)
		}
		values, err := s.rdb.MGet(ctx, keys...).Result()
		if err != nil {
			return ended, err
		}
		for i, id := range batch {
			data, ok := values[i].(string)
			var r sessionRecord
			if !ok || json.Unmarshal([]byte(data), &r) != nil || !time.Now().After(r.ExpiresAt) {
				continue
			}
			n, err := s.rdb.Del(ctx, keys[i]).Result()
			if err != nil {
				return ended, err
			}
			_ = s.rdb.SRem(ctx, s.userKey(userID), id).Err()
			if n == 1 {
				ended = append(ended, s.session(r))
			}
		}
	}
	return ended, nil
}

// GetLatestUserSessionWithVaultToken returns the most recently created
// unexpired session for userID that has a non-empty VaultToken, or nil if
// none exists.
func (s *Store) GetLatestUserSessionWithVaultToken(ctx context.Context, userID string) (*storage.UserSession, error) {
	sessions, err := s.ListUserSessions(ctx, userID)
	if err != nil {
		return nil, err
	}
	var latest *storage.UserSession
	for _, sess := range sessions {
		if sess.VaultToken == "" {
			continue
		}
		if latest == nil || sess.CreatedAt.After(latest.CreatedAt) {
			latest = sess
		}
	}
	return latest, nil
}

// mutate reads a session, applies fn, and writes it back preserving the TTL.
func (s *Store) mutate(ctx context.Context, id string, fn func(*storage.UserSession)) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	sess, err := s.getRaw(ctx, id)
	if err != nil {
		return err
	}
	fn(sess)
	data, err := json.Marshal(s.record(sess))
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}
	// KeepTTL leaves the existing expiry untouched. XX: a session signed out
	// since the read must not come back, least of all without an expiry.
	ok, err := s.rdb.SetXX(ctx, s.sessKey(id), data, redis.KeepTTL).Result()
	if err != nil {
		return err
	}
	if !ok {
		return storage.ErrSessionNotFound
	}
	return nil
}

// ExtendUserSession moves a session's expiry and its key's TTL (sliding sessions).
func (s *Store) ExtendUserSession(ctx context.Context, id string, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	sess, err := s.getRaw(ctx, id)
	if err != nil {
		return err
	}
	if time.Now().After(sess.ExpiresAt) {
		return storage.ErrSessionNotFound
	}
	sess.ExpiresAt = expiresAt
	data, err := json.Marshal(s.record(sess))
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}
	ttl := time.Until(expiresAt)
	if ttl <= 0 {
		ttl = time.Minute
	}
	// XX: a session signed out since the read must not come back.
	ok, err := s.rdb.SetXX(ctx, s.sessKey(id), data, ttl+endedKeep).Result()
	if err != nil {
		return err
	}
	if !ok {
		return storage.ErrSessionNotFound
	}
	if err := s.rdb.SAdd(ctx, s.userKey(sess.UserID), id).Err(); err != nil {
		return err
	}
	return s.raiseIndexTTL(ctx, sess.UserID, ttl+endedKeep+24*time.Hour)
}

func (s *Store) getRaw(ctx context.Context, id string) (*storage.UserSession, error) {
	data, err := s.rdb.Get(ctx, s.sessKey(id)).Bytes()
	if err == redis.Nil {
		return nil, storage.ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	var r sessionRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("unmarshal session: %w", err)
	}
	return s.session(r), nil
}

func (s *Store) UpdateUserSessionActivity(ctx context.Context, id string) error {
	return s.mutate(ctx, id, func(sess *storage.UserSession) {
		now := time.Now()
		sess.LastActivity = &now
	})
}

func (s *Store) UpdateUserSessionVaultToken(ctx context.Context, id, vaultToken string) error {
	return s.mutate(ctx, id, func(sess *storage.UserSession) {
		sess.VaultToken = vaultToken
		sess.VaultTokenDeadAt = nil
		sess.VaultTokenLeaseEnd = nil
	})
}

// SetUserSessionVaultLeaseEnd: see storage.Storage.
func (s *Store) SetUserSessionVaultLeaseEnd(ctx context.Context, id, vaultToken string, end time.Time) error {
	return s.mutate(ctx, id, func(sess *storage.UserSession) {
		if sess.VaultToken == vaultToken {
			sess.VaultTokenLeaseEnd = &end
		}
	})
}

// MarkUserSessionVaultDead: see storage.Storage. The session keeps its TTL.
func (s *Store) MarkUserSessionVaultDead(ctx context.Context, id, vaultToken string) error {
	return s.mutate(ctx, id, func(sess *storage.UserSession) {
		if sess.VaultToken == vaultToken {
			now := time.Now()
			sess.VaultTokenDeadAt = &now
		}
	})
}

func (s *Store) DeleteUserSession(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	// Look up the owning user so we can prune the index; best-effort.
	userID := ""
	if sess, err := s.getRaw(ctx, id); err == nil {
		userID = sess.UserID
	}
	pipe := s.rdb.TxPipeline()
	pipe.Del(ctx, s.sessKey(id))
	if userID != "" {
		pipe.SRem(ctx, s.userKey(userID), id)
	}
	_, err := pipe.Exec(ctx)
	return err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	ids, err := s.rdb.SMembers(ctx, s.userKey(userID)).Result()
	if err != nil {
		return err
	}
	pipe := s.rdb.TxPipeline()
	for _, id := range ids {
		pipe.Del(ctx, s.sessKey(id))
	}
	pipe.Del(ctx, s.userKey(userID))
	_, err = pipe.Exec(ctx)
	return err
}

// CleanExpiredUserSessions is a no-op: Dragonfly expires session keys via TTL.
// Stale entries left in a user index set are pruned lazily by ListUserSessions.
func (s *Store) CleanExpiredUserSessions(ctx context.Context) error {
	return nil
}

// Close releases the Dragonfly connection.
func (s *Store) Close() error {
	if s.rdb != nil {
		_ = s.rdb.Close()
	}
	if c, ok := s.Storage.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
