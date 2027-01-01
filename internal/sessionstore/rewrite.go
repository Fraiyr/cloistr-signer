package sessionstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// RewriteVaultTokens hands the Vault token of every session in the cache at url,
// as stored, to change and stores what it returns, unless dryRun. It is for
// cmd/reencrypt. Everything else in a session, and its life, stays; one that
// changes meanwhile is read again. An error of change ends the run.
func RewriteVaultTokens(ctx context.Context, url string, dryRun bool, change func(id, stored string) (string, error)) (rewritten int, err error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return 0, errors.New("invalid CACHE_URL") // the cause would show the password
	}
	rdb := redis.NewClient(opts)
	defer rdb.Close()
	one := func(key string) error {
		return rdb.Watch(ctx, func(tx *redis.Tx) error {
			data, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return nil // ended meanwhile
			}
			if err != nil {
				return err
			}
			record := map[string]json.RawMessage{} // keeps fields this build does not know
			var stored string
			if err := json.Unmarshal(data, &record); err != nil {
				return fmt.Errorf("unreadable session: %w", err)
			}
			if raw, ok := record["vault_token"]; ok {
				if err := json.Unmarshal(raw, &stored); err != nil {
					return fmt.Errorf("unreadable session: %w", err)
				}
			}
			next, err := change(strings.TrimPrefix(key, sessPrefix), stored)
			if err != nil || next == stored || dryRun {
				return err
			}
			if record["vault_token"], err = json.Marshal(next); err != nil {
				return err
			}
			if data, err = json.Marshal(record); err != nil {
				return err
			}
			if _, err = tx.TxPipelined(ctx, func(p redis.Pipeliner) error {
				p.Set(ctx, key, data, redis.KeepTTL)
				return nil
			}); err == nil {
				rewritten++
			}
			return err
		}, key)
	}
	seen := map[string]bool{} // SCAN may name a key twice
	for it := rdb.Scan(ctx, 0, sessPrefix+"*", 500).Iterator(); ; {
		if !it.Next(ctx) {
			return rewritten, it.Err()
		}
		key := it.Val()
		if seen[key] {
			continue
		}
		seen[key] = true
		err := one(key)
		for try := 0; errors.Is(err, redis.TxFailedErr) && try < 10; try++ {
			time.Sleep(10 * time.Millisecond)
			err = one(key)
		}
		if err != nil {
			return rewritten, err
		}
	}
}
