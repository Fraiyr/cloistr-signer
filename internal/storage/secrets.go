package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
)

// Secrets kept in a column of their own are stored sealed for their column and row
// (crypto.SealBound). A value from before that is read as it is, and sealed by the
// next write of its row or by SealStoredSecrets.
//
// The names go into the seal. They never change, whatever a table is called.
const (
	SecretMFA         = "signer_web_accounts.mfa_secret"
	SecretBunkerURI   = "signer_keys.bunker_uri"
	SecretShareHolder = "signer_frost_shares.holder_bunker_uri"
	SecretAppSession  = "signer_sessions.vault_token"
	SecretWebSession  = "signer_web_sessions.vault_token"
)

// SecretHolder is a store that can read sealed secrets once it has the key. Set
// it before the store is used by more than one goroutine.
type SecretHolder interface {
	SetEncryptor(*crypto.Encryptor)
}

// OpenSecret returns the secret in a stored value. One that cannot be opened
// stays as it is stored: a full write of the row then loses nothing, and the
// sealed text serves nobody as a secret (see auth.ValidateMFACode).
func OpenSecret(enc *crypto.Encryptor, name, rowID, value string) string {
	if !crypto.IsBound(value) {
		return value
	}
	if enc != nil {
		if secret, err := enc.OpenBound(name, rowID, value); err == nil {
			return secret
		}
	}
	slog.Error("a stored secret cannot be opened (wrong ENCRYPTION_KEY, or moved from another row?)", "secret", name, "row", rowID)
	return value
}

// SealSecret returns the form in which a secret is stored. What is sealed already
// (it could not be opened, see OpenSecret) stays as it is. Without a key, in
// tests and tools, nothing is sealed.
func SealSecret(enc *crypto.Encryptor, name, rowID, secret string) string {
	if secret == "" || enc == nil || crypto.IsBound(secret) {
		return secret
	}
	sealed, err := enc.SealBound(name, rowID, secret)
	if err != nil { // no randomness; the next pass of SealStoredSecrets tries again
		slog.Error("a secret could not be sealed", "secret", name, "row", rowID, "error", err)
		return secret
	}
	return sealed
}

// SecretSealer seals the secrets that were stored before. It may run on several
// replicas at once, and again: left counts values that changed meanwhile.
type SecretSealer interface {
	// webSessions: the web sessions of the database too. Not where they are kept
	// in a cache: what the table holds then is old, and stays untouched.
	SealStoredSecrets(ctx context.Context, webSessions bool) (sealed, left int, err error)
}

func (ps *PostgresStorage) SealStoredSecrets(ctx context.Context, webSessions bool) (sealed, left int, err error) {
	return sealStored(ctx, ps.db, ps.secrets, func(n int) string { return fmt.Sprintf("$%d", n) }, "signer_sessions", webSessions)
}

func (ss *SQLiteStorage) SealStoredSecrets(ctx context.Context, webSessions bool) (sealed, left int, err error) {
	return sealStored(ctx, ss.db, ss.secrets, func(int) string { return "?" }, "signer_nip46_sessions", webSessions)
}

func sealStored(ctx context.Context, db *sql.DB, enc *crypto.Encryptor, ph func(int) string, appSessions string, webSessions bool) (sealed, left int, err error) {
	if enc == nil {
		return 0, 0, errors.New("no key to seal with")
	}
	cells := [][3]string{
		{"signer_web_accounts", "mfa_secret", SecretMFA},
		{"signer_keys", "bunker_uri", SecretBunkerURI},
		{"signer_frost_shares", "holder_bunker_uri", SecretShareHolder},
		{appSessions, "vault_token", SecretAppSession},
	}
	if webSessions {
		cells = append(cells, [3]string{"signer_web_sessions", "vault_token", SecretWebSession})
	}
	for _, c := range cells {
		table, column, name := c[0], c[1], c[2]
		rows, err := db.QueryContext(ctx, `SELECT id, `+column+` FROM `+table+` WHERE `+column+` <> '' AND `+column+` NOT LIKE '`+crypto.BoundPrefix+`%'`)
		if err != nil {
			return sealed, left, fmt.Errorf("read %s: %w", name, err)
		}
		var found [][2]string
		for rows.Next() {
			var v [2]string
			if err := rows.Scan(&v[0], &v[1]); err != nil {
				_ = rows.Close()
				return sealed, left, fmt.Errorf("read %s: %w", name, err)
			}
			found = append(found, v)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return sealed, left, fmt.Errorf("read %s: %w", name, err)
		}
		for _, v := range found {
			// Only if the row still holds what was read.
			res, err := db.ExecContext(ctx, `UPDATE `+table+` SET `+column+` = `+ph(1)+` WHERE id = `+ph(2)+` AND `+column+` = `+ph(3),
				SealSecret(enc, name, v[0], v[1]), v[0], v[1])
			if err != nil {
				return sealed, left, fmt.Errorf("seal %s: %w", name, err)
			}
			if n, _ := res.RowsAffected(); n == 1 {
				sealed++
			} else {
				left++
			}
		}
	}
	return sealed, left, nil
}

func (ps *PostgresStorage) SetEncryptor(enc *crypto.Encryptor) { ps.secrets = enc }
func (ss *SQLiteStorage) SetEncryptor(enc *crypto.Encryptor)   { ss.secrets = enc }

// storedVaultToken returns a web session's token as stored, if it is the given
// one; otherwise a text no row holds. Sealed tokens cannot be compared in SQL.
func storedVaultToken(row *sql.Row, enc *crypto.Encryptor, id, token string) string {
	var stored sql.NullString
	if err := row.Scan(&stored); err != nil || OpenSecret(enc, SecretWebSession, id, stored.String) != token {
		return "no such token"
	}
	return stored.String
}

func (ps *PostgresStorage) storedVaultToken(ctx context.Context, id, token string) string {
	return storedVaultToken(ps.db.QueryRowContext(ctx, `SELECT vault_token FROM signer_web_sessions WHERE id = $1`, id), ps.secrets, id, token)
}

func (ss *SQLiteStorage) storedVaultToken(ctx context.Context, id, token string) string {
	return storedVaultToken(ss.db.QueryRowContext(ctx, `SELECT vault_token FROM signer_web_sessions WHERE id = ?`, id), ss.secrets, id, token)
}
