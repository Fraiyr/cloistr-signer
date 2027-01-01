package storage

import (
	"context"
	"database/sql"
	"log/slog"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
)

// Secrets kept in a column of their own are read in both the current form and
// sealed for their column and row (crypto.SealBound), so that releases of either
// form can run side by side.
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
