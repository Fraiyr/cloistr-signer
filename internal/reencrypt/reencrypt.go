// Package reencrypt moves every value stored under the server-held
// ENCRYPTION_KEY from an old key to a new one (key rotation), in PostgreSQL.
//
// What it touches -- values written by crypto.Encryptor (local AES-256-GCM):
//
//	signer_keys.encrypted_nsec        "enc:" strings
//	signer_keys.encrypted_nsec_prev   "enc:" strings (the copy kept by a re-wrap)
//	signer_settings.value             "enc:" strings (the signer identity key)
//	signer_frost_shares.encrypted_share  raw nonce||ciphertext bytes, no prefix
//	                                  (legacy dealer/distributed FROST shares)
//	the columns in boundColumns       "enc2:" strings, sealed for their column and
//	                                  row (two-factor secrets, connection strings,
//	                                  Vault tokens of sessions)
//
// The sessions in the cache (CACHE_URL) hold sealed Vault tokens as well: see
// RunCache and OpenCache.
//
// What it leaves alone, by design:
//
//	"vault:"        per-user Vault transit ciphertext (rotated with migrate -rotate)
//	"pbk:", "pbk2:" passphrase-wrapped keys: protected by the user's passphrase,
//	                not by ENCRYPTION_KEY
//	signer_frost_user_shares  Vault transit ciphertext
//	anything else   unprefixed text (legacy plaintext from a keyless run) or
//	                bytes that decrypt under neither key: counted, never written
//
// Safety rules: every value is first decrypted (new key tried first, so a
// rerun skips what is already done; then the old key). A run refuses to write
// if any "enc:" value decrypts under neither key, since that means a wrong old
// key or a damaged row. Each new ciphertext is decrypted back with the new key
// and compared before it is written; each UPDATE is a compare-and-swap on the
// old ciphertext; each table is one transaction. Key material and plaintext
// are never logged or returned.
package reencrypt

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/sessionstore"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Class is what a stored value turned out to be.
type Class string

const (
	Empty         Class = "empty"
	AlreadyNew    Class = "already_new_key"
	OldKey        Class = "old_key"       // re-encrypted (or would be, in dry run)
	Undecryptable Class = "undecryptable" // "enc:" value neither key opens: blocks writes
	Vault         Class = "vault"
	Passphrase    Class = "passphrase"
	Other         Class = "other_untouched" // unprefixed text, or raw bytes neither key opens
)

const frostSharesColumn = "signer_frost_shares.encrypted_share"

// Column counts, by class, for one table column.
type Column struct {
	Name   string
	Counts map[Class]int
	// Rewritten is how many values were actually written (0 in a dry run).
	Rewritten int
}

// Report is the outcome of one run.
type Report struct {
	DryRun  bool
	Columns []*Column
}

// Blocked reports whether any column holds an "enc:" value neither key opens.
func (r *Report) Blocked() bool {
	for _, c := range r.Columns {
		if c.Counts[Undecryptable] > 0 {
			return true
		}
	}
	return false
}

// Unconfirmed reports the ErrUnconfirmedOldKey condition.
func (r *Report) Unconfirmed() bool {
	confirmed, unreadableShares := false, false
	for _, c := range r.Columns {
		if c.Counts[OldKey] > 0 {
			confirmed = true
		}
		if c.Name == frostSharesColumn && c.Counts[Other] > 0 {
			unreadableShares = true
		}
	}
	return !confirmed && unreadableShares
}

func (r *Report) String() string {
	var b strings.Builder
	mode := "APPLY"
	if r.DryRun {
		mode = "DRY RUN (nothing written)"
	}
	fmt.Fprintf(&b, "re-encrypt %s\n", mode)
	order := []Class{OldKey, AlreadyNew, Undecryptable, Vault, Passphrase, Other, Empty}
	for _, c := range r.Columns {
		fmt.Fprintf(&b, "  %-36s", c.Name)
		for _, cl := range order {
			fmt.Fprintf(&b, " %s=%d", cl, c.Counts[cl])
		}
		fmt.Fprintf(&b, " rewritten=%d\n", c.Rewritten)
	}
	if r.Unconfirmed() {
		b.WriteString("FAILED: nothing opened under the old key and FROST shares open under neither key (wrong old key?); nothing was written\n")
	}
	if r.Blocked() {
		b.WriteString("BLOCKED: some encrypted values open under neither key (wrong old key or damaged rows); nothing was written\n")
	}
	return b.String()
}

// ErrBlocked is returned when an apply run finds undecryptable enc: values.
// ErrUnconfirmedOldKey is returned (dry run and apply) when no value opened
// under the old key and some FROST share opens under neither key. Shares have
// no prefix, so a wrong old key looks exactly like that: without this check a
// wrong key passed the old_key=0 check and retiring the real one lost them.
var ErrUnconfirmedOldKey = errors.New("old key not confirmed by any stored value, and FROST shares open under neither key: wrong OLD_ENCRYPTION_KEY?")

var ErrBlocked = errors.New("refusing to write: enc: values that decrypt under neither key")

// Run classifies every value and, unless dryRun, re-encrypts the old-key ones.
// A dry run never writes. An apply run first does a full read-only pass and
// writes nothing if that pass is blocked.
func Run(ctx context.Context, db *sql.DB, oldKey, newKey *crypto.Encryptor, dryRun bool) (*Report, error) {
	if oldKey == nil || newKey == nil {
		return nil, errors.New("both old and new keys are required")
	}
	if sameKey(oldKey, newKey) {
		return nil, errors.New("old and new keys are the same key")
	}
	r := &Reencryptor{db: db, old: oldKey, new: newKey}

	check, err := r.pass(ctx, true)
	if err != nil {
		return nil, err
	}
	if !dryRun && check.Blocked() {
		return check, ErrBlocked
	}
	if check.Unconfirmed() {
		return check, ErrUnconfirmedOldKey
	}
	if dryRun {
		return check, nil
	}
	return r.pass(ctx, false)
}

// sameKey detects old == new by encrypting a probe with one and opening it
// with the other (AES-GCM authenticates, so this only succeeds for one key).
func sameKey(a, b *crypto.Encryptor) bool {
	ct, err := a.EncryptBytes([]byte("reencrypt-probe"))
	if err != nil {
		return false
	}
	_, err = b.DecryptBytes(ct)
	return err == nil
}

// Reencryptor holds the two keys for one run.
type Reencryptor struct {
	db       *sql.DB
	old, new *crypto.Encryptor
}

func (r *Reencryptor) pass(ctx context.Context, dryRun bool) (*Report, error) {
	rep := &Report{DryRun: dryRun}
	steps := []func(context.Context, bool) (*Column, error){
		func(ctx context.Context, d bool) (*Column, error) {
			return r.textColumn(ctx, d, "signer_keys", "id", "encrypted_nsec")
		},
		func(ctx context.Context, d bool) (*Column, error) {
			return r.textColumn(ctx, d, "signer_keys", "id", "encrypted_nsec_prev")
		},
		func(ctx context.Context, d bool) (*Column, error) {
			return r.textColumn(ctx, d, "signer_settings", "key", "value")
		},
		r.frostShares,
	}
	for _, b := range boundColumns {
		steps = append(steps, func(ctx context.Context, d bool) (*Column, error) {
			return r.column(ctx, d, b.table, "id", b.column, boundText(r.old, r.new, b.name))
		})
	}
	for _, step := range steps {
		col, err := step(ctx, dryRun)
		if err != nil {
			return rep, err
		}
		rep.Columns = append(rep.Columns, col)
	}
	return rep, nil
}

// classifyText decides what a TEXT value is and, for old-key values, returns
// the plaintext.
func (r *Reencryptor) classifyText(v sql.NullString) (Class, string) {
	s := v.String
	switch {
	case !v.Valid || s == "":
		return Empty, ""
	case strings.HasPrefix(s, "vault:"):
		return Vault, ""
	case strings.HasPrefix(s, "pbk:"), strings.HasPrefix(s, "pbk2:"):
		return Passphrase, ""
	case !crypto.IsEncrypted(s):
		return Other, ""
	}
	if _, err := r.new.Decrypt(s); err == nil {
		return AlreadyNew, ""
	}
	pt, err := r.old.Decrypt(s)
	if err != nil {
		return Undecryptable, ""
	}
	return OldKey, pt
}

// form is how the values of a column are told apart, made and opened.
type form struct {
	classify func(id string, v sql.NullString) (Class, string)
	seal     func(id, plaintext string) (string, error)
	open     func(id, stored string) (string, error) // of what seal made
}

// boundColumns hold values sealed for their column and row (storage.OpenSecret).
var boundColumns = []struct{ table, column, name string }{
	{"signer_web_accounts", "mfa_secret", storage.SecretMFA},
	{"signer_keys", "bunker_uri", storage.SecretBunkerURI},
	{"signer_frost_shares", "holder_bunker_uri", storage.SecretShareHolder},
	{"signer_sessions", "vault_token", storage.SecretAppSession},
	{"signer_web_sessions", "vault_token", storage.SecretWebSession},
}

// boundText moves sealed values from one key to the other; values that are not
// sealed stay as they are.
func boundText(from, to *crypto.Encryptor, name string) form {
	return form{
		classify: func(id string, v sql.NullString) (Class, string) {
			switch {
			case v.String == "":
				return Empty, ""
			case !crypto.IsBound(v.String):
				return Other, ""
			}
			if _, err := to.OpenBound(name, id, v.String); err == nil {
				return AlreadyNew, ""
			}
			pt, err := from.OpenBound(name, id, v.String)
			if err != nil {
				return Undecryptable, ""
			}
			return OldKey, pt
		},
		seal: func(id, pt string) (string, error) { return to.SealBound(name, id, pt) },
		open: func(id, ct string) (string, error) { return to.OpenBound(name, id, ct) },
	}
}

// openedText writes sealed values readable again.
func openedText(key *crypto.Encryptor, name string) form {
	return form{
		classify: func(id string, v sql.NullString) (Class, string) {
			switch {
			case v.String == "":
				return Empty, ""
			case !crypto.IsBound(v.String):
				return Other, ""
			}
			pt, err := key.OpenBound(name, id, v.String)
			if err != nil {
				return Undecryptable, ""
			}
			return OldKey, pt
		},
		seal: func(_, pt string) (string, error) { return pt, nil },
		open: func(_, stored string) (string, error) { return stored, nil },
	}
}

// checkedFirst runs pass without writing, and then, unless dryRun, for good if
// every sealed value opened.
func checkedFirst(dryRun bool, pass func(dryRun bool) (*Report, error)) (*Report, error) {
	rep, err := pass(true)
	switch {
	case err != nil || dryRun:
		return rep, err
	case rep.Blocked():
		return rep, ErrBlocked
	}
	return pass(false)
}

// OpenSecrets is the way back to a signer that cannot read sealed secrets: it
// writes every value of boundColumns readable again. key is the key the data is
// under now. Nothing is written if any sealed value does not open.
func OpenSecrets(ctx context.Context, db *sql.DB, key *crypto.Encryptor, dryRun bool) (*Report, error) {
	r := &Reencryptor{db: db}
	return checkedFirst(dryRun, func(dryRun bool) (*Report, error) {
		rep := &Report{DryRun: dryRun}
		for _, b := range boundColumns {
			col, err := r.column(ctx, dryRun, b.table, "id", b.column, openedText(key, b.name))
			if err != nil {
				return rep, err
			}
			rep.Columns = append(rep.Columns, col)
		}
		return rep, nil
	})
}

// RunCache does for the sessions in the cache what Run does for the database.
func RunCache(ctx context.Context, url string, oldKey, newKey *crypto.Encryptor, dryRun bool) (*Report, error) {
	return cache(ctx, url, boundText(oldKey, newKey, storage.SecretWebSession), dryRun)
}

// OpenCache does for the sessions in the cache what OpenSecrets does for the
// database.
func OpenCache(ctx context.Context, url string, key *crypto.Encryptor, dryRun bool) (*Report, error) {
	return cache(ctx, url, openedText(key, storage.SecretWebSession), dryRun)
}

func cache(ctx context.Context, url string, f form, dryRun bool) (*Report, error) {
	return checkedFirst(dryRun, func(dryRun bool) (*Report, error) {
		col := &Column{Name: "sessions in the cache", Counts: map[Class]int{}}
		n, err := sessionstore.RewriteVaultTokens(ctx, url, dryRun, func(id, stored string) (string, error) {
			cl, pt := f.classify(id, sql.NullString{String: stored, Valid: true})
			col.Counts[cl]++
			if cl != OldKey {
				return stored, nil
			}
			return f.seal(id, pt)
		})
		col.Rewritten = n
		return &Report{DryRun: dryRun, Columns: []*Column{col}}, err
	})
}

// textColumn handles one TEXT column of "enc:" strings, one transaction.
func (r *Reencryptor) textColumn(ctx context.Context, dryRun bool, table, idCol, col string) (*Column, error) {
	return r.column(ctx, dryRun, table, idCol, col, form{
		classify: func(_ string, v sql.NullString) (Class, string) { return r.classifyText(v) },
		seal:     func(_, pt string) (string, error) { return r.new.Encrypt(pt) },
		open:     func(_, ct string) (string, error) { return r.new.Decrypt(ct) },
	})
}

// column moves one TEXT column to its new form, one transaction.
func (r *Reencryptor) column(ctx context.Context, dryRun bool, table, idCol, col string, f form) (*Column, error) {
	out := &Column{Name: table + "." + col, Counts: map[Class]int{}}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	// Lock the rows so nothing changes them between read and write.
	q := fmt.Sprintf(`SELECT %s, %s FROM %s ORDER BY %s FOR UPDATE`, idCol, col, table, idCol)
	if dryRun {
		q = fmt.Sprintf(`SELECT %s, %s FROM %s ORDER BY %s`, idCol, col, table, idCol)
	}
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", out.Name, err)
	}
	type todo struct{ id, oldCT, pt string }
	var work []todo
	for rows.Next() {
		var id string
		var v sql.NullString
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan %s: %w", out.Name, err)
		}
		cl, pt := f.classify(id, v)
		out.Counts[cl]++
		if cl == OldKey {
			work = append(work, todo{id, v.String, pt})
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if dryRun || len(work) == 0 {
		return out, nil
	}

	upd := fmt.Sprintf(`UPDATE %s SET %s = $1 WHERE %s = $2 AND %s = $3`, table, col, idCol, col)
	for _, w := range work {
		ct, err := f.seal(w.id, w.pt)
		if err != nil {
			return nil, fmt.Errorf("encrypt %s row: %w", out.Name, err)
		}
		if back, err := f.open(w.id, ct); err != nil || back != w.pt {
			return nil, fmt.Errorf("%s: new ciphertext failed its decrypt-back check; nothing committed", out.Name)
		}
		res, err := tx.ExecContext(ctx, upd, ct, w.id, w.oldCT)
		if err != nil {
			return nil, fmt.Errorf("update %s: %w", out.Name, err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, fmt.Errorf("%s: a row changed during the run; nothing committed, rerun", out.Name)
		}
		out.Rewritten++
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit %s: %w", out.Name, err)
	}
	return out, nil
}

// frostShares handles signer_frost_shares.encrypted_share: raw AES-GCM bytes
// with no prefix, so the only test is which key opens them.
func (r *Reencryptor) frostShares(ctx context.Context, dryRun bool) (*Column, error) {
	out := &Column{Name: frostSharesColumn, Counts: map[Class]int{}}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	q := `SELECT id, encrypted_share FROM signer_frost_shares ORDER BY id FOR UPDATE`
	if dryRun {
		q = `SELECT id, encrypted_share FROM signer_frost_shares ORDER BY id`
	}
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", out.Name, err)
	}
	type todo struct {
		id        string
		oldCT, pt []byte
	}
	var work []todo
	for rows.Next() {
		var id string
		var v []byte
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan %s: %w", out.Name, err)
		}
		switch {
		case len(v) == 0:
			out.Counts[Empty]++
		case bytes.HasPrefix(v, []byte("vault:")):
			out.Counts[Vault]++
		default:
			if _, err := r.new.DecryptBytes(v); err == nil {
				out.Counts[AlreadyNew]++
			} else if pt, err := r.old.DecryptBytes(v); err == nil {
				out.Counts[OldKey]++
				work = append(work, todo{id, v, pt})
			} else {
				// No prefix to say it was ever encrypted: could be a share
				// stored raw by a keyless signer. Reported, never written.
				out.Counts[Other]++
			}
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if dryRun || len(work) == 0 {
		return out, nil
	}
	for _, w := range work {
		ct, err := r.new.EncryptBytes(w.pt)
		if err != nil {
			return nil, fmt.Errorf("encrypt %s row: %w", out.Name, err)
		}
		if back, err := r.new.DecryptBytes(ct); err != nil || !bytes.Equal(back, w.pt) {
			return nil, fmt.Errorf("%s: new ciphertext failed its decrypt-back check; nothing committed", out.Name)
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE signer_frost_shares SET encrypted_share = $1 WHERE id = $2 AND encrypted_share = $3`,
			ct, w.id, w.oldCT)
		if err != nil {
			return nil, fmt.Errorf("update %s: %w", out.Name, err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, fmt.Errorf("%s: a row changed during the run; nothing committed, rerun", out.Name)
		}
		out.Rewritten++
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit %s: %w", out.Name, err)
	}
	return out, nil
}
