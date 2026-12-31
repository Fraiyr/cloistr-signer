package storage

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"
)

// SecurityEvent is one thing that happened to an account's safety, kept for its
// owner to see. It says what and when, and no more: no address, no app, no key.
type SecurityEvent struct {
	Type string    `json:"type"`
	OK   bool      `json:"ok"` // false: it was tried and refused
	At   time.Time `json:"at"`
}

const (
	SecurityPasswordChanged  = "password_changed"
	SecurityRecovery         = "account_recovery"
	SecurityRecoveryOn       = "recovery_on"
	SecurityRecoveryOff      = "recovery_off"
	SecurityLocked           = "account_locked"
	SecurityEverywhere       = "signed_out_everywhere"
	SecurityMFAOn            = "mfa_on"
	SecurityMFAOff           = "mfa_off"
	SecurityPasskeyAdded     = "passkey_added"
	SecurityWalletAdded      = "wallet_added"
	SecurityWalletRemoved    = "wallet_removed"
	SecurityKeyExported      = "key_exported"
	SecurityKeyRemoved       = "key_removed"
	SecurityAppConnected     = "app_connected"
	SecurityAppRemoved       = "app_removed"
	SecurityAppsDisconnected = "all_apps_removed"
)

// SecurityEventsKept is how long security events are kept and shown.
const SecurityEventsKept = 90 * 24 * time.Hour

// ---- memory ----

type memorySecurityEvent struct {
	userID string
	SecurityEvent
}

func (m *MemoryStorage) RecordSecurityEvent(_ context.Context, userID, typ string, ok bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.users[userID]; !exists {
		return ErrUserNotFound
	}
	m.securityEvents = append(m.securityEvents, memorySecurityEvent{userID, SecurityEvent{Type: typ, OK: ok, At: time.Now()}})
	return nil
}

func (m *MemoryStorage) ListSecurityEvents(_ context.Context, userID string, limit int) ([]SecurityEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []SecurityEvent{}
	for _, e := range slices.Backward(m.securityEvents) {
		if e.userID == userID && len(out) < limit && time.Since(e.At) < SecurityEventsKept {
			out = append(out, e.SecurityEvent)
		}
	}
	slices.SortStableFunc(out, func(a, b SecurityEvent) int { return cmp.Compare(b.At.UnixNano(), a.At.UnixNano()) })
	return out, nil
}

func (m *MemoryStorage) DeleteSecurityEventsBefore(_ context.Context, t time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	before := len(m.securityEvents)
	m.securityEvents = slices.DeleteFunc(m.securityEvents, func(e memorySecurityEvent) bool { return e.At.Before(t) })
	return int64(before - len(m.securityEvents)), nil
}

// ---- SQL: Postgres and SQLite share the statements, as the session seals do ----

func (q sqlSeals) recordSecurityEvent(ctx context.Context, userID, typ string, ok bool) error {
	_, err := q.db.ExecContext(ctx, fmt.Sprintf(
		`INSERT INTO signer_security_events (user_id, type, ok, at) VALUES (%s, %s, %s, %s)`, q.ph(1), q.ph(2), q.ph(3), q.ph(4)),
		userID, typ, ok, q.fmtT(time.Now()))
	return err
}

func (q sqlSeals) listSecurityEvents(ctx context.Context, userID string, limit int) ([]SecurityEvent, error) {
	rows, err := q.db.QueryContext(ctx, fmt.Sprintf(
		`SELECT type, ok, at FROM signer_security_events WHERE user_id = %s AND at > %s ORDER BY at DESC, id DESC LIMIT %s`, q.ph(1), q.ph(2), q.ph(3)),
		userID, q.fmtT(time.Now().Add(-SecurityEventsKept)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityEvent{}
	for rows.Next() {
		var e SecurityEvent
		var at any
		if err := rows.Scan(&e.Type, &e.OK, &at); err != nil {
			return nil, err
		}
		if e.At, err = q.scanT(at); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (q sqlSeals) deleteSecurityEventsBefore(ctx context.Context, t time.Time) (int64, error) {
	res, err := q.db.ExecContext(ctx, `DELETE FROM signer_security_events WHERE at < `+q.ph(1), q.fmtT(t))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (ps *PostgresStorage) RecordSecurityEvent(ctx context.Context, userID, typ string, ok bool) error {
	return ps.seals().recordSecurityEvent(ctx, userID, typ, ok)
}
func (ps *PostgresStorage) ListSecurityEvents(ctx context.Context, userID string, limit int) ([]SecurityEvent, error) {
	return ps.seals().listSecurityEvents(ctx, userID, limit)
}
func (ps *PostgresStorage) DeleteSecurityEventsBefore(ctx context.Context, t time.Time) (int64, error) {
	return ps.seals().deleteSecurityEventsBefore(ctx, t)
}

func (ss *SQLiteStorage) RecordSecurityEvent(ctx context.Context, userID, typ string, ok bool) error {
	return ss.seals().recordSecurityEvent(ctx, userID, typ, ok)
}
func (ss *SQLiteStorage) ListSecurityEvents(ctx context.Context, userID string, limit int) ([]SecurityEvent, error) {
	return ss.seals().listSecurityEvents(ctx, userID, limit)
}
func (ss *SQLiteStorage) DeleteSecurityEventsBefore(ctx context.Context, t time.Time) (int64, error) {
	return ss.seals().deleteSecurityEventsBefore(ctx, t)
}
