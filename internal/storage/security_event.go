package storage

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// SecurityEvent is one thing that happened to an account's safety, kept for its
// owner to see. It says what and when, and no more: no address, no app, no key.
//
// The same thing on one day (UTC) is listed once, with how often it happened, so
// that nobody inside can push an event out of sight by repeating another.
type SecurityEvent struct {
	Type  string    `json:"type"`
	OK    bool      `json:"ok"` // false: it was tried and refused
	At    time.Time `json:"at"` // the last time that day
	Count int       `json:"count"`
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
	type day struct {
		date, typ string
		ok        bool
	}
	at := map[day]int{}
	out := []SecurityEvent{}
	for _, e := range slices.Backward(m.securityEvents) { // newest first
		if e.userID != userID || time.Since(e.At) >= SecurityEventsKept {
			continue
		}
		d := day{e.At.UTC().Format(time.DateOnly), e.Type, e.OK}
		if i, seen := at[d]; seen {
			out[i].Count++
			continue
		}
		at[d] = len(out)
		e.Count = 1
		out = append(out, e.SecurityEvent)
	}
	return out[:min(limit, len(out))], nil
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

// day is the SQL for the UTC date of an event.
func (q sqlSeals) listSecurityEvents(ctx context.Context, day, userID string, limit int) ([]SecurityEvent, error) {
	rows, err := q.db.QueryContext(ctx, fmt.Sprintf(
		`SELECT type, ok, MAX(at), COUNT(*) FROM signer_security_events WHERE user_id = %s AND at > %s
		 GROUP BY `+day+`, type, ok ORDER BY MAX(at) DESC, MAX(id) DESC LIMIT %s`, q.ph(1), q.ph(2), q.ph(3)),
		userID, q.fmtT(time.Now().Add(-SecurityEventsKept)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityEvent{}
	for rows.Next() {
		var e SecurityEvent
		var at any
		if err := rows.Scan(&e.Type, &e.OK, &at, &e.Count); err != nil {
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
	return ps.seals().listSecurityEvents(ctx, `(at AT TIME ZONE 'UTC')::date`, userID, limit)
}
func (ps *PostgresStorage) DeleteSecurityEventsBefore(ctx context.Context, t time.Time) (int64, error) {
	return ps.seals().deleteSecurityEventsBefore(ctx, t)
}

func (ss *SQLiteStorage) RecordSecurityEvent(ctx context.Context, userID, typ string, ok bool) error {
	return ss.seals().recordSecurityEvent(ctx, userID, typ, ok)
}
func (ss *SQLiteStorage) ListSecurityEvents(ctx context.Context, userID string, limit int) ([]SecurityEvent, error) {
	return ss.seals().listSecurityEvents(ctx, `substr(at, 1, 10)`, userID, limit)
}
func (ss *SQLiteStorage) DeleteSecurityEventsBefore(ctx context.Context, t time.Time) (int64, error) {
	return ss.seals().deleteSecurityEventsBefore(ctx, t)
}
