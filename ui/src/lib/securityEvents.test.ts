import { describe, expect, it } from 'vitest';
import { eventRows, eventText } from './securityEvents';

const at = (type: string, when: string, ok = true) => ({ type, ok, at: when });

describe('recent security events', () => {
  // Every type the server writes: internal/storage/security_event.go.
  it.each(['password_changed', 'account_recovery', 'recovery_on', 'recovery_off', 'account_locked', 'signed_out_everywhere', 'mfa_on', 'mfa_off', 'passkey_added', 'wallet_added', 'wallet_removed', 'key_exported', 'key_removed', 'app_connected', 'app_removed', 'all_apps_removed'])('has words for %s', (type) => {
    expect(eventText(at(type, ''))).not.toContain('_');
  });

  it('shows one it does not know rather than hide it, and says when something was refused', () => {
    expect(eventText(at('something_new', ''))).toBe('something_new');
    expect(eventText(at('account_recovery', '', false))).toMatch(/tried .* refused/);
  });

  it('puts the same thing in a row on one day into one row', () => {
    const rows = eventRows([
      at('app_removed', '2026-12-31T12:02:00Z'),
      at('app_removed', '2026-12-31T12:01:00Z'),
      at('mfa_on', '2026-12-31T12:00:00Z'),
      at('app_removed', '2026-12-29T12:00:00Z'),
    ]);
    expect(rows.map((r) => [r.text, r.count, r.at.slice(0, 10)])).toEqual([
      ['App removed', 2, '2026-12-31'],
      ['Two-factor sign-in turned on', 1, '2026-12-31'],
      ['App removed', 1, '2026-12-29'],
    ]);
  });
});
