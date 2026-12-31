import { describe, expect, it } from 'vitest';
import { eventText } from './securityEvents';

const at = (type: string, when: string, ok = true) => ({ type, ok, at: when });

describe('recent security events', () => {
  // Every type the server writes: internal/storage/security_event.go.
  it.each(['password_changed', 'account_recovery', 'recovery_on', 'recovery_off', 'account_locked', 'signed_out_everywhere', 'mfa_on', 'mfa_off', 'passkey_added', 'wallet_added', 'wallet_removed', 'key_exported', 'key_removed', 'key_added', 'app_connected', 'app_removed', 'all_apps_removed'])('has words for %s', (type) => {
    expect(eventText(at(type, ''))).not.toContain('_');
  });

  it('shows one it does not know rather than hide it, and says when something was refused', () => {
    expect(eventText(at('something_new', ''))).toBe('something_new');
    expect(eventText(at('account_recovery', '', false))).toMatch(/tried .* refused/);
  });
});
