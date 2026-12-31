import type { SecurityEvent } from '../types/api';

const WORDS: Record<string, string> = {
  password_changed: 'Password changed',
  account_recovery: 'Account recovered with your private key',
  recovery_on: 'Recovery with your private key turned on',
  recovery_off: 'Recovery with your private key turned off',
  account_locked: 'Account locked for a while after wrong passwords or codes',
  signed_out_everywhere: 'Signed out everywhere',
  mfa_on: 'Two-factor sign-in turned on',
  mfa_off: 'Two-factor sign-in turned off',
  passkey_added: 'Passkey added',
  wallet_added: 'Lightning wallet added',
  wallet_removed: 'Lightning wallet removed',
  key_exported: 'Private key exported',
  key_removed: 'Key removed',
  app_connected: 'App connected',
  app_removed: 'App removed',
  all_apps_removed: 'All apps disconnected',
};

/** An event in words. One we have no words for is shown as it is, never left out. */
export function eventText(e: SecurityEvent): string {
  if (e.type === 'account_recovery' && !e.ok) return 'Somebody tried to recover your account and was refused';
  return (WORDS[e.type] ?? e.type) + (e.ok ? '' : ' (refused)');
}

export interface EventRow {
  text: string;
  refused: boolean;
  at: string;
  count: number;
}

/** Newest first, as they come; the same thing several times in a row on one day is
 * one row with a count. */
export function eventRows(events: SecurityEvent[]): EventRow[] {
  const out: EventRow[] = [];
  for (const e of events) {
    const last = out[out.length - 1];
    const text = eventText(e);
    if (last && last.text === text && new Date(last.at).toDateString() === new Date(e.at).toDateString()) {
      last.count += 1;
      continue;
    }
    out.push({ text, refused: !e.ok, at: e.at, count: 1 });
  }
  return out;
}
