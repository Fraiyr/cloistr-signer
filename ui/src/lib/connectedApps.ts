import { ApiRequestError } from '../api/client';
import type { ConnectedApp } from '../types/api';

/** Text an app wrote about itself, fit to show: no control or direction
 * characters that could disguise it, one line, not endless. */
export function clean(text?: string): string {
  return [...(text ?? '').replace(/\s+/g, ' ').replace(/\p{C}/gu, '').trim()].slice(0, 60).join('');
}

/** The owner's label first, then what the app called itself. */
export function appName(app: ConnectedApp): string {
  return clean(app.custom_name) || clean(app.app_name) || 'Unnamed app';
}

export function keyName(app: ConnectedApp): string {
  return app.key.name || `${app.key.pubkey.slice(0, 12)}...`;
}

export function removeQuestion(app: ConnectedApp): string {
  return (
    `Remove ${appName(app)} (${app.user_pubkey.slice(0, 16)}...)?\n\n` +
    `It can no longer use your key "${keyName(app)}". An app you open while signed in here may connect again.`
  );
}

export function removeAllQuestion(count: number): string {
  return (
    `Remove all ${count} apps?\n\n` +
    'None of them can use your keys any more. An app you open while signed in here may connect again.'
  );
}

/** What to say when a removal went wrong. Only a clear refusal means that nothing
 * changed; after a timeout it may have worked. */
export function removeFailed(error: unknown): string {
  const refused = error instanceof ApiRequestError && error.status < 500;
  return refused
    ? `The app still has access: removing it did not work (${error.message}).`
    : 'Removing did not finish. The app may still have access, see the list below.';
}

/** What a grant allows, in words. Methods we have no word for are shown as they
 * are, never left out. */
export function mayDo(app: ConnectedApp): string {
  const methods = app.methods ?? [];
  const kinds = app.allowed_kinds?.length ? ` (kinds ${app.allowed_kinds.join(', ')} only)` : '';
  if (methods.includes('*') || methods.includes('all')) return `Everything: sign, and read and write private messages${kinds}`;
  const words = new Set<string>();
  for (const m of methods) {
    if (m === 'sign_event' || m === 'batch_sign') words.add(`Sign${kinds}`);
    else if (/^(nip04_|nip44_)?encrypt$/.test(m)) words.add('Write private messages');
    else if (/^(nip04_|nip44_)?decrypt$/.test(m)) words.add('Read private messages');
    else if (m === 'cloistr_ecdh_tag') words.add('Find your private group threads');
    else if (!['connect', 'disconnect', 'ping', 'get_public_key', 'get_relays'].includes(m)) words.add(m);
  }
  return [...words].join(', ') || 'See your public key';
}

export function day(iso?: string): string | null {
  const d = iso ? new Date(iso) : null;
  // Go's zero time means that no date was recorded.
  return d && d.getFullYear() > 1970 ? d.toLocaleDateString() : null;
}

export function accessUntil(app: ConnectedApp, now = new Date()): string {
  if (!app.expires_at) return 'No end date';
  return new Date(app.expires_at) <= now ? 'Ended' : (day(app.expires_at) ?? 'Unknown');
}

export function newestFirst(apps: ConnectedApp[]): ConnectedApp[] {
  return [...apps].sort((a, b) => (b.created_at ?? '').localeCompare(a.created_at ?? ''));
}
