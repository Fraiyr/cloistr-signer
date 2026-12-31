import { ApiRequestError } from '../api/client';
import type { ConnectedApp } from '../types/api';

/** Text an app wrote about itself, fit to show: no control or direction
 * characters that could disguise it, one line, not endless. */
export function clean(text?: string): string {
  return [...(text ?? '').replace(/\s+/g, ' ').replace(/\p{C}/gu, '').trim()].slice(0, 60).join('');
}

/** The owner's label first, then the Cloistr address we know it by, then what the
 * app called itself. */
export function appName(app: ConnectedApp): string {
  return clean(app.custom_name) || app.approved_from || clean(app.app_name) || 'Unnamed app';
}

/** One row of the page: a single app, or all connections of one Cloistr page to
 * one key. */
export interface AppRowData {
  id: string;
  apps: ConnectedApp[];
  /** The newest connection stands for the row, with everything any of them may do. */
  shown: ConnectedApp;
}

function later(a?: string, b?: string): string | undefined {
  return (a ?? '') > (b ?? '') ? a : b;
}

/** Newest first. Only `approved_from` groups: a name or address is the app's own
 * claim, and a stranger could hide in the row of an app it imitates. */
export function rows(apps: ConnectedApp[]): AppRowData[] {
  const byId = new Map<string, AppRowData>();
  for (const app of newestFirst(apps)) {
    const id = `${app.key.id}:${app.approved_from ? `from:${app.approved_from}` : app.user_pubkey}`;
    const row = byId.get(id);
    if (!row) {
      byId.set(id, { id, apps: [app], shown: { ...app } });
      continue;
    }
    row.apps.push(app);
    row.shown.methods = [...new Set([...(row.shown.methods ?? []), ...(app.methods ?? [])])];
    row.shown.last_used_at = later(row.shown.last_used_at, app.last_used_at);
  }
  return [...byId.values()];
}

export function mayDoEverything(app: ConnectedApp): boolean {
  return (app.methods ?? []).some((m) => m === '*' || m === 'all');
}

export function keyName(app: ConnectedApp): string {
  return app.key.name || `${app.key.pubkey.slice(0, 12)}...`;
}

export function removeQuestion(row: AppRowData): string {
  const app = row.shown;
  const which = app.approved_from ? '' : ` (${app.user_pubkey.slice(0, 16)}...)`;
  return (
    `Remove ${appName(app)}${which}?\n\n` +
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
  if (mayDoEverything(app)) return `Everything: sign, and read and write private messages${kinds}`;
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

/** Why connected apps can go quiet: a key made at sign-up is locked with the
 * password, and only a kept sign-in opens it again after a restart. */
export const APPS_AFTER_UPDATE =
  'When we update Cloistr, a key made at sign-up is locked again, and apps cannot use it until you sign in ' +
  'with your password. To keep your apps working, choose "Until I sign out" when you sign in.';

export function everywhereFailed(error: unknown, disconnectApps: boolean): string {
  // The server got as far as it could and says how many apps are left.
  if (error instanceof ApiRequestError && error.code === 'apps_left') return error.message;
  return disconnectApps
    ? 'Not everything worked: you may still be signed in elsewhere, and some apps may still have access. Please try again.'
    : 'Signing out everywhere did not work, so you may still be signed in elsewhere. Please try again.';
}

export function day(iso?: string): string | null {
  const d = iso ? new Date(iso) : null;
  // Go's zero time means that no date was recorded.
  return d && d.getFullYear() > 1970 ? d.toLocaleDateString() : null;
}

export function accessUntil(app: ConnectedApp, now = new Date()): string {
  if (app.with_sign_in) return 'You sign out';
  if (!app.expires_at) return 'No end date';
  return new Date(app.expires_at) <= now ? 'Ended' : (day(app.expires_at) ?? 'Unknown');
}

export function newestFirst(apps: ConnectedApp[]): ConnectedApp[] {
  return [...apps].sort((a, b) => (b.created_at ?? '').localeCompare(a.created_at ?? ''));
}
