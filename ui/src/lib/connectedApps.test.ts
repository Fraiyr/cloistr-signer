import { afterEach, describe, expect, it, vi } from 'vitest';
import apiClient, { ApiRequestError } from '../api/client';
import type { ConnectedApp, Key } from '../types/api';
import { accessUntil, appName, clean, day, everywhereFailed, mayDo, newestFirst, removeFailed, removeQuestion, rows } from './connectedApps';

afterEach(() => vi.unstubAllGlobals());

const key = { id: 'k1', name: 'main', pubkey: 'aa' } as Key;
const app = (over: Partial<ConnectedApp> = {}): ConnectedApp => ({ user_pubkey: 'bb', methods: ['*'], key, ...over });

function serve(routes: Record<string, () => Response>) {
  const mock = vi.fn(async (url: string, init?: RequestInit) => {
    const hit = routes[`${init?.method ?? 'GET'} ${url}`];
    // What the server answers on a route it does not have: the web page.
    return hit ? hit() : new Response('<!DOCTYPE html>', { status: 200 });
  });
  vi.stubGlobal('fetch', mock);
  return mock;
}
const json = (v: unknown) => () => new Response(JSON.stringify(v), { status: 200 });

describe('connected apps come from the grants on each key', () => {
  it('lists the apps of every key', async () => {
    serve({
      'GET /api/v1/keys': json([key, { ...key, id: 'k2' }]),
      'GET /api/v1/keys/k1/permissions': json([{ user_pubkey: 'x', methods: ['*'] }]),
      'GET /api/v1/keys/k2/permissions': json([{ user_pubkey: 'y', methods: ['*'] }]),
    });
    const got = await apiClient.listApps();
    expect(got.map((a) => [a.key.id, a.user_pubkey])).toEqual([['k1', 'x'], ['k2', 'y']]);
  });

  it('fails when one key cannot be read, rather than show a shorter list', async () => {
    serve({
      'GET /api/v1/keys': json([key, { ...key, id: 'k2' }]),
      'GET /api/v1/keys/k1/permissions': json([]),
      'GET /api/v1/keys/k2/permissions': () => new Response('{"error":"down"}', { status: 500 }),
    });
    await expect(apiClient.listApps()).rejects.toThrow('down');
  });

  it('removes one app from one key', async () => {
    const mock = serve({ 'DELETE /api/v1/keys/k1/permissions/bb': () => new Response(null, { status: 204 }) });
    await apiClient.revokeApp('k1', 'bb');
    expect(mock).toHaveBeenCalledTimes(1);
  });
});

describe('what a row says', () => {
  it('prefers the own label, and never leaves the name empty', () => {
    expect(appName(app({ custom_name: 'Mine', app_name: 'Theirs' }))).toBe('Mine');
    expect(appName(app({ app_name: 'Theirs' }))).toBe('Theirs');
    expect(appName(app())).toBe('Unnamed app');
  });

  it('shows no disguised or endless names', () => {
    expect(clean('  Cloistr\u202Eliam\u200B \n\t Drive\u0000 ')).toBe('Cloistrliam Drive');
    expect([...clean('\u{1F600}'.repeat(100))]).toHaveLength(60);
    expect(appName(app({ custom_name: '\u200B', app_name: ' \u202E ' }))).toBe('Unnamed app');
  });

  it('claims that access remains only after a clear refusal', () => {
    expect(removeFailed(new ApiRequestError('key not found', 404))).toMatch(/still has access.*key not found/);
    for (const e of [new ApiRequestError('HTTP 504', 504), new TypeError('Failed to fetch')]) {
      expect(removeFailed(e)).toMatch(/may still have access/);
    }
  });

  it('says what the app may do', () => {
    expect(mayDo(app({ methods: ['all'] }))).toMatch(/^Everything/);
    expect(mayDo(app({ methods: ['cloistr_ecdh_tag'] }))).toBe('Find your private group threads');
    expect(mayDo(app())).toMatch(/^Everything/);
    expect(mayDo(app({ methods: ['sign_event', 'nip44_decrypt'], allowed_kinds: [1, 7] }))).toBe(
      'Sign (kinds 1, 7 only), Read private messages',
    );
    expect(mayDo(app({ methods: ['some_new_method'] }))).toBe('some_new_method');
    expect(mayDo(app({ methods: null }))).toBe('See your public key');
  });

  it('tells ended, dated and open-ended access apart', () => {
    const now = new Date('2026-12-31T00:00:00Z');
    expect(accessUntil(app(), now)).toBe('No end date');
    expect(accessUntil(app({ expires_at: '2026-12-30T00:00:00Z' }), now)).toBe('Ended');
    expect(accessUntil(app({ expires_at: '2027-01-30T12:00:00Z' }), now)).toBe(day('2027-01-30T12:00:00Z'));
    expect(day('0001-01-01T00:00:00Z')).toBeNull();
  });

  it('puts all connections of one Cloistr page to one key into one row', () => {
    const from = (host: string, n: number, over: Partial<ConnectedApp> = {}) =>
      app({ approved_from: host, user_pubkey: `p${n}`, methods: ['sign_event'], created_at: `2026-12-0${n}`, last_used_at: `2026-12-1${9 - n}`, ...over });
    const got = rows([
      from('tasks.cloistr.xyz', 1),
      from('tasks.cloistr.xyz', 3, { methods: ['nip44_decrypt'] }),
      from('mail.cloistr.xyz', 2),
      from('tasks.cloistr.xyz', 4, { key: { ...key, id: 'k2' } }),
    ]);
    expect(got.map((r) => [appName(r.shown), r.shown.key.id, r.apps.length])).toEqual([
      ['tasks.cloistr.xyz', 'k2', 1],
      ['tasks.cloistr.xyz', 'k1', 2],
      ['mail.cloistr.xyz', 'k1', 1],
    ]);
    expect(mayDo(got[1].shown)).toBe('Read private messages, Sign');
    expect(got[1].shown.last_used_at).toBe('2026-12-18');
    expect(removeQuestion(got[1])).toMatch(/^Remove tasks\.cloistr\.xyz\?/);
  });

  it('never puts an app into the row of a Cloistr page it imitates', () => {
    const real = app({ approved_from: 'mail.cloistr.xyz', user_pubkey: 'a' });
    const fake = app({ app_name: 'mail.cloistr.xyz', app_url: 'https://mail.cloistr.xyz', user_pubkey: 'b' });
    expect(rows([real, fake])).toHaveLength(2);
  });

  it('says that a Cloistr page keeps access until the sign-out', () => {
    expect(accessUntil(app({ with_sign_in: true, expires_at: '2027-01-30T12:00:00Z' }))).toBe('You sign out');
  });

  it('puts the newest connection first', () => {
    const got = newestFirst([app({ created_at: '2026-01-01' }), app({ created_at: '2026-12-01' })]);
    expect(got[0].created_at).toBe('2026-12-01');
  });
});

describe('sign out everywhere that did not finish', () => {
  it('passes on how many apps are left, and otherwise says what may still be open', () => {
    expect(everywhereFailed(new ApiRequestError('12 are left', 409, 'apps_left'), true)).toBe('12 are left');
    expect(everywhereFailed(new Error('down'), true)).toContain('some apps may still have access');
    expect(everywhereFailed(new Error('down'), false)).not.toContain('apps');
  });
});
