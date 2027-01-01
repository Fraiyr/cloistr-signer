import { afterEach, describe, expect, it, vi } from 'vitest';
import apiClient, { ApiRequestError } from './client';

afterEach(() => vi.unstubAllGlobals());

describe('ApiClient errors', () => {
  it('carries the server error code, so the UI can act on key_locked', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(JSON.stringify({ error: 'Your signing key is locked on this server.', code: 'key_locked' }), {
          status: 409,
        }),
      ),
    );
    const err = await apiClient.nostrConnect({ uri: 'nostrconnect://x', key_id: 'k' }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiRequestError);
    expect(err.code).toBe('key_locked');
    expect(err.status).toBe(409);
    expect(err.message).toBe('Your signing key is locked on this server.');
  });

  it('still reads a plain error without a code', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'nope' }), { status: 400 })));
    const err = await apiClient.listKeys().catch((e) => e);
    expect(err).toBeInstanceOf(Error);
    expect(err.message).toBe('nope');
    expect(err.code).toBeUndefined();
  });
});

describe('ApiClient names the account it shows', () => {
  afterEach(() => {
    apiClient.setAccount(null);
    apiClient.setOtherAccountHandler(() => {});
  });

  it('sends the account with every request, and none when nobody is shown', async () => {
    const fetchMock = vi.fn(async (_url: string, _init: RequestInit) => new Response('[]', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    apiClient.setAccount('ann');
    await apiClient.listKeys();
    await apiClient.logout();
    apiClient.setAccount(null);
    await apiClient.listKeys();
    const sent = fetchMock.mock.calls.map(
      ([, init]) => (init.headers as Record<string, string>)['X-Cloistr-Account'],
    );
    expect(sent).toEqual(['ann', 'ann', undefined]);
  });

  it.each([
    ['account_mismatch', 1],
    ['account_required', 1],
    ['key_locked', 0],
  ])('on %s tells the page %i time(s)', async (code, times) => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'x', code }), { status: 409 })));
    const taken = vi.fn();
    apiClient.setOtherAccountHandler(taken);
    await apiClient.createKey({ name: 'k' }).catch(() => {});
    expect(taken).toHaveBeenCalledTimes(times);
  });
});

describe('sign out everywhere', () => {
  it('asks the server to disconnect the apps only when told to', async () => {
    const mock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', mock);
    await apiClient.logoutEverywhere();
    await apiClient.logoutEverywhere(true);
    const urls = (mock.mock.calls as unknown as [string][]).map(([url]) => url);
    expect(urls).toEqual(['/api/v1/users/logout', '/api/v1/users/logout?apps=disconnect']);
  });
});
