import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import apiClient, { ApiRequestError } from '../api/client';
import { useSignerAuth } from '../hooks/useSignerAuth';
import type { ConnectedApp } from '../types/api';
import {
  APPS_AFTER_UPDATE,
  accessUntil,
  appName,
  clean,
  day,
  keyName,
  mayDo,
  mayDoEverything,
  removeAllQuestion,
  removeFailed,
  removeQuestion,
  rows,
  type AppRowData,
} from '../lib/connectedApps';

export function AppsPage() {
  const queryClient = useQueryClient();

  const {
    data: apps,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ['apps'],
    queryFn: () => apiClient.listApps(),
  });

  const revokeMutation = useMutation({
    // One after the other; the first failure ends it and the list shows the rest.
    mutationFn: async (remove: ConnectedApp[]) => {
      for (const app of remove) await apiClient.revokeApp(app.key.id, app.user_pubkey);
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['apps'] }),
  });

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Connected Apps</h1>
      </div>

      <ConnectAppForm />

      {revokeMutation.isError && (
        <div className="auth-error" role="alert">
          {removeFailed(revokeMutation.error)}
        </div>
      )}

      {isLoading ? (
        <div className="loading-container">
          <div className="spinner" />
        </div>
      ) : error || !apps ? (
        <div className="card" role="alert">
          <p>
            Your connected apps could not be loaded, so this page cannot say which apps have access
            {error ? ` (${(error as Error).message})` : ''}.
          </p>
          <button type="button" className="btn btn-secondary" onClick={() => void refetch()}>
            Try again
          </button>
        </div>
      ) : apps.length > 0 ? (
        <div className="card" style={{ overflowX: 'auto' }}>
          <p style={{ color: 'var(--signer-text-muted)', fontSize: '14px', marginTop: 0 }}>
            These apps can use your keys. "Connected from" says on which Cloistr page the connection was made. For
            all others, the name and address are what the app said about itself, and we do not check them. Look first
            at those that may do everything: they were connected with a link. Remove any you do not recognise.
          </p>
          <p style={{ color: 'var(--signer-text-muted)', fontSize: '14px' }}>{APPS_AFTER_UPDATE}</p>
          {apps.length > 1 && (
            <button
              type="button"
              className="btn btn-danger"
              disabled={revokeMutation.isPending}
              onClick={() => {
                if (window.confirm(removeAllQuestion(apps.length))) revokeMutation.mutate(apps);
              }}
              style={{ padding: '4px 12px' }}
            >
              {revokeMutation.isPending ? 'Removing...' : 'Remove all'}
            </button>
          )}
          <table className="table">
            <thead>
              <tr>
                <th>App</th>
                <th>Access</th>
                <th>Key</th>
                <th>May do</th>
                <th>Connected</th>
                <th>Last used</th>
                <th>Until</th>
              </tr>
            </thead>
            <tbody>
              {rows(apps).map((row) => (
                <AppRow
                  key={row.id}
                  row={row}
                  onRevoke={() => {
                    if (window.confirm(removeQuestion(row))) revokeMutation.mutate(row.apps);
                  }}
                  loading={revokeMutation.isPending}
                />
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="card">
          <div className="empty-state">
            <div className="empty-state-icon">📱</div>
            <div className="empty-state-title">No Connected Apps</div>
            <p>No app has access to your keys.</p>
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Connect-to-App: the signer side of "Login With Cloistr". A logged-in user
 * pastes the nostrconnect:// URI an app shows them, picks a key, and approves —
 * granting that app signing authority over the key (POST /nostrconnect).
 */
function ConnectAppForm() {
  const queryClient = useQueryClient();
  const { logout } = useSignerAuth();
  const { data: keys } = useQuery({ queryKey: ['keys'], queryFn: () => apiClient.listKeys() });
  const [uri, setUri] = useState('');
  const [keyId, setKeyId] = useState('');
  const [result, setResult] = useState<string | null>(null);

  const effectiveKeyId = keyId || (keys && keys.length > 0 ? keys[0].id : '');

  const connectMutation = useMutation({
    mutationFn: (vars: { uri: string; key_id: string }) => apiClient.nostrConnect(vars),
    onSuccess: (res) => {
      setResult(`Connected ${res.app_name || 'app'}.`);
      setUri('');
      queryClient.invalidateQueries({ queryKey: ['apps'] });
    },
  });

  const canSubmit =
    uri.trim().startsWith('nostrconnect://') && !!effectiveKeyId && !connectMutation.isPending;

  return (
    <div className="card" style={{ marginBottom: '16px' }}>
      <h2 style={{ marginTop: 0 }}>Connect an App</h2>
      <p style={{ color: 'var(--signer-text-muted)', fontSize: '14px' }}>
        Paste the <code>nostrconnect://</code> link an app shows you (its "Login With Cloistr"
        option), choose a key, and approve to sign it in.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setResult(null);
          connectMutation.mutate({ uri: uri.trim(), key_id: effectiveKeyId });
        }}
        style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}
      >
        <input
          type="text"
          value={uri}
          onChange={(e) => setUri(e.target.value)}
          placeholder="nostrconnect://..."
          style={{ padding: '8px', fontFamily: 'monospace', width: '100%' }}
        />
        <select
          value={effectiveKeyId}
          onChange={(e) => setKeyId(e.target.value)}
          style={{ padding: '8px', width: '100%' }}
        >
          {(keys || []).map((k) => (
            <option key={k.id} value={k.id}>
              {k.name} ({k.pubkey.slice(0, 12)}...)
            </option>
          ))}
        </select>
        {connectMutation.isError &&
          (connectMutation.error instanceof ApiRequestError && connectMutation.error.code === 'key_locked' ? (
            <div className="auth-error">
              Your signing key is locked on this server, so the app could not be connected. Sign out and sign in
              again with your password to unlock it, then retry.{' '}
              <button type="button" className="btn btn-secondary" onClick={() => void logout()}>
                Sign in again
              </button>
            </div>
          ) : (
            <div style={{ color: 'var(--signer-danger, #c0392b)', fontSize: '13px' }}>
              {(connectMutation.error as Error).message}
            </div>
          ))}
        {result && <div className="badge badge-info">{result}</div>}
        <button type="submit" className="btn btn-primary" disabled={!canSubmit}>
          {connectMutation.isPending ? 'Approving...' : 'Approve & Connect'}
        </button>
      </form>
    </div>
  );
}

// The button stands beside the name, so a phone shows it without scrolling.
function AppRow({ row, onRevoke, loading }: { row: AppRowData; onRevoke: () => void; loading: boolean }) {
  const app = row.shown;
  const name = appName(app);
  return (
    <tr>
      <td>
        <div style={{ fontWeight: 600 }}>
          {app.approved_from ? `Connected from ${app.approved_from}` : <bdi>{name}</bdi>}
        </div>
        {app.approved_from ? (
          row.apps.length > 1 && <div style={{ fontSize: '12px' }}>{row.apps.length} connections</div>
        ) : (
          clean(app.app_url) && (
            <div style={{ fontSize: '12px' }}>
              <bdi>{clean(app.app_url)}</bdi>
            </div>
          )
        )}
        {!app.approved_from && (
          <div style={{ fontSize: '12px', color: 'var(--signer-text-muted)', fontFamily: 'monospace' }}>
            {app.user_pubkey.slice(0, 16)}...
          </div>
        )}
      </td>
      <td>
        <button
          className="btn btn-danger"
          onClick={onRevoke}
          disabled={loading}
          aria-label={`Remove ${name}`}
          style={{ padding: '4px 12px' }}
        >
          Remove
        </button>
      </td>
      <td>{keyName(app)}</td>
      <td>{mayDoEverything(app) ? <strong style={{ color: 'var(--signer-danger)' }}>{mayDo(app)}</strong> : mayDo(app)}</td>
      <td>{day(app.created_at) ?? 'Unknown'}</td>
      <td>{day(app.last_used_at) ?? 'Never'}</td>
      <td>{accessUntil(app)}</td>
    </tr>
  );
}
