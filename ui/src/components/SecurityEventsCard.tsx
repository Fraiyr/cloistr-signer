import { useQuery } from '@tanstack/react-query';
import apiClient from '../api/client';
import { eventRows } from '../lib/securityEvents';

export function SecurityEventsCard() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['security-events'],
    queryFn: () => apiClient.listSecurityEvents(),
  });
  const rows = eventRows(data?.events ?? []);

  return (
    <div className="card">
      <h2 className="card-title" style={{ marginBottom: '8px' }}>
        Recent Security Events
      </h2>
      {isLoading ? (
        <div className="spinner" />
      ) : error || !data ? (
        <div role="alert">
          <p>Your security events could not be loaded, so this page cannot say what happened.</p>
          <button type="button" className="btn btn-secondary" onClick={() => void refetch()}>
            Try again
          </button>
        </div>
      ) : (
        <>
          <p style={{ color: 'var(--signer-text-muted)', fontSize: '14px' }}>
            Changes to how your account is protected and to the apps you connect. If something here was not you, change
            your password and sign out everywhere. We keep what and when for {data.kept_days} days, not from where and
            not which app.
          </p>
          {rows.length === 0 ? (
            <p>Nothing in the last {data.kept_days} days.</p>
          ) : (
            <ul style={{ listStyle: 'none', padding: 0, margin: 0, maxHeight: '320px', overflowY: 'auto' }}>
              {rows.map((row) => (
                <li key={`${row.at}${row.text}`} style={{ padding: '8px 0', borderTop: '1px solid var(--signer-border)' }}>
                  <div style={row.refused ? { color: 'var(--signer-danger)', fontWeight: 600 } : undefined}>
                    {row.text}
                    {row.count > 1 && ` (${row.count} times)`}
                  </div>
                  <div style={{ fontSize: '12px', color: 'var(--signer-text-muted)' }}>
                    {new Date(row.at).toLocaleString()}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
