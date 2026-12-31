import { useQuery } from '@tanstack/react-query';
import apiClient from '../api/client';
import { eventText } from '../lib/securityEvents';

export function SecurityEventsCard() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['security-events'],
    queryFn: () => apiClient.listSecurityEvents(),
  });
  const { data: sessions } = useQuery({ queryKey: ['sessions'], queryFn: () => apiClient.listSessions() });
  const events = data?.events ?? [];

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
          {sessions && sessions.length > 0 && (
            <p style={{ color: 'var(--signer-text-muted)', fontSize: '14px' }}>
              Sign-ins are not in this list. Right now you are signed in{' '}
              {sessions.length === 1 ? 'once' : `${sessions.length} times`}, the last since{' '}
              {new Date(Math.max(...sessions.map((s) => Date.parse(s.created_at)))).toLocaleString()}. If that is more than
              you know of, sign out everywhere.
            </p>
          )}
          {events.length === 0 ? (
            <p>Nothing in the last {data.kept_days} days.</p>
          ) : (
            <ul style={{ listStyle: 'none', padding: 0, margin: 0, maxHeight: '320px', overflowY: 'auto' }}>
              {events.map((e) => (
                <li key={`${e.at}${e.type}${e.ok}${e.more}`} style={{ padding: '8px 0', borderTop: '1px solid var(--signer-border)' }}>
                  <div style={!e.ok ? { color: 'var(--signer-danger)', fontWeight: 600 } : undefined}>
                    {eventText(e)}
                  </div>
                  <div style={{ fontSize: '12px', color: 'var(--signer-text-muted)' }}>
                    {new Date(e.at).toLocaleString()}
                    {!!e.more && `, and ${e.more} more before`}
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
