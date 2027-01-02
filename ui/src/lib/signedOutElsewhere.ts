/**
 * Whether a storage event says that another tab signed out the account shown
 * here. The stored user decides, not the token: each tab renews its own token.
 * A change of the stored user to someone else is not a sign-out of this one.
 */
export function signedOutElsewhere(
  e: Pick<StorageEvent, 'key' | 'oldValue' | 'newValue'>,
  userKey: string,
  shownAccount: string | null,
): boolean {
  if (shownAccount === null || e.newValue !== null) return false;
  if (e.key === null) return true; // all storage was cleared
  if (e.key !== userKey || e.oldValue === null) return false;
  try {
    return (JSON.parse(e.oldValue) as { id?: string } | null)?.id === shownAccount;
  } catch {
    return false;
  }
}
