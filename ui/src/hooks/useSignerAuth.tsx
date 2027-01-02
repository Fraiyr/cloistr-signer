/**
 * Signer authentication hook
 *
 * Combines:
 * 1. Nostr auth from SharedAuthProvider (NIP-07/NIP-46)
 * 2. Signer backend JWT auth (for API access)
 *
 * Flow:
 * - User authenticates via Nostr OR username/password
 * - Signer backend issues JWT for API access
 * - JWT stored in localStorage
 */

import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  useRef,
  useMemo,
  Fragment,
  type ReactNode,
} from 'react';
// Import useNostrAuth from @cloistr/auth (the singleton peer), NOT from
// @cloistr/collab-common. collab-common vendors its OWN copy of @cloistr/auth,
// so its useNostrAuth reads a different AuthContext than the one @cloistr/ui's
// SharedAuthProvider populates (which uses the @cloistr/auth singleton) — the
// mismatch threw "useNostrAuth must be used within an AuthProvider".
import { useNostrAuth } from '@cloistr/auth';
import { useQueryClient } from '@tanstack/react-query';
import { clearSharedSession, KEEPALIVE_INTERVAL_MS } from '@cloistr/ui';
import apiClient from '../api/client';
import { runRefreshTick } from '../lib/sessionRefresh';
import { signedOutElsewhere } from '../lib/signedOutElsewhere';
import { unlockShareStorage, lockShareStorage } from '../lib/frostStorage';
import type { User, LoginRequest, RegisterRequest } from '../types/api';

// A sign-in made just now is renewed for the first time after this.
const FIRST_RENEWAL_MS = 60_000;

// ============================================
// Types
// ============================================

export interface SignerAuthState {
  /** Authenticated user from signer backend */
  user: User | null;
  /** JWT token for API access */
  token: string | null;
  /** Loading state */
  loading: boolean;
  /** Error message */
  error: string | null;
}

export interface SignerAuthContextValue extends SignerAuthState {
  /** Login with username and password */
  loginWithPassword: (data: LoginRequest) => Promise<void>;
  /** Register new account with username/password */
  register: (data: RegisterRequest) => Promise<void>;
  /** Sign out of this session only and clear local state */
  logout: () => Promise<void>;
  /** Sign out of every session of the account and clear local state */
  logoutEverywhere: (disconnectApps?: boolean) => Promise<void>;
  /** The account is deleted: sign out here and in every open page, and say so */
  accountDeleted: () => void;
  /** True after that, until somebody signs in */
  farewell: boolean;
  /** Whether user is authenticated with signer backend */
  isAuthenticated: boolean;
  /** Clear error state */
  clearError: () => void;
  /** Show login modal */
  showLoginModal: () => void;
  /** Hide login modal */
  hideLoginModal: () => void;
  /** Whether login modal is visible */
  loginModalOpen: boolean;
  /** Hydrate auth state from an externally-obtained session (e.g. LoginModal mode=session) */
  loginWithSession: (data: { token: string; expiresAt: string; user: unknown; password: string; username: string }) => Promise<void>;
  /**
   * Step-up gate for sensitive/destructive actions. Resolves true immediately
   * when already fully authenticated (local JWT + FROST unlocked). In a
   * view-only shared-session (sessionMode), opens the login modal to re-auth
   * (password/OTP/passkey per the login flow) and resolves true once full auth
   * is established, or false if the user cancels. Callers must gate destructive
   * ops: `if (!(await requireFullAuth())) return;`
   */
  requireFullAuth: () => Promise<boolean>;
}

// ============================================
// Context
// ============================================

const SignerAuthContext = createContext<SignerAuthContextValue | null>(null);

// ============================================
// Storage keys
// ============================================

const STORAGE_KEYS = {
  TOKEN: 'signer:token',
  TOKEN_EXPIRY: 'signer:tokenExpiry',
  USER: 'signer:user',
} as const;

// ============================================
// Provider
// ============================================

interface SignerAuthProviderProps {
  children: ReactNode;
}

export function SignerAuthProvider({ children }: SignerAuthProviderProps) {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [loginModalOpen, setLoginModalOpen] = useState(false);
  // True when authenticated purely via the shared .cloistr.xyz signer session
  // cookie (no local JWT + no FROST unlock). Grants VIEWING; destructive key
  // operations must step up (password/OTP) to unlock FROST — see Option B.
  const [sessionMode, setSessionMode] = useState(false);
  // Resolver for an in-flight step-up (requireFullAuth) awaiting the login modal.
  const stepUpResolverRef = useRef<((ok: boolean) => void) | null>(null);
  // The account on screen. Set together with `user`, before anything can send.
  const shownAccountRef = useRef<string | null>(null);
  // Someone else signed in in this browser: the page is taken down.
  const [otherAccount, setOtherAccount] = useState(false);
  const [logoutFailed, setLogoutFailed] = useState(false);
  // Bumped when a sign-in changes the person, to rebuild the page from nothing.
  const [pageEpoch, setPageEpoch] = useState(0);
  // The sign-in was made on this page a moment ago: it needs no renewal yet.
  const signedInNowRef = useRef(false);
  const queryClient = useQueryClient();

  // Nostr auth from SharedAuthProvider
  const { authState: nostrAuth } = useNostrAuth();

  // ==========================================
  // Token management
  // ==========================================

  const showAccount = useCallback((u: User | null) => {
    shownAccountRef.current = u?.id ?? null;
    apiClient.setAccount(u?.id ?? null);
    setUser(u);
  }, []);

  useEffect(() => {
    apiClient.setOtherAccountHandler(() => {
      // What was typed or loaded goes with the page (a form may hold an nsec;
      // the query client keeps the arguments of past mutations).
      lockShareStorage();
      queryClient.clear();
      setOtherAccount(true);
    });
    return () => apiClient.setOtherAccountHandler(() => {});
  }, [queryClient]);

  const saveAuthState = useCallback((newToken: string, expiresAt: string, newUser: User) => {
    const shown = shownAccountRef.current;
    const samePerson = shown === null || shown === newUser.id;
    if (!samePerson) {
      // "Sign in again" was answered by someone else: nothing the first person
      // started or typed may carry over.
      queryClient.clear();
      setPageEpoch((n) => n + 1);
    }
    localStorage.setItem(STORAGE_KEYS.TOKEN, newToken);
    localStorage.setItem(STORAGE_KEYS.TOKEN_EXPIRY, expiresAt);
    localStorage.setItem(STORAGE_KEYS.USER, JSON.stringify(newUser));
    signedInNowRef.current = true;
    setToken(newToken);
    setSessionMode(false);
    apiClient.setToken(newToken);
    showAccount(newUser);
    setLoginModalOpen(false);
    // Settle a waiting step-up here, not in an effect: the modal may report
    // itself closed first, which would cancel it.
    stepUpResolverRef.current?.(samePerson);
    stepUpResolverRef.current = null;
    // The header's account menu needs the identity pubkey. A sign-in answer
    // that lacks it (older signer, or a sign-in method that does not send it)
    // is completed from users/me, which always reports it.
    if (!newUser.pubkey) {
      void apiClient
        .getMe()
        .then((me) => {
          if (!me.pubkey) return;
          setUser((cur) => (cur && cur.id === me.id ? { ...cur, pubkey: me.pubkey } : cur));
          localStorage.setItem(STORAGE_KEYS.USER, JSON.stringify({ ...newUser, pubkey: me.pubkey }));
        })
        .catch(() => {});
    }
  }, [queryClient, showAccount]);

  const clearAuthState = useCallback(() => {
    localStorage.removeItem(STORAGE_KEYS.TOKEN);
    localStorage.removeItem(STORAGE_KEYS.TOKEN_EXPIRY);
    localStorage.removeItem(STORAGE_KEYS.USER);
    setToken(null);
    showAccount(null);
    setSessionMode(false);
    apiClient.setToken(null);
    queryClient.clear(); // the next person must not see this one's data
  }, [queryClient, showAccount]);

  // ==========================================
  // Auth methods
  // ==========================================

  const loginWithPassword = useCallback(async (data: LoginRequest) => {
    setLoading(true);
    setError(null);

    try {
      const response = await apiClient.login(data);
      saveAuthState(response.token, response.expires_at, response.user);
      // Derive the FROST-share KEK from the password the user just typed.
      // The KEK lives in module-scoped memory only; the password is
      // forgotten after derivation. Failure here is non-fatal for login
      // (a user without FROST keys never notices); we log + continue.
      try {
        await unlockShareStorage(data.password, response.user.id);
      } catch (unlockErr) {
        console.warn('FROST share storage unlock failed', unlockErr);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Login failed';
      setError(message);
      throw err;
    } finally {
      setLoading(false);
    }
  }, [saveAuthState]);

  const register = useCallback(async (data: RegisterRequest) => {
    setLoading(true);
    setError(null);

    try {
      const response = await apiClient.register(data);
      saveAuthState(response.token, response.expires_at, response.user);
      // Same KEK-derivation as loginWithPassword. The fresh user's
      // IndexedDB has no shares yet, but generating the salt now means
      // the first storeShare() call is faster.
      try {
        await unlockShareStorage(data.password, response.user.id);
      } catch (unlockErr) {
        console.warn('FROST share storage unlock failed', unlockErr);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Registration failed';
      setError(message);
      throw err;
    } finally {
      setLoading(false);
    }
  }, [saveAuthState]);

  /** Forget this page's sign-in without asking the server (the account is gone). */
  const forgetSignIn = useCallback(() => {
    // Drop the KEK from memory BEFORE clearing auth state. Order matters:
    // a malicious logout race could otherwise still see the KEK active.
    lockShareStorage();
    clearAuthState();
  }, [clearAuthState]);
  // Another tab of this page signed this account out or deleted it: this one
  // must not go on showing the account.
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (signedOutElsewhere(e, STORAGE_KEYS.USER, shownAccountRef.current)) forgetSignIn();
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [forgetSignIn]);
  const [farewell, setFarewell] = useState(false);
  const accountDeleted = useCallback(() => {
    // The other apps' open pages watch these cookies and sign out with them.
    clearSharedSession();
    forgetSignIn();
    setFarewell(true);
  }, [forgetSignIn]);
  // A sign-out that did not happen must not look as if it had: the page stays,
  // and says so.
  const logout = useCallback(async () => {
    setLogoutFailed(false);
    try {
      await apiClient.logout();
    } catch {
      setLogoutFailed(true);
      return;
    }
    forgetSignIn();
  }, [forgetSignIn]);
  const logoutEverywhere = useCallback(async (disconnectApps = false) => {
    await apiClient.logoutEverywhere(disconnectApps);
    forgetSignIn();
  }, [forgetSignIn]);

  const clearError = useCallback(() => {
    setError(null);
  }, []);

  const showLoginModal = useCallback(() => {
    setFarewell(false);
    setLoginModalOpen(true);
  }, []);

  // Recognize the shared .cloistr.xyz signer session cookie, so that the signer's
  // own UI does not demand a password when you are already signed in across the
  // suite. getMe() rides the cookie (apiClient always sends credentials:'include').
  // This is VIEW-ONLY: FROST shares stay locked (no password derived), so
  // destructive key operations must step up to re-auth (Option B) first.
  const adoptSharedSession = useCallback(async () => {
    try {
      const sessionUser = await apiClient.getMe();
      // A password sign-in that came in meanwhile is more than this one.
      if (shownAccountRef.current !== null) return;
      showAccount(sessionUser);
      setSessionMode(true);
    } catch {
      // No shared session either: stay signed out (welcome screen).
    }
  }, [showAccount]);

  const hideLoginModal = useCallback(() => {
    setLoginModalOpen(false);
    setError(null);
    // After a passkey or a Lightning wallet the modal has set the shared session
    // and only closes: the sign-in is there to be picked up.
    if (shownAccountRef.current === null) void adoptSharedSession();
    // If a step-up was awaiting this modal and it's dismissed without full
    // auth, resolve it as cancelled.
    if (stepUpResolverRef.current) {
      stepUpResolverRef.current(false);
      stepUpResolverRef.current = null;
    }
  }, [adoptSharedSession]);

  // Step-up gate. Full auth = local JWT present AND not view-only sessionMode
  // (FROST unlocked). Otherwise open the login modal and await completion.
  const requireFullAuth = useCallback(async (): Promise<boolean> => {
    if (token && !sessionMode) return true;
    setLoginModalOpen(true);
    return new Promise<boolean>((resolve) => {
      stepUpResolverRef.current = resolve;
    });
  }, [token, sessionMode]);

  const loginWithSession = useCallback(async (data: {
    token: string;
    expiresAt: string;
    user: unknown;
    password: string;
    username: string;
  }) => {
    const user = data.user as User;
    saveAuthState(data.token, data.expiresAt, user);
    try {
      await unlockShareStorage(data.password, user.id);
    } catch (unlockErr) {
      console.warn('FROST share storage unlock failed', unlockErr);
    }
  }, [saveAuthState]);

  // ==========================================
  // Keep an "until I sign out" sign-in alive
  // ==========================================

  // While a local JWT is held, renew it now and then hourly. A fixed-lifetime
  // sign-in answers not_sliding once and is left alone; the stored expiry is what
  // initAuth checks on the next load, so it has to move with the token.
  const hasLocalToken = !!token && !sessionMode;
  useEffect(() => {
    if (!hasLocalToken) return;
    let stopped = false;
    const tick = () => runRefreshTick({
      refresh: () => apiClient.refreshSession(),
      save: (newToken, expiresAt) => {
        if (stopped) return;
        localStorage.setItem(STORAGE_KEYS.TOKEN, newToken);
        localStorage.setItem(STORAGE_KEYS.TOKEN_EXPIRY, expiresAt);
        apiClient.setToken(newToken);
        setToken(newToken);
      },
      stop: () => {
        stopped = true;
        clearInterval(id);
      },
    });
    const id = setInterval(tick, KEEPALIVE_INTERVAL_MS);
    // A stored sign-in is renewed at once: the visit may be short. One made just now
    // is new, and the server may still be writing it.
    let first: ReturnType<typeof setTimeout> | undefined;
    if (signedInNowRef.current) first = setTimeout(tick, FIRST_RENEWAL_MS);
    else void tick();
    signedInNowRef.current = false;
    return () => {
      stopped = true;
      clearTimeout(first);
      clearInterval(id);
    };
  }, [hasLocalToken]);

  // ==========================================
  // Sync Nostr auth to signer backend
  // ==========================================

  useEffect(() => {
    // When user connects via Nostr, try to authenticate with signer backend
    if (nostrAuth.isConnected && nostrAuth.pubkey && !token) {
      // TODO: Implement Nostr -> Signer JWT exchange
      // This requires a backend endpoint that:
      // 1. Accepts a signed challenge (NIP-98 style)
      // 2. Creates/finds user by pubkey
      // 3. Returns JWT
      //
      // For now, we still require password login
      // The Nostr connection can be used for key operations
    }
  }, [nostrAuth.isConnected, nostrAuth.pubkey, token]);

  // ==========================================
  // Initialize from storage
  // ==========================================

  useEffect(() => {
    const initAuth = async () => {
      setLoading(true);

      try {
        const storedToken = localStorage.getItem(STORAGE_KEYS.TOKEN);
        const storedExpiry = localStorage.getItem(STORAGE_KEYS.TOKEN_EXPIRY);
        const storedUser = localStorage.getItem(STORAGE_KEYS.USER);

        const tokenUsable =
          storedToken && storedExpiry && storedUser && new Date() < new Date(storedExpiry);

        if (tokenUsable) {
          // Full local session (JWT + FROST unlocked earlier). Validate it.
          apiClient.setToken(storedToken);
          try {
            const currentUser = await apiClient.getMe();
            setToken(storedToken);
            showAccount(currentUser);
            return;
          } catch {
            // Stored token invalid — fall through to the shared session probe.
          }
        }

        // No usable local JWT: the shared session, if there is one.
        clearAuthState();
        await adoptSharedSession();
      } finally {
        setLoading(false);
      }
    };

    initAuth();
  }, [adoptSharedSession, clearAuthState, showAccount]);

  // ==========================================
  // Context value
  // ==========================================

  const value = useMemo<SignerAuthContextValue>(() => ({
    user,
    token,
    loading,
    error,
    loginWithPassword,
    register,
    logout,
    logoutEverywhere,
    accountDeleted,
    farewell,
    isAuthenticated: (!!token || sessionMode) && !!user,
    clearError,
    showLoginModal,
    hideLoginModal,
    loginModalOpen,
    loginWithSession,
    requireFullAuth,
  }), [
    user,
    token,
    sessionMode,
    requireFullAuth,
    loading,
    error,
    loginWithPassword,
    register,
    logout,
    logoutEverywhere,
    accountDeleted,
    farewell,
    clearError,
    showLoginModal,
    hideLoginModal,
    loginModalOpen,
    loginWithSession,
  ]);

  return (
    <SignerAuthContext.Provider value={value}>
      {logoutFailed && !otherAccount && (
        <div className="auth-error" role="alert" style={{ margin: '12px', textAlign: 'center' }}>
          You are still signed in: signing out did not work. Please try again.
        </div>
      )}
      {otherAccount ? <OtherAccountNotice /> : <Fragment key={pageEpoch}>{children}</Fragment>}
    </SignerAuthContext.Provider>
  );
}

function OtherAccountNotice() {
  return (
    <div className="loading-container" role="alert">
      <div className="card" style={{ maxWidth: '420px', textAlign: 'center' }}>
        <h1 className="card-title">Someone else signed in here</h1>
        <p style={{ margin: '12px 0' }}>
          This page belonged to another account. Nothing was saved, and what was typed is gone.
        </p>
        <button className="btn btn-primary" onClick={() => window.location.reload()}>
          Reload
        </button>
      </div>
    </div>
  );
}

// ============================================
// Hook
// ============================================

export function useSignerAuth(): SignerAuthContextValue {
  const context = useContext(SignerAuthContext);
  if (!context) {
    throw new Error('useSignerAuth must be used within SignerAuthProvider');
  }
  return context;
}
