import { useState, useCallback } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';

import { useSocket } from '../contexts/SocketContext';
import { login, logout, checkAuth, register, startPlexLogin, pollPlexLogin } from '../services/api';
import type { LoginCredentials, SignupDetails } from '../types';
import { getReturnToFromSearch } from '../utils/authRedirect';
import { useMountEffect } from './useMountEffect';

const PLEX_POLL_INTERVAL_MS = 2000;
const PLEX_LOGIN_TIMEOUT_MS = 10 * 60 * 1000;
const PLEX_POLLS_AFTER_CLOSE = 3;

const sleep = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });

/**
 * Poll the server until the Plex sign-in finishes. Plex closes its window after approval,
 * sometimes before the approval reaches the server, so polling continues a little after the
 * window is gone before giving up.
 */
const waitForPlexSignIn = async (
  popup: Window,
  deadline: number,
  closedChecks = 0,
): Promise<'signed_in' | 'closed' | 'timeout'> => {
  if (Date.now() >= deadline) {
    return 'timeout';
  }
  await sleep(PLEX_POLL_INTERVAL_MS);
  const { status } = await pollPlexLogin();
  if (status === 'signed_in') {
    return 'signed_in';
  }
  const checksSinceClosed = popup.closed ? closedChecks + 1 : closedChecks;
  if (checksSinceClosed > PLEX_POLLS_AFTER_CLOSE) {
    return 'closed';
  }
  return waitForPlexSignIn(popup, deadline, checksSinceClosed);
};

interface UseAuthOptions {
  onLogoutSuccess?: () => void;
  showToast?: (message: string, type: 'info' | 'success' | 'error') => void;
}

interface UseAuthReturn {
  isAuthenticated: boolean;
  authRequired: boolean;
  authChecked: boolean;
  isAdmin: boolean;
  authMode: string;
  username: string | null;
  displayName: string | null;
  oidcButtonLabel: string | null;
  hideLocalAuth: boolean;
  oidcAutoRedirect: boolean;
  signupEnabled: boolean;
  signupRequiresInviteCode: boolean;
  signupRequiresEmail: boolean;
  plexLoginEnabled: boolean;
  loginError: string | null;
  isLoggingIn: boolean;
  setIsAuthenticated: (value: boolean) => void;
  refreshAuth: () => Promise<void>;
  handleLogin: (credentials: LoginCredentials) => Promise<void>;
  handleSignup: (details: SignupDetails) => Promise<void>;
  handlePlexLogin: () => Promise<void>;
  handleLogout: () => Promise<void>;
}

export function useAuth(options: UseAuthOptions = {}): UseAuthReturn {
  const { onLogoutSuccess, showToast } = options;
  const location = useLocation();
  const navigate = useNavigate();
  const { socket } = useSocket();
  const postLoginPath = getReturnToFromSearch(location.search);

  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [authRequired, setAuthRequired] = useState(true);
  const [authChecked, setAuthChecked] = useState(false);
  const [isAdmin, setIsAdmin] = useState(false);
  const [authMode, setAuthMode] = useState('none');
  const [username, setUsername] = useState<string | null>(null);
  const [displayName, setDisplayName] = useState<string | null>(null);
  const [oidcButtonLabel, setOidcButtonLabel] = useState<string | null>(null);
  const [hideLocalAuth, setHideLocalAuth] = useState(false);
  const [oidcAutoRedirect, setOidcAutoRedirect] = useState(false);
  const [signupEnabled, setSignupEnabled] = useState(false);
  const [signupRequiresInviteCode, setSignupRequiresInviteCode] = useState(false);
  const [signupRequiresEmail, setSignupRequiresEmail] = useState(false);
  const [plexLoginEnabled, setPlexLoginEnabled] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [isLoggingIn, setIsLoggingIn] = useState(false);

  const applyAuthResponse = useCallback((response: Awaited<ReturnType<typeof checkAuth>>) => {
    setAuthRequired(response.auth_required !== false);
    setIsAuthenticated(response.authenticated || false);
    setIsAdmin(response.is_admin || false);
    setAuthMode(response.auth_mode || 'none');
    setUsername(response.username || null);
    setDisplayName(response.display_name || null);
    setOidcButtonLabel(response.oidc_button_label || null);
    setHideLocalAuth(response.hide_local_auth || false);
    setOidcAutoRedirect(response.oidc_auto_redirect || false);
    setSignupEnabled(response.signup_enabled || false);
    setSignupRequiresInviteCode(response.signup_requires_invite_code || false);
    setSignupRequiresEmail(response.signup_requires_email || false);
    setPlexLoginEnabled(response.plex_login_enabled || false);
  }, []);

  const refreshSocketSession = useCallback(() => {
    if (!socket) {
      return;
    }
    // Flask-SocketIO reads session state from the socket handshake context.
    // Reconnect after auth state changes so socket events use the latest session.
    socket.disconnect();
    socket.connect();
  }, [socket]);

  // Check authentication on mount
  useMountEffect(() => {
    const verifyAuth = async () => {
      try {
        applyAuthResponse(await checkAuth());
      } catch (error) {
        console.error('Auth check failed:', error);
        setAuthRequired(true);
        setIsAuthenticated(false);
        setIsAdmin(false);
      } finally {
        setAuthChecked(true);
      }
    };
    void verifyAuth();
  });

  // Re-sync auth when returning to the tab, so role/session changes in
  // another tab/profile don't leave stale local auth state.
  useMountEffect(() => {
    const verifyAuthOnFocus = async () => {
      try {
        applyAuthResponse(await checkAuth());
      } catch (error) {
        console.error('Auth re-check failed:', error);
      }
    };

    const handleFocus = () => {
      void verifyAuthOnFocus();
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        void verifyAuthOnFocus();
      }
    };

    window.addEventListener('focus', handleFocus);
    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      window.removeEventListener('focus', handleFocus);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  });

  const refreshAuth = useCallback(async () => {
    try {
      applyAuthResponse(await checkAuth());
    } catch (error) {
      console.error('Auth refresh failed:', error);
    }
  }, [applyAuthResponse]);

  const handleLogin = useCallback(
    async (credentials: LoginCredentials) => {
      setIsLoggingIn(true);
      setLoginError(null);
      try {
        const response = await login(credentials);
        if (response.success) {
          // Re-check auth to get updated session state
          applyAuthResponse(await checkAuth());
          refreshSocketSession();
          setLoginError(null);
          void navigate(postLoginPath, { replace: true });
        } else {
          setLoginError(response.error || 'Login failed');
        }
      } catch (error) {
        if (error instanceof Error) {
          setLoginError(error.message || 'Login failed');
        } else {
          setLoginError('Login failed');
        }
      } finally {
        setIsLoggingIn(false);
      }
    },
    [navigate, applyAuthResponse, postLoginPath, refreshSocketSession],
  );

  const handleSignup = useCallback(
    async (details: SignupDetails) => {
      setIsLoggingIn(true);
      setLoginError(null);
      try {
        const response = await register(details);
        if (response.success) {
          // The new account is signed in by the server; pick up the session like a login.
          applyAuthResponse(await checkAuth());
          refreshSocketSession();
          void navigate(postLoginPath, { replace: true });
        } else {
          setLoginError(response.error || 'Sign-up failed');
        }
      } catch (error) {
        setLoginError(error instanceof Error && error.message ? error.message : 'Sign-up failed');
      } finally {
        setIsLoggingIn(false);
      }
    },
    [navigate, applyAuthResponse, postLoginPath, refreshSocketSession],
  );

  const handlePlexLogin = useCallback(async () => {
    // Open the popup now, inside the click, so popup blockers allow it; it is pointed at
    // Plex once the server has created the sign-in PIN.
    const popup = window.open('', 'shelfmark-plex-login', 'width=600,height=720');
    setIsLoggingIn(true);
    setLoginError(null);
    try {
      const { auth_url: authUrl } = await startPlexLogin(true);
      let authWindow = popup && !popup.closed ? popup : null;
      if (authWindow) {
        authWindow.location.href = authUrl;
      } else {
        authWindow = window.open(authUrl, 'shelfmark-plex-login');
      }
      if (!authWindow) {
        setLoginError(
          'Your browser blocked the Plex sign-in window. Allow pop-ups for this site and try again.',
        );
        return;
      }
      const outcome = await waitForPlexSignIn(authWindow, Date.now() + PLEX_LOGIN_TIMEOUT_MS);
      authWindow.close();
      if (outcome === 'signed_in') {
        applyAuthResponse(await checkAuth());
        refreshSocketSession();
        void navigate(postLoginPath, { replace: true });
      } else if (outcome === 'closed') {
        setLoginError('The Plex sign-in window was closed before you signed in.');
      } else {
        setLoginError('The Plex sign-in timed out. Try again.');
      }
    } catch (error) {
      popup?.close();
      setLoginError(
        error instanceof Error && error.message ? error.message : 'Sign in with Plex failed',
      );
    } finally {
      setIsLoggingIn(false);
    }
  }, [navigate, applyAuthResponse, postLoginPath, refreshSocketSession]);

  const handleLogout = useCallback(async () => {
    try {
      const { logout_url } = await logout();
      if (logout_url?.startsWith('https://') || logout_url?.startsWith('http://')) {
        window.location.href = logout_url;
        return;
      }
      try {
        // Reload auth settings after session clear so /login has current auth-mode UI config.
        applyAuthResponse(await checkAuth());
      } catch (error) {
        console.error('Post-logout auth refresh failed:', error);
        setIsAuthenticated(false);
        setIsAdmin(false);
        setUsername(null);
        setDisplayName(null);
      }
      refreshSocketSession();
      onLogoutSuccess?.();
      void navigate('/login', { replace: true });
    } catch (error) {
      console.error('Logout failed:', error);
      showToast?.('Logout failed', 'error');
    }
  }, [navigate, onLogoutSuccess, refreshSocketSession, showToast, applyAuthResponse]);

  return {
    isAuthenticated,
    authRequired,
    authChecked,
    isAdmin,
    authMode,
    username,
    displayName,
    oidcButtonLabel,
    hideLocalAuth,
    oidcAutoRedirect,
    signupEnabled,
    signupRequiresInviteCode,
    signupRequiresEmail,
    plexLoginEnabled,
    loginError,
    isLoggingIn,
    setIsAuthenticated,
    refreshAuth,
    handleLogin,
    handleSignup,
    handlePlexLogin,
    handleLogout,
  };
}
