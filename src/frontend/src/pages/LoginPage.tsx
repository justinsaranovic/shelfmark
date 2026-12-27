import { useState } from 'react';

import { LoginForm } from '../components/LoginForm';
import { SignupForm } from '../components/SignupForm';
import type { LoginCredentials, SignupDetails } from '../types';
import { withBasePath } from '../utils/basePath';

export interface LoginPageSignup {
  requiresInviteCode: boolean;
  requiresEmail: boolean;
  onSubmit: (details: SignupDetails) => void;
}

interface LoginPageProps {
  onLogin: (credentials: LoginCredentials) => void;
  error: string | null;
  isLoading: boolean;
  authMode?: string;
  oidcButtonLabel?: string | null;
  hideLocalAuth?: boolean;
  oidcAutoRedirect?: boolean;
  signup?: LoginPageSignup | null;
  onPlexLogin?: (() => void) | null;
}

export const LoginPage = ({
  onLogin,
  error,
  isLoading,
  authMode,
  oidcButtonLabel,
  hideLocalAuth,
  oidcAutoRedirect,
  signup = null,
  onPlexLogin = null,
}: LoginPageProps) => {
  const logoUrl = withBasePath('/logo.png');
  // Navigating away cancels a logo that is still loading, and Firefox then shows
  // it as a broken image until the OIDC provider answers. Hold the auto-redirect
  // until the logo has loaded or failed; a failure must not block sign-in.
  const [logoSettled, setLogoSettled] = useState(false);
  const [showSignup, setShowSignup] = useState(false);
  const signingUp = showSignup && signup !== null;

  return (
    <div
      className="flex min-h-screen items-center justify-center px-4 py-8"
      style={{ backgroundColor: 'var(--background-color)', color: 'var(--text-color)' }}
    >
      <div className="w-full max-w-md">
        <div
          className="rounded-lg border p-6 shadow-2xl"
          style={{
            backgroundColor: 'var(--card-background)',
            borderColor: 'var(--border-color)',
            color: 'var(--text-color)',
          }}
        >
          <div className="mb-5 text-center">
            <img
              src={logoUrl}
              alt="Logo"
              className="mx-auto h-12 w-12"
              onLoad={() => setLogoSettled(true)}
              onError={() => setLogoSettled(true)}
            />
          </div>
          {signingUp ? (
            <>
              {error && (
                <div className="mb-4 rounded-lg bg-red-600 p-3 text-sm text-white">{error}</div>
              )}
              <SignupForm
                onSubmit={signup.onSubmit}
                onCancel={() => setShowSignup(false)}
                isLoading={isLoading}
                requiresInviteCode={signup.requiresInviteCode}
                requiresEmail={signup.requiresEmail}
              />
            </>
          ) : (
            <>
              <LoginForm
                onSubmit={onLogin}
                error={error}
                isLoading={isLoading}
                authMode={authMode}
                oidcButtonLabel={oidcButtonLabel}
                hideLocalAuth={hideLocalAuth}
                oidcAutoRedirect={oidcAutoRedirect && logoSettled}
              />
              {onPlexLogin && (
                <>
                  <div className="mt-5 mb-4 flex items-center">
                    <div
                      className="flex-1 border-t"
                      style={{ borderColor: 'var(--border-color)' }}
                    />
                    <span className="px-3 text-sm opacity-60">or</span>
                    <div
                      className="flex-1 border-t"
                      style={{ borderColor: 'var(--border-color)' }}
                    />
                  </div>
                  <button
                    type="button"
                    onClick={onPlexLogin}
                    disabled={isLoading}
                    className="block w-full rounded-lg bg-[#e5a00d] px-4 py-2.5 text-center font-medium text-black transition-colors hover:bg-[#cc8e0b] disabled:opacity-50"
                  >
                    Sign in with Plex
                  </button>
                </>
              )}
              {signup && (
                <p className="mt-4 text-center text-sm">
                  <span className="opacity-60">New here? </span>
                  <button
                    type="button"
                    onClick={() => setShowSignup(true)}
                    disabled={isLoading}
                    className="font-medium text-sky-500 hover:underline disabled:opacity-50"
                  >
                    Create an account
                  </button>
                </p>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
