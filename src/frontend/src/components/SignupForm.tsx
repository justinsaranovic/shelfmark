import type { FormEvent, InputHTMLAttributes, Ref } from 'react';
import { useRef } from 'react';

import { useMountEffect } from '../hooks/useMountEffect';
import type { SignupDetails } from '../types';

interface SignupFormProps {
  onSubmit: (details: SignupDetails) => void;
  onCancel: () => void;
  isLoading: boolean;
  requiresInviteCode: boolean;
  requiresEmail: boolean;
}

const inputClassName =
  'w-full rounded-lg border px-4 py-2.5 transition-colors focus:ring-2 focus:ring-sky-500 focus:outline-hidden disabled:cursor-not-allowed disabled:opacity-50';
const inputStyle = {
  backgroundColor: 'var(--input-background)',
  borderColor: 'var(--border-color)',
  color: 'var(--text-color)',
};

const MIN_PASSWORD_LENGTH = 8;

const Field = ({
  id,
  label,
  hint,
  ...inputProps
}: {
  id: string;
  label: string;
  hint?: string;
  ref?: Ref<HTMLInputElement>;
} & InputHTMLAttributes<HTMLInputElement>) => (
  <div className="mb-4">
    <label htmlFor={id} className="mb-2 block text-sm font-medium">
      {label}
    </label>
    <input
      id={id}
      name={id}
      autoCapitalize="none"
      autoCorrect="off"
      spellCheck={false}
      className={inputClassName}
      style={inputStyle}
      {...inputProps}
    />
    {hint && <p className="mt-1 text-xs opacity-60">{hint}</p>}
  </div>
);

export const SignupForm = ({
  onSubmit,
  onCancel,
  isLoading,
  requiresInviteCode,
  requiresEmail,
}: SignupFormProps) => {
  // The first field gets focus: the invite code when one is asked for, else the username.
  const inviteCodeRef = useRef<HTMLInputElement>(null);
  const usernameRef = useRef<HTMLInputElement>(null);

  useMountEffect(() => {
    (inviteCodeRef.current ?? usernameRef.current)?.focus();
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (isLoading) {
      return;
    }
    const formData = new FormData(event.currentTarget);
    const text = (key: string) => {
      const value = formData.get(key);
      return typeof value === 'string' ? value : '';
    };
    onSubmit({
      username: text('signup_username').trim(),
      password: text('signup_password'),
      email: text('signup_email').trim(),
      display_name: text('signup_display_name').trim(),
      invite_code: text('signup_invite_code').trim(),
      remember_me: true,
    });
  };

  return (
    <form id="signup-form" name="signup" autoComplete="on" onSubmit={handleSubmit}>
      <h2 className="mb-4 text-center text-lg font-semibold">Create an account</h2>
      {requiresInviteCode && (
        <Field
          id="signup_invite_code"
          label="Invite code"
          type="text"
          ref={inviteCodeRef}
          autoComplete="off"
          disabled={isLoading}
          required
        />
      )}
      <Field
        id="signup_username"
        label="Username"
        type="text"
        autoComplete="username"
        ref={usernameRef}
        disabled={isLoading}
        pattern="[A-Za-z0-9][A-Za-z0-9._@\-]{1,63}"
        title="2-64 characters: letters, numbers, and . _ @ -"
        required
      />
      <Field
        id="signup_email"
        label={requiresEmail ? 'Email' : 'Email (optional)'}
        type="email"
        autoComplete="email"
        disabled={isLoading}
        required={requiresEmail}
      />
      <Field
        id="signup_display_name"
        label="Display name (optional)"
        type="text"
        autoComplete="name"
        disabled={isLoading}
        maxLength={100}
      />
      <Field
        id="signup_password"
        label="Password"
        type="password"
        autoComplete="new-password"
        disabled={isLoading}
        minLength={MIN_PASSWORD_LENGTH}
        hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
        required
      />
      <button
        type="submit"
        disabled={isLoading}
        className="mt-2 w-full rounded-lg bg-sky-700 px-4 py-2.5 font-medium text-white transition-colors hover:bg-sky-800 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-sky-700"
      >
        {isLoading ? 'Creating account...' : 'Create account'}
      </button>
      <button
        type="button"
        onClick={onCancel}
        disabled={isLoading}
        className="mt-3 w-full text-sm opacity-60 transition-opacity hover:opacity-100"
      >
        Back to sign in
      </button>
    </form>
  );
};
