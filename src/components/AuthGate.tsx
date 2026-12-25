import {useState, type FormEvent} from 'react';
import {AlertTriangle, Lock, ShieldCheck} from 'lucide-react';
import {api, type AuthStatusPayload} from '../lib/api.ts';
import {AmbientBackdrop} from './AmbientBackdrop.tsx';
import {ThemeToggle, type ThemeMode} from './ThemeToggle.tsx';

interface AuthGateProps {
  status: AuthStatusPayload;
  onAuthenticated: (token: string, actor: 'OWNER', expiresAt: string, source: 'env' | 'claimed') => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
}

export function AuthGate({status, onAuthenticated, theme, onToggleTheme}: AuthGateProps) {
  const isCorrupt = status.source === 'corrupt';
  const isSetup = !status.configured && status.source === 'none';
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (isCorrupt) {
      return;
    }

    if (password !== password.trim()) {
      setError('Password must not start or end with whitespace.');
      return;
    }

    if (isSetup) {
      if (bootstrapToken.trim().length < 16) {
        setError('Enter the one-time bootstrap token from smp-workspace/_auth/bootstrap.token.');
        return;
      }
      if (password.length < 10 || password.length > 256) {
        setError('Password must be between 10 and 256 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const res = isSetup
        ? await api.setupOwner(password, bootstrapToken.trim())
        : await api.loginOwner(password);
      setBootstrapToken('');
      setPassword('');
      setConfirmPassword('');
      onAuthenticated(res.token, res.actor, res.expiresAt, res.source);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  }

  if (isCorrupt) {
    return (
      <div className="relative min-h-screen flex items-center justify-center p-6">
        <AmbientBackdrop />
        <div className="fixed top-4 right-4 z-20">
          <ThemeToggle theme={theme} onToggle={onToggleTheme} />
        </div>
        <div className="relative z-10 w-full max-w-md siphon-card p-8 space-y-5 siphon-page-enter border-[var(--siphon-err-border)]">
          <div className="inline-flex items-center gap-2 text-xs font-mono text-[var(--siphon-err-ink)]">
            <AlertTriangle className="w-4 h-4" />
            <span>Fail-closed lock · 503</span>
          </div>
          <h1 className="siphon-display text-3xl leading-tight text-[var(--siphon-ink)]">
            Credential store unavailable
          </h1>
          <p className="text-sm leading-relaxed text-[var(--siphon-ink-muted)]">
            The local Owner credential file exists but cannot be validated. First-run setup remains permanently locked to prevent unauthorized takeover.
          </p>
          <div className="siphon-card-muted p-4 text-xs text-[var(--siphon-ink-secondary)] space-y-1.5">
            <div className="font-medium text-[var(--siphon-ink)]">Offline host recovery required:</div>
            <div className="font-mono break-all">
              npx tsx scripts/reset-owner.ts --confirm-owner-reset
            </div>
            <div className="text-[var(--siphon-ink-muted)]">
              Preserves the existing file as a 0600 forensic backup, logs the reset, replaces credentials, and invalidates prior sessions.
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="relative min-h-screen flex items-center justify-center p-4 sm:p-6">
      <AmbientBackdrop />

      <div className="fixed top-4 right-4 sm:top-5 sm:right-6 z-20">
        <ThemeToggle theme={theme} onToggle={onToggleTheme} />
      </div>

      <div className="relative z-10 w-full max-w-md siphon-card p-7 sm:p-9 space-y-6 siphon-page-enter">
        <div className="space-y-2.5">
          <div className="inline-flex items-center gap-2 text-xs font-mono text-[var(--siphon-ink-muted)]">
            {isSetup ? (
              <ShieldCheck className="w-4 h-4 text-[var(--siphon-ink)]" />
            ) : (
              <Lock className="w-4 h-4 text-[var(--siphon-ink)]" />
            )}
            <span>ACA Control Plane · Loopback Only</span>
          </div>
          <h1 className="siphon-display text-[2.2rem] leading-[1.08] text-[var(--siphon-ink)]">
            {isSetup ? 'Claim Owner credential' : 'Owner sign-in required'}
          </h1>
          <p className="text-sm leading-relaxed text-[var(--siphon-ink-muted)]">
            {isSetup
              ? 'Enter the one-time loopback bootstrap token written to smp-workspace/_auth/bootstrap.token (mode 0600) and set the Owner password. This setup locks immediately once claimed.'
              : 'Enter the Owner password to open a verified in-memory session for this Control Plane.'}
          </p>
        </div>

        {error && (
          <div role="alert" className="siphon-alert-error px-3.5 py-2.5 text-sm">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {isSetup && (
            <div>
              <label
                htmlFor="bootstrap-token"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                One-time bootstrap token
              </label>
              <input
                id="bootstrap-token"
                type="password"
                required
                autoFocus
                autoComplete="off"
                value={bootstrapToken}
                onChange={(e) => setBootstrapToken(e.target.value)}
                placeholder="Paste token from _auth/bootstrap.token"
                className="siphon-input w-full px-3.5 py-2.5 text-sm font-mono"
              />
            </div>
          )}

          <div>
            <label
              htmlFor="owner-password"
              className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
            >
              Owner password
            </label>
            <input
              id="owner-password"
              type="password"
              required
              autoFocus={!isSetup}
              minLength={isSetup ? 10 : 1}
              maxLength={256}
              autoComplete={isSetup ? 'new-password' : 'current-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={isSetup ? '10–256 chars, no outer whitespace' : 'Enter Owner password'}
              className="siphon-input w-full px-3.5 py-2.5 text-sm"
            />
          </div>

          {isSetup && (
            <div>
              <label
                htmlFor="owner-password-confirm"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Confirm password
              </label>
              <input
                id="owner-password-confirm"
                type="password"
                required
                minLength={10}
                maxLength={256}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Repeat Owner password"
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="siphon-btn-primary w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium disabled:opacity-50 cursor-pointer"
          >
            {submitting
              ? isSetup
                ? 'Saving...'
                : 'Signing in...'
              : isSetup
                ? 'Claim Owner session'
                : 'Unlock Control Plane'}
          </button>
        </form>

        <div className="border-t border-[var(--siphon-divider)] pt-4 text-xs leading-relaxed text-[var(--siphon-ink-muted)] space-y-1.5">
          <div>
            Session tokens remain in browser memory only (8h max, 30m idle timeout) and clear on reload or sign-out.
          </div>
          {isSetup ? (
            <div>
              Bootstrap requires local host access to{' '}
              <span className="font-mono text-[var(--siphon-ink)]">_auth/bootstrap.token</span>. Restarting before claim rotates the token.
            </div>
          ) : (
            <div>
              Active credential source:{' '}
              <span className="font-mono text-[var(--siphon-ink)]">
                {status.source === 'env' ? 'OWNER_PASSWORD env (no local store)' : 'local claimed hash'}
              </span>
              .
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
