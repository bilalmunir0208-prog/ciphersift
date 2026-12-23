import React, { useEffect, useMemo, useState } from 'react';
import {
  Eye,
  EyeOff,
  Lock,
  LogIn,
  Mail,
  Shield,
  User,
  UserPlus,
  X,
} from 'lucide-react';
import { useAppContext } from '../../hooks/useAppContext';
import { useToast } from '../../hooks/useToast';
import { ApiValidationError } from '../../services/api';
import { evaluatePasswordStrength } from '../../services/encryption';
import { AlertBanner } from '../common/AlertBanner';
import { Button } from '../common/Button';

export function AuthModal() {
  const {
    authModalOpen,
    authModalMode,
    openAuthModal,
    closeAuthModal,
    login,
    register,
    backendStatus,
  } = useAppContext();
  const { notify } = useToast();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (authModalOpen) {
      setError(null);
      setPassword('');
      setConfirmPassword('');
    }
  }, [authModalOpen, authModalMode]);

  useEffect(() => {
    if (!authModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closeAuthModal();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [authModalOpen, closeAuthModal]);

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  if (!authModalOpen) return null;

  const isRegister = authModalMode === 'register';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const cleanedEmail = email.trim();
    if (!cleanedEmail || !cleanedEmail.includes('@')) {
      setError('Enter a valid email address.');
      return;
    }

    if (isRegister) {
      const cleanedName = fullName.trim();
      if (cleanedName.length < 2) {
        setError('Full name must be at least 2 characters.');
        return;
      }
      if (password.length < 6) {
        setError('Password must be at least 6 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    } else if (!password) {
      setError('Enter your password to sign in.');
      return;
    }

    setSubmitting(true);
    try {
      if (isRegister) {
        const created = await register(fullName.trim(), cleanedEmail, password);
        notify('success', `Welcome, ${created.full_name}`, 'Account created and signed in.');
      } else {
        const signedIn = await login(cleanedEmail, password);
        notify('success', `Signed in as ${signedIn.full_name}`, 'Your personal scan history is now active.');
      }
      setFullName('');
      setEmail('');
      setPassword('');
      setConfirmPassword('');
    } catch (err) {
      if (err instanceof ApiValidationError) {
        setError(err.message);
      } else {
        setError(
          'Unable to reach the CipherSift backend (http://localhost:8000). Start the FastAPI server to sign in, or continue as Guest.'
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
    >
      <div
        className="fixed inset-0 bg-black/75 backdrop-blur-sm"
        onClick={closeAuthModal}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-md rounded-2xl bg-[#0d141c] border border-[#14b8a6]/35 shadow-vyra-glow overflow-hidden">
        {/* Header */}
        <div className="px-6 pt-5 pb-4 border-b border-[#1b2634] flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 rounded-xl bg-[#14b8a6]/15 border border-[#14b8a6]/40 flex items-center justify-center text-[#2dd4bf]">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h2 id="auth-modal-title" className="text-base font-bold text-white">
                {isRegister ? 'Create CipherSift Account' : 'Sign In to CipherSift'}
              </h2>
              <p className="text-xs text-vyra-muted mt-0.5">
                {isRegister
                  ? 'Save and filter scan history privately per account'
                  : 'Access your personal SQLite scan history'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeAuthModal}
            aria-label="Close modal"
            className="p-1.5 rounded-lg text-vyra-muted hover:text-white hover:bg-[#121c27] transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Mode Tabs */}
        <div className="px-6 pt-4">
          <div className="grid grid-cols-2 rounded-xl bg-[#06090e] border border-[#1b2634] p-1 gap-1">
            <button
              type="button"
              onClick={() => openAuthModal('login')}
              className={`inline-flex items-center justify-center gap-1.5 py-2 rounded-lg text-xs font-semibold transition-all ${
                !isRegister
                  ? 'bg-[#14b8a6] text-[#06090e] shadow-sm'
                  : 'text-vyra-muted hover:text-white'
              }`}
            >
              <LogIn className="h-3.5 w-3.5" />
              Sign In
            </button>
            <button
              type="button"
              onClick={() => openAuthModal('register')}
              className={`inline-flex items-center justify-center gap-1.5 py-2 rounded-lg text-xs font-semibold transition-all ${
                isRegister
                  ? 'bg-[#14b8a6] text-[#06090e] shadow-sm'
                  : 'text-vyra-muted hover:text-white'
              }`}
            >
              <UserPlus className="h-3.5 w-3.5" />
              Create Account
            </button>
          </div>
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} className="px-6 py-5 space-y-4">
          {backendStatus === 'offline' && (
            <AlertBanner variant="warning" title="FastAPI Backend Offline">
              Start the backend server on port 8000 to sign in or register, or continue using all
              8 tools as a Guest.
            </AlertBanner>
          )}

          {isRegister && (
            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1.5">
                Full Name
              </label>
              <div className="relative">
                <User className="h-4 w-4 text-vyra-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Mercer"
                  autoComplete="name"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-[#06090e] border border-[#1b2634] text-sm text-white placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-vyra-muted mb-1.5">
              Email Address
            </label>
            <div className="relative">
              <Mail className="h-4 w-4 text-vyra-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@example.com"
                autoComplete="email"
                className="w-full h-10 pl-9 pr-3 rounded-lg bg-[#06090e] border border-[#1b2634] text-sm text-white placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-vyra-muted mb-1.5">Password</label>
            <div className="relative">
              <Lock className="h-4 w-4 text-vyra-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={isRegister ? 'At least 6 characters' : 'Enter your password'}
                autoComplete={isRegister ? 'new-password' : 'current-password'}
                className="w-full h-10 pl-9 pr-10 rounded-lg bg-[#06090e] border border-[#1b2634] text-sm text-white placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-vyra-muted hover:text-white"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            {isRegister && password.length > 0 && (
              <div className="mt-2 space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-vyra-muted">PBKDF2-HMAC-SHA256 secured</span>
                  <span className="font-semibold" style={{ color: strength.color }}>
                    {strength.label}
                  </span>
                </div>
                <div className="h-1 w-full rounded-full bg-[#1b2634] overflow-hidden">
                  <div
                    className="h-full transition-all"
                    style={{ width: `${strength.score}%`, backgroundColor: strength.color }}
                  />
                </div>
              </div>
            )}
          </div>

          {isRegister && (
            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1.5">
                Confirm Password
              </label>
              <div className="relative">
                <Lock className="h-4 w-4 text-vyra-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                  autoComplete="new-password"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-[#06090e] border border-[#1b2634] text-sm text-white placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]"
                />
              </div>
            </div>
          )}

          {error && <AlertBanner variant="critical">{error}</AlertBanner>}

          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={submitting}
            className="w-full"
            icon={isRegister ? <UserPlus className="h-4 w-4" /> : <LogIn className="h-4 w-4" />}
          >
            {isRegister ? 'Create Account' : 'Sign In'}
          </Button>

          <div className="pt-2 border-t border-[#1b2634] flex items-center justify-between text-xs text-vyra-muted">
            <span>All 8 tools work without an account.</span>
            <button
              type="button"
              onClick={closeAuthModal}
              className="text-[#2dd4bf] hover:underline font-medium shrink-0 ml-2"
            >
              Continue as Guest
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
