import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Lock, Mail, ShieldCheck, UserPlus, KeyRound } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../lib/api';
import { ArabicArchDivider, ArabicCornerFiligree, ArabicOctagonCrest } from '../components/ArabicOrnaments';
import { SilverButton } from '../components/GlassUI';

type Mode = 'login' | 'register' | 'verify' | 'reset_req' | 'reset_confirm';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState<Mode>('login');
  const [email, setEmail] = useState('');
  const [username, setUsername] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [token, setToken] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setBusy(true);
    try {
      if (mode === 'login') {
        await login(email, password);
        navigate('/');
      } else if (mode === 'register') {
        const res = await apiRequest('/auth/register', {
          method: 'POST',
          body: JSON.stringify({ email, username, full_name: fullName, password }),
        });
        setNotice(
          res.verification_token_preview
            ? `Registered! Verification token: ${res.verification_token_preview}`
            : 'Account created! Please verify your email.',
        );
        if (res.verification_token_preview) setToken(res.verification_token_preview);
        setMode('verify');
      } else if (mode === 'verify') {
        await apiRequest('/auth/verify-email', {
          method: 'POST',
          body: JSON.stringify({ token }),
        });
        setNotice('Email verified successfully. You may now sign in.');
        setMode('login');
      } else if (mode === 'reset_req') {
        const res = await apiRequest('/auth/password-reset/request', {
          method: 'POST',
          body: JSON.stringify({ email }),
        });
        setNotice(
          res.reset_token_preview
            ? `Reset token issued: ${res.reset_token_preview}`
            : res.message,
        );
        if (res.reset_token_preview) setToken(res.reset_token_preview);
        setMode('reset_confirm');
      } else if (mode === 'reset_confirm') {
        await apiRequest('/auth/password-reset/confirm', {
          method: 'POST',
          body: JSON.stringify({ token, new_password: password }),
        });
        setNotice('Password reset complete. Sign in with your new password.');
        setMode('login');
      }
    } catch (err: any) {
      setError(err.message || 'Authentication failed');
    } finally {
      setBusy(false);
    }
  };

  const fillAdminDemo = () => {
    setEmail('admin@aegisurl.io');
    setPassword('Admin@Aegis2026!');
    setMode('login');
  };

  return (
    <div className="min-h-screen aegis-ambient-bg flex items-center justify-center p-4">
      <div className="glass-panel-elevated rounded-3xl w-full max-w-md p-7 md:p-9 relative overflow-hidden">
        <ArabicCornerFiligree className="absolute top-0 right-0 w-44 h-44 opacity-80" />

        <div className="relative z-10">
          <div className="flex items-center gap-3 mb-2">
            <ArabicOctagonCrest className="w-10 h-10" />
            <div>
              <h1 className="font-brand text-2xl font-bold text-[#F1EDFF] tracking-widest">THREATCHECK</h1>
              <p className="text-xs uppercase tracking-[0.16em] text-[#C4B5FD]/75">
                Worldwide Threat Intelligence
              </p>
            </div>
          </div>

          <ArabicArchDivider className="my-4" />

          {error && (
            <div className="mb-4 p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-xs text-[#F1EDFF]">
              {error}
            </div>
          )}
          {notice && (
            <div className="mb-4 p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-xs text-[#F1EDFF] break-all">
              {notice}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {(mode === 'login' || mode === 'register' || mode === 'reset_req') && (
              <div>
                <label className="block text-xs uppercase tracking-wider text-[#9F96B8] mb-1.5">
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-[#9F96B8] absolute left-3.5 top-3" />
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@aegisurl.io"
                    className="glass-input w-full rounded-xl pl-10 pr-3.5 py-2.5 text-sm"
                  />
                </div>
              </div>
            )}

            {mode === 'register' && (
              <>
                <div>
                  <label className="block text-xs uppercase tracking-wider text-[#9F96B8] mb-1.5">
                    Username
                  </label>
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="sec_analyst"
                    className="glass-input w-full rounded-xl px-3.5 py-2.5 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs uppercase tracking-wider text-[#9F96B8] mb-1.5">
                    Full Name
                  </label>
                  <input
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Senior Threat Analyst"
                    className="glass-input w-full rounded-xl px-3.5 py-2.5 text-sm"
                  />
                </div>
              </>
            )}

            {(mode === 'verify' || mode === 'reset_confirm') && (
              <div>
                <label className="block text-xs uppercase tracking-wider text-[#9F96B8] mb-1.5">
                  Verification / Reset Token
                </label>
                <input
                  type="text"
                  required
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Paste issued token"
                  className="glass-input w-full rounded-xl px-3.5 py-2.5 text-sm font-mono"
                />
              </div>
            )}

            {(mode === 'login' || mode === 'register' || mode === 'reset_confirm') && (
              <div>
                <label className="block text-xs uppercase tracking-wider text-[#9F96B8] mb-1.5">
                  {mode === 'reset_confirm' ? 'New Password' : 'Password'}
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-[#9F96B8] absolute left-3.5 top-3" />
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="glass-input w-full rounded-xl pl-10 pr-3.5 py-2.5 text-sm"
                  />
                </div>
              </div>
            )}

            <SilverButton type="submit" disabled={busy} className="w-full py-2.5">
              <ShieldCheck className="w-4 h-4" />
              {busy
                ? 'Authenticating...'
                : mode === 'login'
                  ? 'Sign In to Command Center'
                  : mode === 'register'
                    ? 'Create Analyst Account'
                    : mode === 'verify'
                      ? 'Verify Email Token'
                      : mode === 'reset_req'
                        ? 'Request Password Reset'
                        : 'Confirm New Password'}
            </SilverButton>
          </form>

          {mode === 'login' && (
            <button
              type="button"
              onClick={fillAdminDemo}
              className="mt-3 w-full text-xs text-[#C4B5FD] hover:text-[#F1EDFF] py-2 rounded-xl border border-[#8B5CF6]/30 bg-[#211A35]/60 hover:bg-[#8B5CF6]/20 hover:border-[#C4B5FD]/50 transition"
            >
              Use Seeded SOC Admin Credentials (admin@aegisurl.io)
            </button>
          )}

          <div className="mt-5 pt-4 border-t border-[#8B5CF6]/25 flex flex-wrap items-center justify-between gap-2 text-xs text-[#C4B5FD]/75">
            {mode !== 'login' ? (
              <button type="button" onClick={() => setMode('login')} className="hover:text-[#F1EDFF]">
                Back to Sign In
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setMode('register')}
                className="inline-flex items-center gap-1 hover:text-[#F1EDFF]"
              >
                <UserPlus className="w-3.5 h-3.5" /> Register Account
              </button>
            )}
            <button
              type="button"
              onClick={() => setMode(mode === 'reset_req' ? 'login' : 'reset_req')}
              className="inline-flex items-center gap-1 hover:text-[#F1EDFF]"
            >
              <KeyRound className="w-3.5 h-3.5" /> Reset Password
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
