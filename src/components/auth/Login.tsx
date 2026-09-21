import React, { useState } from 'react';
import { Shield, LockKeyhole, AlertCircle, Building2, User, KeyRound, CheckCircle2 } from 'lucide-react';

interface LoginProps {
  onRegister?: () => void;
  onAuthenticated: (token: string, tenantId?: string, username?: string) => void;
}

interface LoginResponse {
  accessToken?: string;
  error?: string;
  message?: string;
}

export const Login: React.FC<LoginProps> = ({ onRegister, onAuthenticated }) => {
  const [tenantId, setTenantId] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [requiresMfa, setRequiresMfa] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError('');
    const cleanTenant = tenantId.trim();
    const cleanUsername = username.trim();
    const cleanPassword = password;

    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(cleanTenant)) {
      setError('Informe o Tenant ID UUID emitido pelo bootstrap do backend.');
      setLoading(false);
      return;
    }
    if (!cleanUsername || !cleanPassword) {
      setError('Informe usuário e senha.');
      setLoading(false);
      return;
    }

    try {
      const response = await fetch('/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          tenantId: cleanTenant,
          username: cleanUsername,
          password: cleanPassword,
          mfaCode: mfaCode.trim() || null
        })
      });

      const data = (await response.json().catch(() => ({}))) as LoginResponse;
      if (response.status === 428 || data.error === 'MFA_REQUIRED') {
        setRequiresMfa(true);
        setError('MFA requerido pelo servidor. Informe o código TOTP.');
        return;
      }

      if (!response.ok || !data.accessToken) {
        setError(data.message || data.error || 'Falha de autenticação.');
        return;
      }

      onAuthenticated(data.accessToken, cleanTenant, cleanUsername);
    } catch {
      setError('Serviço de autenticação indisponível. Nenhum login local ou token de demonstração será aceito.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="min-h-screen bg-slate-950 flex items-center justify-center px-4 py-12 selection:bg-blue-600 selection:text-white">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="mx-auto w-14 h-14 rounded-2xl bg-gradient-to-tr from-blue-700 to-indigo-600 flex items-center justify-center shadow-xl shadow-blue-900/40 border border-blue-400/20">
            <Shield className="w-7 h-7 text-white" />
          </div>
          <h1 className="mt-5 text-2xl font-bold text-white tracking-tight">Triminds Security Platform</h1>
          <p className="mt-2 text-sm text-slate-400">Zero-Trust Authentication &amp; Identity Gateway</p>
        </div>

        <form onSubmit={submit} className="bg-slate-900/90 backdrop-blur-md rounded-2xl border border-slate-800 shadow-2xl p-7 space-y-5">
          <div>
            <label htmlFor="tenantId" className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <Building2 className="w-3.5 h-3.5 text-blue-400" /> Tenant ID (UUID)
            </label>
            <input id="tenantId" type="text" value={tenantId} onChange={e => setTenantId(e.target.value)} required
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition" />
          </div>

          <div>
            <label htmlFor="username" className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <User className="w-3.5 h-3.5 text-blue-400" /> Usuário / Identity Principal
            </label>
            <input id="username" type="text" autoComplete="username" value={username} onChange={e => setUsername(e.target.value)} required
              placeholder="Digite seu usuário ou email"
              className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition" />
          </div>

          <div>
            <label htmlFor="password" className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <LockKeyhole className="w-3.5 h-3.5 text-blue-400" /> Senha
            </label>
            <input id="password" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required
              className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition" />
          </div>

          {requiresMfa && (
            <div>
              <label htmlFor="mfaCode" className="block text-xs font-semibold uppercase tracking-wider text-amber-400 mb-1.5 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5" /> Código TOTP
              </label>
              <input id="mfaCode" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={mfaCode}
                onChange={e => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))} placeholder="123456"
                className="w-full rounded-xl bg-amber-950/20 border border-amber-500/50 px-3.5 py-2.5 text-sm text-amber-200 tracking-[0.3em] font-mono focus:outline-none focus:ring-2 focus:ring-amber-500 transition" />
            </div>
          )}

          {error && (
            <div role="alert" className="flex gap-2.5 rounded-xl bg-red-950/50 border border-red-800/60 p-3 text-xs text-red-300">
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0 text-red-400" /><span>{error}</span>
            </div>
          )}

          <button type="submit" disabled={loading}
            className="w-full rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium py-3 text-sm transition shadow-lg shadow-blue-600/30 flex items-center justify-center gap-2">
            {loading ? 'Autenticando...' : 'Entrar na Plataforma'}
          </button>

          {onRegister && (
            <button type="button" onClick={onRegister}
              className="w-full rounded-xl border border-slate-700 text-slate-300 hover:bg-slate-800 py-3 text-sm transition">
              Criar organização / pré-cadastro
            </button>
          )}
        </form>

        <div className="mt-6 flex items-center justify-center gap-2 text-xs text-slate-500">
          <CheckCircle2 className="w-3.5 h-3.5" /> Sessões emitidas exclusivamente pelo backend V4
        </div>
      </div>
    </main>
  );
};
