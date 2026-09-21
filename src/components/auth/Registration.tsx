import React, { useState } from 'react';
import { AlertCircle, Building2, CheckCircle2, LockKeyhole, Shield, User, Mail } from 'lucide-react';

interface RegistrationProps {
  onBackToLogin: () => void;
  onRegistered: (tenantId: string, username: string, previewToken?: string) => void;
}

interface RegistrationResponse {
  tenantId?: string;
  username?: string;
  error?: string;
  accessToken?: string;
  preview?: boolean;
}

export const Registration: React.FC<RegistrationProps> = ({ onBackToLogin, onRegistered }) => {
  const [tenantName, setTenantName] = useState('');
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');

    if (password !== confirmPassword) {
      setError('As senhas não coincidem.');
      return;
    }
    if (password.length < 12) {
      setError('A senha deve possuir pelo menos 12 caracteres.');
      return;
    }

    setLoading(true);
    try {
      const response = await fetch('/api/v1/identity/registration', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ tenantName, fullName, username, email, password })
      });

      const data = (await response.json().catch(() => ({}))) as RegistrationResponse;
      if (!response.ok || !data.tenantId || !data.username) {
        setError(data.error || 'Não foi possível iniciar o cadastro.');
        return;
      }

      onRegistered(data.tenantId, data.username, data.accessToken);
    } catch {
      setError('Serviço de cadastro indisponível.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="min-h-screen bg-slate-950 flex items-center justify-center px-4 py-10 selection:bg-blue-600 selection:text-white">
      <div className="w-full max-w-lg">
        <div className="text-center mb-7">
          <div className="mx-auto w-14 h-14 rounded-2xl bg-gradient-to-tr from-blue-700 to-indigo-600 flex items-center justify-center shadow-xl shadow-blue-900/40 border border-blue-400/20">
            <Shield className="w-7 h-7 text-white" />
          </div>
          <h1 className="mt-5 text-2xl font-bold text-white tracking-tight">Criar organização</h1>
          <p className="mt-2 text-sm text-slate-400">O identificador técnico do tenant será criado pelo sistema.</p>
        </div>

        <form onSubmit={submit} className="bg-slate-900/90 backdrop-blur-md rounded-2xl border border-slate-800 shadow-2xl p-7 space-y-4">
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <Building2 className="w-3.5 h-3.5 text-blue-400" /> Organização
            </label>
            <input value={tenantName} onChange={e => setTenantName(e.target.value)} required maxLength={200}
              placeholder="Nome da organização"
              className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500" />
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <User className="w-3.5 h-3.5 text-blue-400" /> Administrador
            </label>
            <input value={fullName} onChange={e => setFullName(e.target.value)} required maxLength={200}
              placeholder="Nome completo"
              className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500" />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">Usuário</label>
              <input value={username} onChange={e => setUsername(e.target.value)} required minLength={3} maxLength={100}
                placeholder="admin"
                className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500" />
            </div>
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
                <Mail className="w-3.5 h-3.5 text-blue-400" /> E-mail
              </label>
              <input type="email" value={email} onChange={e => setEmail(e.target.value)} required maxLength={255}
                placeholder="admin@empresa.com"
                className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500" />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
                <LockKeyhole className="w-3.5 h-3.5 text-blue-400" /> Senha
              </label>
              <input type="password" value={password} onChange={e => setPassword(e.target.value)} required minLength={12}
                autoComplete="new-password"
                className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:ring-2 focus:ring-blue-500" />
            </div>
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">Confirmar senha</label>
              <input type="password" value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)} required minLength={12}
                autoComplete="new-password"
                className="w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:ring-2 focus:ring-blue-500" />
            </div>
          </div>

          {error && (
            <div role="alert" className="flex gap-2.5 rounded-xl bg-red-950/50 border border-red-800/60 p-3 text-xs text-red-300">
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0 text-red-400" /><span>{error}</span>
            </div>
          )}

          <button type="submit" disabled={loading}
            className="w-full rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium py-3 text-sm transition shadow-lg shadow-blue-600/30">
            {loading ? 'Criando organização...' : 'Criar organização'}
          </button>

          <button type="button" onClick={onBackToLogin}
            className="w-full rounded-xl border border-slate-700 text-slate-300 hover:bg-slate-800 py-3 text-sm transition">
            Já tenho acesso
          </button>
        </form>

        <div className="mt-5 flex items-center justify-center gap-2 text-xs text-slate-500">
          <CheckCircle2 className="w-3.5 h-3.5" /> Tenant ID atribuído automaticamente
        </div>
      </div>
    </main>
  );
};
