import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { IdentityUser, RoleDefinition } from '../../types/security';
import {
  Users, ShieldCheck, KeyRound, Lock, Plus, RefreshCw, UserRound, CheckCircle2,
  XCircle, FileKey, Save, UserX
} from 'lucide-react';

interface ApiUser {
  id: string;
  tenantId: string;
  fullName: string;
  username: string;
  email: string;
  status: string;
  roles: string[];
  failedLoginAttempts: number;
  lockedUntil: string;
  createdAt: string;
  updatedAt: string;
}

interface IdentityAndRbacManagerProps {
  identities: IdentityUser[];
  roles: RoleDefinition[];
  tenants: { id: string; name: string }[];
  selectedTenantId: string;
  activeJwtToken: string;
}

const API_PATH = '/api/v1/identity/users';

const BACKEND_ROLES: RoleDefinition[] = [
  { name: 'ROLE_SUPER_ADMIN', description: 'Administração global do sistema.', permissions: ['identity:*', 'policy:*', 'access:*', 'audit:*'], isSystem: true },
  { name: 'ROLE_SECURITY_ADMIN', description: 'Administração de segurança dentro do tenant.', permissions: ['identity:*', 'policy:*', 'audit:read'], isSystem: true },
  { name: 'ROLE_TENANT_ADMIN', description: 'Administração de identidades do tenant.', permissions: ['identity:*', 'audit:read'], isSystem: true },
  { name: 'ROLE_SECURITY_ANALYST', description: 'Análise operacional de segurança.', permissions: ['risk:read', 'audit:read', 'policy:read'], isSystem: true },
  { name: 'ROLE_AUDITOR', description: 'Consulta e verificação de evidências de auditoria.', permissions: ['audit:read', 'audit:verify'], isSystem: true },
  { name: 'ROLE_SERVICE_ACCOUNT', description: 'Identidade técnica para integração controlada.', permissions: ['api:read'], isSystem: true },
  { name: 'ROLE_STANDARD_USER', description: 'Usuário padrão com menor privilégio.', permissions: ['identity:self'], isSystem: true }
];

function toIdentityUser(user: ApiUser): IdentityUser {
  return {
    id: user.id,
    tenantId: user.tenantId,
    email: user.email,
    fullName: user.fullName,
    status: user.status === 'DISABLED' ? 'SUSPENDED' : user.status === 'LOCKED' ? 'LOCKED' : 'ACTIVE',
    mfaEnabled: false,
    mfaType: 'NONE',
    roles: user.roles,
    lastLoginIp: '',
    lastLoginGeo: { city: '', country: '', lat: 0, lng: 0 },
    lastLoginAt: '',
    failedLoginAttempts: user.failedLoginAttempts
  };
}

export const IdentityAndRbacManager: React.FC<IdentityAndRbacManagerProps> = ({
  selectedTenantId,
  activeJwtToken
}) => {
  const [users, setUsers] = useState<ApiUser[]>([]);
  const [selectedUserId, setSelectedUserId] = useState('');
  const [activeSubTab, setActiveSubTab] = useState<'users' | 'rbac-matrix' | 'hashing'>('users');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [showCreate, setShowCreate] = useState(false);
  const [profile, setProfile] = useState({ fullName: '', email: '' });
  const [newUser, setNewUser] = useState({ fullName: '', username: '', email: '', password: '', roles: ['ROLE_STANDARD_USER'] });
  const [newPassword, setNewPassword] = useState('');

  const selectedUser = useMemo(() => users.find(u => u.id === selectedUserId) ?? users[0], [users, selectedUserId]);

  const hasBackendClaims = useMemo(() => {
    if (!activeJwtToken) return false;
    try {
      const payload = JSON.parse(atob(activeJwtToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
      return typeof payload.tenant_id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(payload.sub);
    } catch {
      return false;
    }
  }, [activeJwtToken]);

  const api = useCallback(async (path = '', init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set('Accept', 'application/json');
    headers.set('Content-Type', 'application/json');
    if (activeJwtToken) headers.set('Authorization', `Bearer ${activeJwtToken}`);
    const response = await fetch(`${API_PATH}${path}`, { ...init, headers });
    const contentType = response.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await response.json() : null;
    if (!response.ok) {
      throw new Error(data?.error || `HTTP_${response.status}`);
    }
    return data;
  }, [activeJwtToken]);

  const loadUsers = useCallback(async () => {
    if (!hasBackendClaims) return;
    setLoading(true); setError('');
    try {
      const data = await api();
      setUsers(Array.isArray(data) ? data : []);
      setSelectedUserId(current => current || data?.[0]?.id || '');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Falha ao carregar usuários.');
    } finally {
      setLoading(false);
    }
  }, [activeJwtToken, api, hasBackendClaims]);

  useEffect(() => { void loadUsers(); }, [loadUsers]);

  useEffect(() => {
    if (selectedUser) setProfile({ fullName: selectedUser.fullName, email: selectedUser.email });
  }, [selectedUser]);

  const run = async (action: () => Promise<void>) => {
    setSaving(true); setError(''); setMessage('');
    try { await action(); setMessage('Operação concluída com sucesso.'); await loadUsers(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Operação recusada pelo backend.'); }
    finally { setSaving(false); }
  };

  const createUser = async (event: React.FormEvent) => {
    event.preventDefault();
    await run(async () => {
      await api('', { method: 'POST', body: JSON.stringify(newUser) });
      setShowCreate(false);
      setNewUser({ fullName: '', username: '', email: '', password: '', roles: ['ROLE_STANDARD_USER'] });
    });
  };

  const updateProfile = async () => {
    if (!selectedUser) return;
    await run(async () => {
      await api(`/${selectedUser.id}`, { method: 'PATCH', body: JSON.stringify(profile) });
    });
  };

  const updateStatus = async (status: 'ACTIVE' | 'DISABLED' | 'LOCKED') => {
    if (!selectedUser) return;
    await run(async () => {
      await api(`/${selectedUser.id}/status`, { method: 'PATCH', body: JSON.stringify({ status }) });
    });
  };

  const updateRoles = async (role: string) => {
    if (!selectedUser) return;
    const roles = selectedUser.roles.includes(role)
      ? selectedUser.roles.filter(r => r !== role)
      : [...selectedUser.roles, role];
    if (!roles.length) return;
    await run(async () => {
      await api(`/${selectedUser.id}/roles`, { method: 'PUT', body: JSON.stringify({ roles }) });
    });
  };

  const changePassword = async () => {
    if (!selectedUser || !newPassword) return;
    await run(async () => {
      await api(`/${selectedUser.id}/password`, {
        method: 'POST',
        body: JSON.stringify({ currentPassword: '', newPassword })
      });
      setNewPassword('');
    });
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-xs">
        <div>
          <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
            <Users className="w-4 h-4" /><span>Multi-Tenant Identity &amp; RBAC</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">Administração real de identidades</h2>
          <p className="text-xs text-slate-500 mt-1">Esta interface consome a API V4; alterações não são mantidas em estado local.</p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => void loadUsers()} className="px-3 py-2 rounded-md border border-slate-200 text-xs font-bold flex items-center gap-2">
            <RefreshCw className="w-3.5 h-3.5" /> Atualizar
          </button>
          <button onClick={() => setShowCreate(true)} className="px-3 py-2 rounded-md bg-blue-600 text-white text-xs font-bold flex items-center gap-2">
            <Plus className="w-3.5 h-3.5" /> Novo usuário
          </button>
        </div>
      </div>

      {message && <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 flex gap-2"><CheckCircle2 className="w-4 h-4" />{message}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-800 flex gap-2"><XCircle className="w-4 h-4" />{error}</div>}

      {!hasBackendClaims && (
        <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-800">
          Sessão atual sem claims V4 compatíveis (<code>tenant_id</code> + <code>sub</code> UUID). A administração real permanece bloqueada até uma sessão emitida pelo backend.
        </div>
      )}

      <div className="flex space-x-1 bg-slate-100 p-1 rounded-md border border-slate-200 w-fit">
        {(['users', 'rbac-matrix', 'hashing'] as const).map(tab => (
          <button key={tab} onClick={() => setActiveSubTab(tab)} className={`px-3 py-1.5 rounded text-xs font-bold ${activeSubTab === tab ? 'bg-white text-blue-700 shadow-2xs' : 'text-slate-600'}`}>
            {tab === 'users' ? 'Diretório de Usuários' : tab === 'rbac-matrix' ? 'Matriz de Permissões' : 'Argon2id'}
          </button>
        ))}
      </div>

      {activeSubTab === 'users' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 space-y-3">
            <div className="text-xs font-bold text-slate-500 uppercase tracking-wider">Identidades do tenant</div>
            {loading && <div className="text-xs text-slate-500">Carregando identidades...</div>}
            {!loading && !users.length && <div className="p-6 bg-white border rounded-lg text-xs text-slate-500">Nenhuma identidade retornada pela API.</div>}
            {users.map(user => (
              <button key={user.id} onClick={() => setSelectedUserId(user.id)} className={`w-full text-left p-4 rounded-lg border transition ${selectedUser?.id === user.id ? 'bg-blue-50 border-blue-500' : 'bg-white border-slate-200 hover:bg-slate-50'}`}>
                <div className="flex items-start justify-between">
                  <div><h4 className="text-sm font-bold text-slate-900">{user.fullName}</h4><div className="text-xs text-slate-500 font-mono mt-0.5">{user.username} · {user.email}</div></div>
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-100 text-slate-700">{user.status}</span>
                </div>
                <div className="mt-3 flex flex-wrap gap-1.5">{user.roles.map(r => <span key={r} className="px-2 py-0.5 rounded bg-slate-100 text-[10px] font-mono font-bold">{r}</span>)}</div>
              </button>
            ))}
          </div>

          <div className="lg:col-span-7">
            {selectedUser ? (
              <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-5">
                <div className="flex items-center justify-between border-b pb-3">
                  <div><h3 className="text-sm font-bold">Identidade e ciclo de vida</h3><div className="text-[10px] font-mono text-slate-500 mt-1">{selectedUser.id}</div></div>
                  <span className="text-[10px] font-mono bg-blue-50 text-blue-700 px-2 py-1 rounded">{selectedTenantId}</span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <label className="text-xs font-bold">Nome<input className="mt-1 w-full border rounded-md px-3 py-2 font-normal" value={profile.fullName} onChange={e => setProfile({...profile, fullName: e.target.value})}/></label>
                  <label className="text-xs font-bold">Email<input className="mt-1 w-full border rounded-md px-3 py-2 font-normal" value={profile.email} onChange={e => setProfile({...profile, email: e.target.value})}/></label>
                </div>
                <button disabled={saving} onClick={() => void updateProfile()} className="px-3 py-2 rounded-md bg-slate-900 text-white text-xs font-bold flex gap-2 items-center"><Save className="w-3.5 h-3.5"/>Salvar perfil</button>

                <div className="border-t pt-4">
                  <span className="text-[10px] text-slate-500 font-bold uppercase">Status da conta</span>
                  <div className="flex flex-wrap gap-2 mt-2">
                    <button onClick={() => void updateStatus('ACTIVE')} className="px-3 py-2 rounded-md border text-xs font-bold">Ativar</button>
                    <button onClick={() => void updateStatus('DISABLED')} className="px-3 py-2 rounded-md border text-xs font-bold">Desabilitar</button>
                    <button onClick={() => void updateStatus('LOCKED')} className="px-3 py-2 rounded-md border text-xs font-bold flex gap-1"><Lock className="w-3 h-3"/>Bloquear</button>
                  </div>
                </div>

                <div className="border-t pt-4">
                  <span className="text-[10px] text-slate-500 font-bold uppercase">Papéis atribuídos</span>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-2">
                    {BACKEND_ROLES.map(role => {
                      const has = selectedUser.roles.includes(role.name);
                      return <button key={role.name} onClick={() => void updateRoles(role.name)} className={`p-3 rounded-md border text-left ${has ? 'bg-blue-50 border-blue-400' : 'bg-white border-slate-200'}`}>
                        <div className="text-xs font-bold font-mono">{role.name}</div><div className="text-[10px] text-slate-500 mt-1">{role.description}</div>
                      </button>;
                    })}
                  </div>
                </div>

                <div className="border-t pt-4">
                  <span className="text-[10px] text-slate-500 font-bold uppercase">Senha</span>
                  <div className="flex gap-2 mt-2">
                    <input type="password" placeholder="Nova senha" className="flex-1 border rounded-md px-3 py-2 text-xs" value={newPassword} onChange={e => setNewPassword(e.target.value)}/>
                    <button disabled={saving || !newPassword} onClick={() => void changePassword()} className="px-3 py-2 rounded-md bg-blue-600 text-white text-xs font-bold flex gap-2 items-center"><KeyRound className="w-3.5 h-3.5"/>Alterar</button>
                  </div>
                  <p className="text-[10px] text-slate-500 mt-2">Para o próprio usuário, o backend exige a senha atual. Administradores podem alterar a senha do alvo.</p>
                </div>

                <div className="border-t pt-4 text-[10px] text-slate-500">
                  MFA não é simulado nesta tela. A administração de fatores continuará vinculada ao fluxo MFA real do backend.
                </div>
              </div>
            ) : <div className="p-6 bg-white border rounded-lg text-xs text-slate-500">Selecione uma identidade.</div>}
          </div>
        </div>
      )}

      {activeSubTab === 'rbac-matrix' && (
        <div className="bg-white border border-slate-200 rounded-lg p-5 overflow-x-auto shadow-xs">
          <table className="w-full text-xs text-left"><thead><tr className="border-b text-slate-500 font-bold uppercase text-[10px]"><th className="pb-3">Role</th><th className="pb-3">Descrição</th><th className="pb-3">Permissões</th><th className="pb-3">Escopo</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{BACKEND_ROLES.map(r => <tr key={r.name}><td className="py-3 font-bold text-blue-700 font-mono">{r.name}</td><td className="py-3">{r.description}</td><td className="py-3"><div className="flex flex-wrap gap-1">{r.permissions.map(p => <span key={p} className="bg-slate-100 px-2 py-0.5 rounded text-[10px]">{p}</span>)}</div></td><td className="py-3 text-slate-500">{r.isSystem ? 'System' : 'Tenant'}</td></tr>)}</tbody>
          </table>
        </div>
      )}

      {activeSubTab === 'hashing' && (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4 shadow-xs">
          <h3 className="text-sm font-bold flex items-center gap-2"><FileKey className="w-4 h-4 text-blue-600"/>Argon2id</h3>
          <p className="text-xs text-slate-600">A camada de identidade V4 utiliza Argon2id no backend. A interface não executa nem simula hashing de credenciais.</p>
          <div className="grid md:grid-cols-3 gap-3 text-xs"><div className="p-4 rounded-lg bg-slate-50 border"><b>Iterações</b><div>3</div></div><div className="p-4 rounded-lg bg-slate-50 border"><b>Memória</b><div>65.536 KiB</div></div><div className="p-4 rounded-lg bg-slate-50 border"><b>Paralelismo</b><div>2</div></div></div>
        </div>
      )}

      {showCreate && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center p-4 z-50">
          <form onSubmit={createUser} className="bg-white rounded-lg p-6 w-full max-w-lg space-y-4 shadow-2xl">
            <div className="flex justify-between"><h3 className="font-bold">Criar identidade</h3><button type="button" onClick={() => setShowCreate(false)}>×</button></div>
            {(['fullName','username','email','password'] as const).map(field => <label key={field} className="block text-xs font-bold">{field === 'fullName' ? 'Nome completo' : field}<input required={field !== 'fullName'} type={field === 'password' ? 'password' : 'text'} className="mt-1 w-full border rounded-md px-3 py-2 font-normal" value={newUser[field]} onChange={e => setNewUser({...newUser, [field]: e.target.value})}/></label>)}
            <div><div className="text-xs font-bold mb-2">Roles</div><div className="flex flex-wrap gap-2">{BACKEND_ROLES.map(r => <button type="button" key={r.name} onClick={() => setNewUser({...newUser, roles: newUser.roles.includes(r.name) ? newUser.roles.filter(x => x !== r.name) : [...newUser.roles, r.name]})} className={`px-2 py-1 rounded border text-[10px] ${newUser.roles.includes(r.name) ? 'bg-blue-50 border-blue-400' : ''}`}>{r.name}</button>)}</div></div>
            <div className="flex justify-end gap-2"><button type="button" onClick={() => setShowCreate(false)} className="px-3 py-2 border rounded text-xs">Cancelar</button><button disabled={saving} className="px-3 py-2 bg-blue-600 text-white rounded text-xs font-bold"><UserRound className="inline w-3 h-3 mr-1"/>Criar</button></div>
          </form>
        </div>
      )}
    </div>
  );
};
