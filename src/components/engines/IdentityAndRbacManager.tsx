import React, { useState } from 'react';
import { IdentityUser, RoleDefinition, Tenant } from '../../types/security';
import { 
  Users, 
  ShieldCheck, 
  Key, 
  Lock, 
  Check, 
  Plus, 
  Smartphone, 
  Fingerprint, 
  Sparkles,
  Layers,
  FileKey
} from 'lucide-react';

interface IdentityAndRbacManagerProps {
  identities: IdentityUser[];
  roles: RoleDefinition[];
  tenants: Tenant[];
  selectedTenantId: string;
  onUpdateIdentity: (user: IdentityUser) => void;
}

export const IdentityAndRbacManager: React.FC<IdentityAndRbacManagerProps> = ({
  identities,
  roles,
  tenants,
  selectedTenantId,
  onUpdateIdentity
}) => {
  const [selectedUserId, setSelectedUserId] = useState<string>(identities[0]?.id || '');
  const [activeSubTab, setActiveSubTab] = useState<'users' | 'rbac-matrix' | 'hashing'>('users');

  const tenantUsers = identities.filter(u => u.tenantId === selectedTenantId);
  const selectedUser = identities.find(u => u.id === selectedUserId) || identities[0];

  const handleToggleMfa = (user: IdentityUser) => {
    const updated: IdentityUser = {
      ...user,
      mfaEnabled: !user.mfaEnabled,
      mfaType: !user.mfaEnabled ? 'WEBAUTHN' : 'NONE'
    };
    onUpdateIdentity(updated);
  };

  const handleToggleRole = (user: IdentityUser, roleName: string) => {
    let updatedRoles = [...user.roles];
    if (updatedRoles.includes(roleName)) {
      if (updatedRoles.length === 1) return; // Must have at least 1 role
      updatedRoles = updatedRoles.filter(r => r !== roleName);
    } else {
      updatedRoles.push(roleName);
    }
    onUpdateIdentity({ ...user, roles: updatedRoles });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-xs">
        <div>
          <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
            <Users className="w-4 h-4" />
            <span>Multi-Tenant Identity &amp; Role-Based Access Control</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
            Identity Lifecycle, MFA &amp; Authorization Matrix
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Gerenciamento de identidades, credenciais seguras, autenticação multifator (FIDO2/WebAuthn) e matriz granular de permissões RBAC/ABAC.
          </p>
        </div>

        {/* Sub-navigation */}
        <div className="flex space-x-1 bg-slate-100 p-1 rounded-md border border-slate-200">
          <button
            onClick={() => setActiveSubTab('users')}
            className={`px-3 py-1.5 rounded text-xs font-bold transition ${
              activeSubTab === 'users' ? 'bg-white text-blue-700 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Diretório de Usuários
          </button>
          <button
            onClick={() => setActiveSubTab('rbac-matrix')}
            className={`px-3 py-1.5 rounded text-xs font-bold transition ${
              activeSubTab === 'rbac-matrix' ? 'bg-white text-blue-700 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Matriz de Permissões
          </button>
          <button
            onClick={() => setActiveSubTab('hashing')}
            className={`px-3 py-1.5 rounded text-xs font-bold transition ${
              activeSubTab === 'hashing' ? 'bg-white text-blue-700 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Argon2id Hashing Benchmark
          </button>
        </div>
      </div>

      {activeSubTab === 'users' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* User List */}
          <div className="lg:col-span-6 space-y-3">
            <div className="text-xs font-bold text-slate-500 uppercase tracking-wider">
              Identidades do Tenant ({tenantUsers.length} Usuários)
            </div>

            <div className="space-y-2">
              {tenantUsers.map((user) => {
                const isSelected = selectedUserId === user.id;
                return (
                  <div
                    key={user.id}
                    onClick={() => setSelectedUserId(user.id)}
                    className={`p-4 rounded-lg border cursor-pointer transition-all shadow-xs ${
                      isSelected
                        ? 'bg-blue-50/80 border-blue-500 shadow-2xs'
                        : 'bg-white border-slate-200 hover:border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-start justify-between">
                      <div>
                        <h4 className="text-sm font-bold text-slate-900">{user.fullName}</h4>
                        <div className="text-xs text-slate-500 font-mono mt-0.5">{user.email}</div>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        user.status === 'ACTIVE' ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'
                      }`}>
                        {user.status}
                      </span>
                    </div>

                    <div className="mt-3 flex flex-wrap items-center gap-1.5">
                      {user.roles.map(r => (
                        <span key={r} className="px-2 py-0.5 rounded bg-slate-100 text-[10px] font-mono font-bold text-slate-700 border border-slate-200">
                          {r}
                        </span>
                      ))}
                      {user.mfaEnabled && (
                        <span className="px-2 py-0.5 rounded bg-emerald-100 text-[10px] font-bold text-emerald-800 border border-emerald-200 flex items-center space-x-1">
                          <Fingerprint className="w-3 h-3" />
                          <span>{user.mfaType}</span>
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* User Details & Controls */}
          <div className="lg:col-span-6 space-y-4">
            <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 shadow-xs">
              <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                <h3 className="text-sm font-bold text-slate-900">Configuração de Acesso &amp; Fatores MFA</h3>
                <span className="text-xs font-mono font-bold text-blue-600 bg-blue-50 px-2 py-0.5 rounded border border-blue-200">{selectedUser.id}</span>
              </div>

              {/* MFA Switch */}
              <div className="bg-slate-50 border border-slate-200 rounded-lg p-4 flex items-center justify-between">
                <div>
                  <div className="text-xs font-bold text-slate-900">Multi-Factor Authentication (MFA)</div>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    {selectedUser.mfaEnabled ? `Ativo via ${selectedUser.mfaType} (Anti-replay habilitado)` : 'Desabilitado (Acesso restrito)'}
                  </p>
                </div>
                <button
                  onClick={() => handleToggleMfa(selectedUser)}
                  className={`px-3.5 py-1.5 rounded-md text-xs font-bold transition shadow-xs ${
                    selectedUser.mfaEnabled
                      ? 'bg-rose-600 hover:bg-rose-700 text-white'
                      : 'bg-blue-600 hover:bg-blue-700 text-white'
                  }`}
                >
                  {selectedUser.mfaEnabled ? 'Desativar MFA' : 'Ativar WebAuthn'}
                </button>
              </div>

              {/* Roles Toggle */}
              <div className="space-y-2">
                <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">
                  Papéis Atribuídos (RBAC Hierarchy)
                </span>
                <div className="space-y-1.5">
                  {roles.map(role => {
                    const hasRole = selectedUser.roles.includes(role.name);
                    return (
                      <div
                        key={role.name}
                        onClick={() => handleToggleRole(selectedUser, role.name)}
                        className={`p-2.5 rounded-md border flex items-center justify-between cursor-pointer text-xs transition shadow-2xs ${
                          hasRole
                            ? 'bg-blue-50 border-blue-400 text-slate-900'
                            : 'bg-white border-slate-200 text-slate-600 hover:border-slate-300 hover:bg-slate-50'
                        }`}
                      >
                        <div>
                          <div className="font-bold font-mono text-slate-900">{role.name}</div>
                          <div className="text-[11px] text-slate-500">{role.description}</div>
                        </div>
                        <div className={`w-4 h-4 rounded border flex items-center justify-center ${
                          hasRole ? 'bg-blue-600 border-blue-600 text-white' : 'border-slate-300 bg-white'
                        }`}>
                          {hasRole && <Check className="w-3 h-3 stroke-[3]" />}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {activeSubTab === 'rbac-matrix' && (
        <div className="bg-white border border-slate-200 rounded-lg p-5 overflow-x-auto shadow-xs">
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 font-bold uppercase text-[10px]">
                <th className="pb-3">Role Name</th>
                <th className="pb-3">Description</th>
                <th className="pb-3">Fine-Grained Permissions</th>
                <th className="pb-3">Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {roles.map((r) => (
                <tr key={r.name} className="hover:bg-slate-50">
                  <td className="py-3 font-bold text-blue-700">{r.name}</td>
                  <td className="py-3 text-slate-700 font-sans">{r.description}</td>
                  <td className="py-3">
                    <div className="flex flex-wrap gap-1">
                      {r.permissions.map(p => (
                        <span key={p} className="bg-slate-100 px-2 py-0.5 rounded text-slate-800 border border-slate-200 text-[10px] font-bold">
                          {p}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="py-3 text-slate-500 font-sans">
                    {r.isSystem ? 'System Fixed' : 'Tenant Dynamic'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeSubTab === 'hashing' && (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4 shadow-xs">
          <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
            <FileKey className="w-4 h-4 text-blue-600" />
            <span>Configuração de Algoritmo de Hashing de Credenciais (Argon2id vs BCrypt)</span>
          </h3>

          <p className="text-xs text-slate-600 leading-relaxed">
            Em conformidade com a <strong>ADR-0006</strong> e padrões NIST/OWASP, a camada de identidade do Triminds adota <strong>Argon2id</strong> com parâmetros de resistência a ataques acelerados por GPU/ASIC.
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
            <div className="bg-[#0F172A] p-4 rounded-lg border border-slate-800 space-y-2">
              <span className="text-slate-400 uppercase font-bold text-[10px]">Padrão Legado (BCrypt 12 Rounds)</span>
              <ul className="text-slate-300 space-y-1 text-[11px]">
                <li>• Custo de CPU: 12 log_rounds (~250ms)</li>
                <li>• Memória: Fixo em 4 KB (Vulnerável a ataques com GPU)</li>
                <li>• Salt: 128-bit automático</li>
              </ul>
            </div>

            <div className="bg-[#0F172A] p-4 rounded-lg border border-blue-500/50 space-y-2 shadow-xs">
              <span className="text-emerald-400 uppercase font-bold text-[10px]">Recomendado em Produção (Argon2id)</span>
              <ul className="text-emerald-300 space-y-1 text-[11px]">
                <li>• Memória: 64 MB (65,536 KB) Memory-hard</li>
                <li>• Iterações: 3 passes • Paralelismo: 4 threads</li>
                <li>• Pepper Criptográfico: Injetado via KMS/Vault</li>
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
