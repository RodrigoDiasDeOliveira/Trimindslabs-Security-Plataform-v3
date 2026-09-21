import React, { useState } from 'react';
import { 
  Key, 
  ShieldCheck, 
  Copy, 
  Check, 
  RotateCw, 
  Ban, 
  FileText, 
  Sparkles, 
  Lock,
  Layers
} from 'lucide-react';
import { IdentityUser, Tenant } from '../../types/security';
import { mintJwtToken, revokeTokenJti, isTokenRevoked } from '../../services/securityEngines';

interface AuthTokenStudioProps {
  identities: IdentityUser[];
  tenants: Tenant[];
  selectedTenantId: string;
  activeJwtToken: string;
  setActiveJwtToken: (token: string) => void;
}

export const AuthTokenStudio: React.FC<AuthTokenStudioProps> = ({
  identities,
  tenants,
  selectedTenantId,
  activeJwtToken,
  setActiveJwtToken
}) => {
  const [selectedUserEmail, setSelectedUserEmail] = useState<string>(identities[0]?.email || '');
  const [ttlSeconds, setTtlSeconds] = useState<number>(900);
  const [copied, setCopied] = useState<boolean>(false);
  const [revokedJtis, setRevokedJtis] = useState<string[]>([]);

  const selectedUser = identities.find(u => u.email === selectedUserEmail) || identities[0];

  // Decode active token
  let decodedHeader: any = null;
  let decodedPayload: any = null;
  let currentJti = '';

  try {
    const parts = activeJwtToken.split('.');
    if (parts.length === 3) {
      decodedHeader = JSON.parse(atob(parts[0].replace(/-/g, '+').replace(/_/g, '/')));
      decodedPayload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
      currentJti = decodedPayload.jti || '';
    }
  } catch (e) {
    // fallback
  }

  const isCurrentRevoked = isTokenRevoked(currentJti);

  const handleMintNewToken = () => {
    const minted = mintJwtToken({
      issuer: 'https://auth.triminds.internal',
      subject: selectedUser.email,
      tenantId: selectedTenantId,
      roles: selectedUser.roles,
      permissions: ['identity:read', 'policy:evaluate', 'audit:read'],
      mfaVerified: selectedUser.mfaEnabled,
      mfaType: selectedUser.mfaType,
      riskTier: 'LOW',
      ttlSeconds
    });

    setActiveJwtToken(minted.token);
  };

  const handleRevokeCurrentToken = () => {
    if (currentJti) {
      revokeTokenJti(currentJti);
      setRevokedJtis([...revokedJtis, currentJti]);
      alert(`Token JTI ${currentJti} adicionado à Blacklist do Redis. O Gateway rejeitará este token imediatamente!`);
    }
  };

  const handleCopyToken = () => {
    navigator.clipboard.writeText(activeJwtToken);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const mockJwks = {
    keys: [
      {
        kty: 'RSA',
        use: 'sig',
        alg: 'RS256',
        kid: 'triminds-rsa-key-2026-v1',
        n: 'uR8m9L...[2048-bit RSA Modulus Managed by KMS]...Z4qP',
        e: 'AQAB',
        status: 'ACTIVE_PRIMARY'
      },
      {
        kty: 'RSA',
        use: 'sig',
        alg: 'RS256',
        kid: 'triminds-rsa-key-2025-v2',
        n: 'xK9pL2...[Legacy Key in Grace Period 30d]...W1vT',
        e: 'AQAB',
        status: 'ROTATING_GRACE_PERIOD'
      }
    ]
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-xs">
        <div>
          <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
            <Key className="w-4 h-4" />
            <span>OAuth2 &amp; JWKS Token Issuance Studio</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
            JWT Minting, JWKS Key Rotation &amp; Revocation Blacklist
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Geração de tokens criptográficos RS256 com claims granulares, rotação de chaves públicas JWKS e blacklist em Redis.
          </p>
        </div>

        <button
          onClick={handleMintNewToken}
          className="flex items-center space-x-1.5 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold shadow-xs active:scale-95 transition"
        >
          <RotateCw className="w-3.5 h-3.5" />
          <span>Emitir Novo JWT Token</span>
        </button>
      </div>

      {/* Grid: Token Minting Config & Live Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Configuration Form */}
        <div className="lg:col-span-5 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 shadow-xs">
            <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
              <Key className="w-4 h-4 text-blue-600" />
              <span>Parâmetros de Emissão do Token</span>
            </h3>

            <div className="space-y-1 text-xs">
              <label className="text-[10px] text-slate-500 font-bold uppercase">Subject (Usuário)</label>
              <select
                aria-label="User Subject"
                value={selectedUserEmail}
                onChange={(e) => setSelectedUserEmail(e.target.value)}
                className="w-full bg-slate-50 border border-slate-300 rounded-md p-2 text-slate-900 text-xs font-medium focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                {identities.map(u => (
                  <option key={u.id} value={u.email}>
                    {u.fullName} ({u.email})
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1 text-xs">
              <label className="text-[10px] text-slate-500 font-bold uppercase">Validade do Token (TTL)</label>
              <div className="grid grid-cols-3 gap-2">
                {[300, 900, 3600].map(seconds => (
                  <button
                    key={seconds}
                    type="button"
                    onClick={() => setTtlSeconds(seconds)}
                    className={`py-1.5 rounded-md border text-xs font-mono transition shadow-2xs ${
                      ttlSeconds === seconds
                        ? 'bg-blue-50 border-blue-400 text-blue-700 font-bold'
                        : 'bg-white border-slate-200 text-slate-600 hover:bg-slate-50'
                    }`}
                  >
                    {seconds === 300 ? '5 min' : seconds === 900 ? '15 min (Std)' : '1 hora'}
                  </button>
                ))}
              </div>
            </div>

            {/* Claims Preview */}
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-3.5 space-y-2 text-xs font-mono">
              <div className="text-[10px] text-slate-500 uppercase font-bold">Claims Injetadas no Payload</div>
              <div className="text-slate-700 text-[11px] space-y-1">
                <div><span className="text-slate-500 font-medium">tid:</span> <span className="text-blue-700 font-bold">{selectedTenantId}</span></div>
                <div><span className="text-slate-500 font-medium">roles:</span> <span className="text-slate-900 font-bold">{JSON.stringify(selectedUser.roles)}</span></div>
                <div><span className="text-slate-500 font-medium">mfa_verified:</span> <span className="text-emerald-700 font-bold">{String(selectedUser.mfaEnabled)}</span></div>
                <div><span className="text-slate-500 font-medium">algorithm:</span> <span className="text-slate-800 font-bold">RS256 (KMS Managed)</span></div>
              </div>
            </div>

            {/* Actions */}
            <div className="flex space-x-2 pt-2">
              <button
                onClick={handleRevokeCurrentToken}
                disabled={isCurrentRevoked}
                className={`flex-1 py-2 rounded-md text-xs font-bold flex items-center justify-center space-x-1.5 transition shadow-xs ${
                  isCurrentRevoked
                    ? 'bg-slate-100 text-slate-400 border border-slate-200 cursor-not-allowed'
                    : 'bg-rose-600 hover:bg-rose-700 text-white'
                }`}
              >
                <Ban className="w-3.5 h-3.5" />
                <span>{isCurrentRevoked ? 'Token Já Revogado' : 'Revogar na Blacklist (Redis)'}</span>
              </button>
            </div>
          </div>

          {/* JWKS Endpoint Viewer */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2 shadow-xs">
            <div className="flex items-center justify-between text-xs font-bold text-slate-700">
              <span>Endpoint Público JWKS</span>
              <span className="text-[10px] text-blue-600 font-mono font-bold">GET /.well-known/jwks.json</span>
            </div>
            <pre className="bg-[#0F172A] p-3 rounded-md border border-slate-800 text-[11px] font-mono text-cyan-300 overflow-x-auto">
              {JSON.stringify(mockJwks, null, 2)}
            </pre>
          </div>
        </div>

        {/* Right: Decoded Token Inspector */}
        <div className="lg:col-span-7 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div className="flex items-center space-x-2">
                <span className="text-sm font-bold text-slate-900">Active JWT Bearer Token</span>
                {isCurrentRevoked ? (
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-100 text-rose-800 border border-rose-200">
                    REVOGADO NA BLACKLIST
                  </span>
                ) : (
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-200">
                    VÁLIDO &amp; ATIVO
                  </span>
                )}
              </div>

              <button
                onClick={handleCopyToken}
                className="flex items-center space-x-1 text-xs text-slate-500 hover:text-slate-900 transition font-medium"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copiado' : 'Copiar'}</span>
              </button>
            </div>

            {/* Raw Token String */}
            <div className="bg-[#0F172A] p-3 rounded-lg border border-slate-800 text-xs font-mono text-emerald-300 break-all">
              {activeJwtToken}
            </div>

            {/* Decoded Header */}
            {decodedHeader && (
              <div className="space-y-1.5">
                <span className="text-[10px] text-slate-500 font-bold uppercase">Decoded Header (Algoritmo &amp; Key ID)</span>
                <pre className="bg-[#0F172A] p-3 rounded-md border border-slate-800 text-xs font-mono text-teal-300">
                  {JSON.stringify(decodedHeader, null, 2)}
                </pre>
              </div>
            )}

            {/* Decoded Payload */}
            {decodedPayload && (
              <div className="space-y-1.5">
                <span className="text-[10px] text-slate-500 font-bold uppercase">Decoded Payload (Claims &amp; Permissões)</span>
                <pre className="bg-[#0F172A] p-3 rounded-md border border-slate-800 text-xs font-mono text-cyan-300 overflow-x-auto">
                  {JSON.stringify(decodedPayload, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
