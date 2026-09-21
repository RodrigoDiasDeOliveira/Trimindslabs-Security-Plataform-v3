import React, { useState } from 'react';
import { AuditLogEntry, Tenant } from '../../types/security';
import { 
  Link2, 
  ShieldCheck, 
  ShieldAlert, 
  CheckCircle2, 
  AlertTriangle, 
  Search, 
  Plus, 
  RefreshCw, 
  FileText, 
  Hash, 
  Lock,
  Sparkles,
  Database
} from 'lucide-react';
import { calculateAuditHashSync, verifyChainIntegrity } from '../../services/securityEngines';

interface ImmutableAuditChainProps {
  auditLogs: AuditLogEntry[];
  tenants: Tenant[];
  selectedTenantId: string;
  onAppendAudit: (entry: AuditLogEntry) => void;
  onUpdateAuditLogs: (logs: AuditLogEntry[]) => void;
}

export const ImmutableAuditChain: React.FC<ImmutableAuditChainProps> = ({
  auditLogs,
  tenants,
  selectedTenantId,
  onAppendAudit,
  onUpdateAuditLogs
}) => {
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [tamperedEntryId, setTamperedEntryId] = useState<string | null>(null);

  // Filter by tenant & search
  const tenantLogs = auditLogs.filter(l => l.tenantId === selectedTenantId);
  const filteredLogs = tenantLogs.filter(l => 
    l.actor.toLowerCase().includes(searchTerm.toLowerCase()) ||
    l.action.toLowerCase().includes(searchTerm.toLowerCase()) ||
    l.targetResource.toLowerCase().includes(searchTerm.toLowerCase()) ||
    l.entryHash.toLowerCase().includes(searchTerm.toLowerCase())
  );

  // Run real-time integrity verification
  const verification = verifyChainIntegrity(tenantLogs);

  // Interactive Tamper Simulation
  const handleSimulateTamper = (targetEntry: AuditLogEntry) => {
    const modifiedLogs = auditLogs.map(entry => {
      if (entry.id === targetEntry.id) {
        return {
          ...entry,
          status: entry.status === 'DENIED' ? 'SUCCESS' : ('DENIED' as any),
          payloadJson: JSON.stringify({ tampered: true, original: entry.payloadJson })
        };
      }
      return entry;
    });
    setTamperedEntryId(targetEntry.id);
    onUpdateAuditLogs(modifiedLogs);
  };

  // Restore chain integrity
  const handleRestoreIntegrity = () => {
    let prev = 'GENESIS_BLOCK_TRIMINDS_000000000000000000000000000000000000000000000000';
    const repaired = auditLogs.map((entry, idx) => {
      const seq = idx + 1;
      const cleanHash = calculateAuditHashSync(prev, entry.tenantId, entry.action, entry.payloadJson, seq);
      const updated = { ...entry, sequence: seq, prevHash: prev, entryHash: cleanHash, isValidChain: true };
      prev = cleanHash;
      return updated;
    });
    setTamperedEntryId(null);
    onUpdateAuditLogs(repaired);
  };

  const handleCreateManualEvent = () => {
    const last = tenantLogs[tenantLogs.length - 1];
    const prev = last ? last.entryHash : 'GENESIS_BLOCK_TRIMINDS_000000000000000000000000000000000000000000000000';
    const seq = last ? last.sequence + 1 : 1;
    const action = 'SECURITY_POLICY_AUDIT_CHECK';
    const payload = JSON.stringify({ trigger: 'Manual Operator Probe', verifiedBy: 'SOC-Admin' });
    const hash = calculateAuditHashSync(prev, selectedTenantId, action, payload, seq);

    const newEntry: AuditLogEntry = {
      id: `aud-${Date.now()}`,
      sequence: seq,
      tenantId: selectedTenantId,
      actor: 'rodrigo.oliveira@triminds.io',
      action,
      targetResource: 'cluster:security-policy-engine',
      status: 'SUCCESS',
      occurredAt: new Date().toISOString(),
      payloadJson: payload,
      prevHash: prev,
      entryHash: hash,
      ipAddress: '189.40.82.114',
      isValidChain: true
    };

    onAppendAudit(newEntry);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-xs">
        <div>
          <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
            <Link2 className="w-4 h-4" />
            <span>Cryptographic Merkle &amp; SHA-256 Hash Chain</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
            Immutable Audit Trail &amp; Forensic Verification
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Trilha de auditoria append-only à prova de violação (ADR-0007). Cada registro é criptograficamente encadeado ao anterior.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          {tamperedEntryId ? (
            <button
              onClick={handleRestoreIntegrity}
              className="flex items-center space-x-1.5 px-3.5 py-1.5 rounded-md bg-amber-600 hover:bg-amber-700 text-white text-xs font-bold transition shadow-xs"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Restaurar Integridade Criptográfica</span>
            </button>
          ) : (
            <button
              onClick={handleCreateManualEvent}
              className="flex items-center space-x-1.5 px-3.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold transition shadow-xs"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Registrar Evento de Auditoria</span>
            </button>
          )}
        </div>
      </div>

      {/* Verification Status Banner */}
      <div className={`p-4 rounded-lg border flex items-center justify-between shadow-xs ${
        verification.isValid
          ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
          : 'bg-rose-50 border-rose-300 text-rose-900 animate-pulse'
      }`}>
        <div className="flex items-center space-x-3">
          {verification.isValid ? (
            <ShieldCheck className="w-6 h-6 text-emerald-600 shrink-0" />
          ) : (
            <ShieldAlert className="w-6 h-6 text-rose-600 shrink-0" />
          )}
          <div>
            <div className="text-sm font-extrabold tracking-tight">
              {verification.isValid
                ? '✅ CADEIA CRIPTOGRÁFICA VÁLIDA E ÍNTEGRA (100% Tamper-Evident)'
                : '🚨 VIOLAÇÃO DE INTEGRIDADE DETECTADA NA CADEIA DE HASH!'}
            </div>
            <p className="text-xs text-slate-600 mt-0.5 font-medium">
              {verification.isValid
                ? `Todos os ${tenantLogs.length} blocos de auditoria verificados. Nenhuma alteração não autorizada detectada.`
                : `Aviso de Segurança: ${verification.reason} (Bloco #${verification.brokenAtSequence})`}
            </p>
          </div>
        </div>

        <div className="text-xs font-mono text-slate-500 font-bold hidden md:block">
          Algoritmo: SHA-256 Monotônico
        </div>
      </div>

      {/* Search & Audit Chain Stream */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <div className="relative w-full max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Filtrar por ator, ação ou hash..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-slate-50 border border-slate-300 rounded-md pl-9 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <span className="text-xs text-slate-500 font-mono font-bold">
            {filteredLogs.length} Blocos Encadeados
          </span>
        </div>

        {/* Chain Visual List */}
        <div className="space-y-3">
          {filteredLogs.map((entry, idx) => (
            <div
              key={entry.id}
              className={`rounded-lg border p-4 bg-white shadow-xs transition-all ${
                tamperedEntryId === entry.id
                  ? 'border-rose-500 shadow-md bg-rose-50/50'
                  : 'border-slate-200'
              }`}
            >
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-slate-100 pb-3">
                <div className="flex items-center space-x-2">
                  <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-slate-100 text-slate-800 border border-slate-200">
                    Seq #{entry.sequence}
                  </span>
                  <span className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                    entry.status === 'SUCCESS' ? 'bg-emerald-100 text-emerald-800' :
                    entry.status === 'DENIED' ? 'bg-rose-100 text-rose-800' :
                    'bg-amber-100 text-amber-800'
                  }`}>
                    {entry.status}
                  </span>
                  <span className="text-sm font-bold text-slate-900 font-mono">{entry.action}</span>
                </div>

                <div className="flex items-center space-x-2 text-xs text-slate-500">
                  <span>Ator: <strong className="text-slate-900">{entry.actor}</strong></span>
                  <span>•</span>
                  <span>{new Date(entry.occurredAt).toLocaleTimeString()}</span>
                  <span>•</span>
                  <button
                    onClick={() => handleSimulateTamper(entry)}
                    className="text-[11px] text-amber-700 font-bold hover:underline ml-2"
                  >
                    Simular Violação no DB
                  </button>
                </div>
              </div>

              {/* Hash Chain Details */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-3 text-[11px] font-mono">
                <div className="bg-[#0F172A] p-2.5 rounded-md border border-slate-800 space-y-0.5">
                  <span className="text-slate-400 text-[10px] uppercase font-bold">Previous Block Hash (prevHash)</span>
                  <div className="text-slate-300 truncate font-mono text-[11px]">{entry.prevHash}</div>
                </div>

                <div className="bg-[#0F172A] p-2.5 rounded-md border border-slate-800 space-y-0.5">
                  <span className="text-emerald-400 text-[10px] uppercase font-bold">Current Entry Hash (SHA-256)</span>
                  <div className="text-emerald-300 truncate font-mono text-[11px]">{entry.entryHash}</div>
                </div>
              </div>

              {/* Payload */}
              <div className="mt-2.5 bg-slate-50 p-2 rounded-md border border-slate-200 text-[11px] font-mono text-slate-700 truncate">
                <span className="text-slate-500 font-semibold">Payload: </span>
                {entry.payloadJson}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
