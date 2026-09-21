import React, { useState } from 'react';
import { OpaPolicy } from '../../types/security';
import { 
  FileCode2, 
  Play, 
  CheckCircle2, 
  XCircle, 
  Sparkles, 
  RotateCcw, 
  Layers, 
  Clock, 
  Cpu, 
  FileCheck,
  Plus
} from 'lucide-react';
import { evaluateOpaPolicy } from '../../services/securityEngines';

interface PolicyEnginePlaygroundProps {
  policies: OpaPolicy[];
  onUpdatePolicy: (updated: OpaPolicy) => void;
}

export const PolicyEnginePlayground: React.FC<PolicyEnginePlaygroundProps> = ({
  policies,
  onUpdatePolicy
}) => {
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>(policies[0]?.id || '');
  const [regoCode, setRegoCode] = useState<string>(policies[0]?.regoCode || '');
  const [testInputJson, setTestInputJson] = useState<string>(
    JSON.stringify(
      {
        method: 'DELETE',
        authenticated: true,
        mfa_verified: true,
        mfa_type: 'WEBAUTHN',
        risk_score: 35,
        roles: ['ROLE_SECURITY_ENGINEER'],
        origin_region: 'BR-SOUTH',
        allowed_tenant_regions: ['BR-SOUTH', 'US-EAST'],
        is_tor_exit: false
      },
      null,
      2
    )
  );

  const [evaluationResult, setEvaluationResult] = useState<{
    allowed: boolean;
    decisionReason: string;
    executionTimeMicros: number;
    evaluatedPackage: string;
  } | null>(null);

  const selectedPolicy = policies.find(p => p.id === selectedPolicyId) || policies[0];

  const handleSelectPolicy = (p: OpaPolicy) => {
    setSelectedPolicyId(p.id);
    setRegoCode(p.regoCode);
    setEvaluationResult(null);
  };

  const handleRunEvaluation = () => {
    try {
      const parsedInput = JSON.parse(testInputJson);
      const res = evaluateOpaPolicy({ ...selectedPolicy, regoCode }, parsedInput);
      setEvaluationResult(res);
    } catch (e: any) {
      alert(`Invalid Input JSON: ${e.message}`);
    }
  };

  const handleSavePolicy = () => {
    onUpdatePolicy({
      ...selectedPolicy,
      regoCode,
      lastUpdated: new Date().toISOString()
    });
    alert('Política Rego atualizada e sincronizada com o OPA Daemon (Cache invalidado via Kafka)');
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-xs">
        <div>
          <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
            <FileCode2 className="w-4 h-4" />
            <span>Open Policy Agent (OPA) &amp; PBAC Evaluation Playground</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
            Zero Trust Policy Engine &amp; Rego Compiler
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Motor de autorização baseado em políticas (PBAC) desacoplado, com avaliação em microssegundos e cache distribuído.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={handleSavePolicy}
            className="px-3.5 py-1.5 rounded-md bg-white hover:bg-slate-50 text-slate-700 border border-slate-300 text-xs font-bold transition shadow-2xs"
          >
            Salvar &amp; Invalidate Cache
          </button>
          <button
            onClick={handleRunEvaluation}
            className="flex items-center space-x-1.5 px-4 py-1.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold shadow-xs active:scale-95 transition"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Compilar &amp; Avaliar Rego</span>
          </button>
        </div>
      </div>

      {/* Policy Selector Tabs */}
      <div className="flex space-x-2 overflow-x-auto pb-1 scrollbar-none">
        {policies.map(pol => {
          const isSelected = pol.id === selectedPolicyId;
          return (
            <button
              key={pol.id}
              onClick={() => handleSelectPolicy(pol)}
              className={`px-3.5 py-2 rounded-md text-xs font-bold whitespace-nowrap transition border ${
                isSelected
                  ? 'bg-blue-50 text-blue-700 border-blue-300 shadow-2xs'
                  : 'bg-white text-slate-600 border-slate-200 hover:text-slate-900 hover:bg-slate-50'
              }`}
            >
              <div className="flex items-center space-x-2">
                <span className="font-mono text-[10px] text-slate-500 bg-slate-100 px-1 rounded">{pol.version}</span>
                <span>{pol.name}</span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Editor & Evaluation Output Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Rego Code Editor */}
        <div className="lg:col-span-7 space-y-2">
          <div className="flex items-center justify-between text-xs font-bold text-slate-700 uppercase tracking-wider">
            <span className="flex items-center space-x-1.5">
              <FileCheck className="w-4 h-4 text-blue-600" />
              <span>Rego Policy Definition ({selectedPolicy.targetService})</span>
            </span>
            <span className="font-mono text-[11px] text-slate-500">Language: OPA Rego v0.69</span>
          </div>

          <div className="relative rounded-lg bg-[#0F172A] border border-slate-800 overflow-hidden shadow-xs">
            <div className="bg-slate-900 px-4 py-2 text-xs font-mono text-slate-300 border-b border-slate-800 flex items-center justify-between">
              <span>{selectedPolicy.id}.rego</span>
              <span className="text-[10px] text-emerald-400 font-bold bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800/60">Active in Cluster</span>
            </div>

            <textarea
              rows={18}
              value={regoCode}
              onChange={(e) => setRegoCode(e.target.value)}
              className="w-full p-4 bg-transparent font-mono text-xs text-emerald-300 leading-relaxed focus:outline-none resize-none"
              spellCheck={false}
            />
          </div>
        </div>

        {/* Right: Input JSON & Decision Inspector */}
        <div className="lg:col-span-5 space-y-4">
          {/* Test Input JSON */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs font-bold text-slate-700 uppercase tracking-wider">
              <span>Input Context (JSON)</span>
              <button
                onClick={() => {
                  setTestInputJson(JSON.stringify({
                    method: 'DELETE',
                    authenticated: true,
                    mfa_verified: false,
                    risk_score: 75,
                    roles: ['ROLE_USER'],
                    is_tor_exit: true
                  }, null, 2));
                }}
                className="text-[11px] text-blue-600 font-bold hover:underline"
              >
                Carregar Ataque Simulado
              </button>
            </div>

            <div className="rounded-lg bg-[#0F172A] border border-slate-800 overflow-hidden shadow-xs">
              <textarea
                rows={8}
                value={testInputJson}
                onChange={(e) => setTestInputJson(e.target.value)}
                className="w-full p-3.5 bg-transparent font-mono text-xs text-slate-200 leading-relaxed focus:outline-none resize-none"
                spellCheck={false}
              />
            </div>
          </div>

          {/* Evaluation Result Box */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                <Cpu className="w-4 h-4 text-blue-600" />
                <span>Resultado da Decisão OPA</span>
              </h3>
              {evaluationResult && (
                <span className="text-[11px] font-mono font-bold text-blue-600 bg-blue-50 px-2 py-0.5 rounded border border-blue-200">
                  {evaluationResult.executionTimeMicros} µs
                </span>
              )}
            </div>

            {!evaluationResult ? (
              <div className="py-6 text-center text-xs text-slate-500">
                Execute a avaliação para visualizar a decisão do motor OPA e a justificativa formal de conformidade.
              </div>
            ) : (
              <div className="space-y-3">
                <div className={`p-4 rounded-md border flex items-center space-x-3 ${
                  evaluationResult.allowed
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                    : 'bg-rose-50 border-rose-200 text-rose-900'
                }`}>
                  {evaluationResult.allowed ? (
                    <CheckCircle2 className="w-7 h-7 text-emerald-600 shrink-0" />
                  ) : (
                    <XCircle className="w-7 h-7 text-rose-600 shrink-0" />
                  )}
                  <div>
                    <div className="text-base font-extrabold tracking-tight">
                      DECISION: {evaluationResult.allowed ? 'ALLOW (200 OK)' : 'DENY (403 FORBIDDEN)'}
                    </div>
                    <p className="text-xs text-slate-600 mt-0.5 font-normal">
                      {evaluationResult.decisionReason}
                    </p>
                  </div>
                </div>

                <div className="bg-slate-50 border border-slate-200 rounded-md p-3 space-y-1.5 text-xs font-mono">
                  <div className="flex justify-between text-slate-600">
                    <span>Package:</span>
                    <span className="text-slate-900 font-bold">{evaluationResult.evaluatedPackage}</span>
                  </div>
                  <div className="flex justify-between text-slate-600">
                    <span>Engine:</span>
                    <span className="text-emerald-700 font-bold">OPA WebAssembly / Rego Native</span>
                  </div>
                  <div className="flex justify-between text-slate-600">
                    <span>Redis Cache Invalidation:</span>
                    <span className="text-blue-700 font-bold">Event-Driven (Kafka)</span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
