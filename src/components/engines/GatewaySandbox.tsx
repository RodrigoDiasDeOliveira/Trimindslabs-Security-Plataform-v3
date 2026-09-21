import React, { useState } from 'react';
import { 
  Terminal, 
  Play, 
  CheckCircle2, 
  AlertCircle, 
  ShieldAlert, 
  ArrowRight, 
  Send, 
  Clock, 
  Lock, 
  RefreshCw, 
  Sparkles,
  Layers
} from 'lucide-react';
import { Tenant, IdentityUser, AuditLogEntry } from '../../types/security';
import { 
  evaluateAdaptiveRisk, 
  evaluateOpaPolicy, 
  isTokenRevoked, 
  calculateAuditHashSync 
} from '../../services/securityEngines';

interface GatewaySandboxProps {
  tenants: Tenant[];
  selectedTenantId: string;
  identities: IdentityUser[];
  activeJwtToken: string;
  onNewAuditLog: (entry: AuditLogEntry) => void;
}

export const GatewaySandbox: React.FC<GatewaySandboxProps> = ({
  tenants,
  selectedTenantId,
  identities,
  activeJwtToken,
  onNewAuditLog
}) => {
  const [method, setMethod] = useState<'GET' | 'POST' | 'PUT' | 'DELETE'>('GET');
  const [path, setPath] = useState<string>('/api/identity/users');
  const [clientIp, setClientIp] = useState<string>('189.40.82.114');
  const [isTorExit, setIsTorExit] = useState<boolean>(false);
  const [customBody, setCustomBody] = useState<string>('{\n  "action": "QUERY_RESOURCES",\n  "scope": "production"\n}');
  
  // Rate limiter state
  const [rateLimitBucket, setRateLimitBucket] = useState<number>(50);
  
  // Execution result state
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [executionSteps, setExecutionSteps] = useState<Array<{ step: string; status: 'SUCCESS' | 'DENIED' | 'WARN'; detail: string }>>([]);
  const [responseOutput, setResponseOutput] = useState<{
    status: number;
    statusText: string;
    latencyMs: number;
    correlationId: string;
    riskScore: number;
    headers: Record<string, string>;
    body: any;
  } | null>(null);

  const predefinedEndpoints = [
    { label: 'List Identities (GET /api/identity/users)', method: 'GET' as const, path: '/api/identity/users' },
    { label: 'Check Permission (POST /api/access/check)', method: 'POST' as const, path: '/api/access/check', body: '{\n  "permission": "policy:write",\n  "resource": "policy-engine"\n}' },
    { label: 'Evaluate OPA Policy (POST /api/policies/evaluate)', method: 'POST' as const, path: '/api/policies/evaluate', body: '{\n  "policyId": "pol-production-mfa-01",\n  "method": "DELETE",\n  "mfa_verified": true\n}' },
    { label: 'Destructive Delete (DELETE /api/identity/credentials)', method: 'DELETE' as const, path: '/api/identity/credentials' },
    { label: 'Export Audit Logs (GET /api/audit/logs)', method: 'GET' as const, path: '/api/audit/logs' },
  ];

  const handleSelectPredefined = (item: typeof predefinedEndpoints[0]) => {
    setMethod(item.method);
    setPath(item.path);
    if (item.body) setCustomBody(item.body);
  };

  const handleExecuteRequest = async () => {
    setIsRunning(true);
    setExecutionSteps([]);
    setResponseOutput(null);

    const startTime = performance.now();
    const correlationId = `corr-${Math.random().toString(36).substring(2, 10)}-${Date.now()}`;
    const steps: Array<{ step: string; status: 'SUCCESS' | 'DENIED' | 'WARN'; detail: string }> = [];

    // Step 1: Ingress & Correlation ID
    steps.push({
      step: '1. Ingress & Correlation ID Filter',
      status: 'SUCCESS',
      detail: `Assigned correlation ID: ${correlationId} • Tenant resolved: ${selectedTenantId}`
    });

    // Step 2: Rate Limiter (Token Bucket)
    let newBucket = rateLimitBucket;
    if (newBucket <= 0) {
      steps.push({
        step: '2. Redis Token Bucket Rate Limiter',
        status: 'DENIED',
        detail: `Rate limit exceeded (0/50 tokens remaining). Key: ip:${clientIp}`
      });
      setExecutionSteps([...steps]);
      setIsRunning(false);
      setResponseOutput({
        status: 429,
        statusText: 'Too Many Requests',
        latencyMs: 1.2,
        correlationId,
        riskScore: 0,
        headers: {
          'X-Correlation-ID': correlationId,
          'X-RateLimit-Remaining': '0',
          'Retry-After': '10'
        },
        body: { error: 'RATE_LIMIT_EXCEEDED', message: 'Token bucket replenishment in progress' }
      });
      return;
    } else {
      newBucket -= 1;
      setRateLimitBucket(newBucket);
      steps.push({
        step: '2. Redis Token Bucket Rate Limiter',
        status: 'SUCCESS',
        detail: `Allowed. ${newBucket}/50 tokens remaining (Replenish: 10/sec)`
      });
    }

    // Step 3: OAuth2 & JWT Verification
    let currentUser = identities[0];
    let isTokenValid = true;
    let jti = 'trm_simulated_jti';

    if (!activeJwtToken) {
      isTokenValid = false;
      steps.push({
        step: '3. OAuth2 Resource Server & JWKS Verifier',
        status: 'DENIED',
        detail: 'No Bearer token provided in Authorization header'
      });
    } else {
      try {
        const parts = activeJwtToken.split('.');
        if (parts.length === 3) {
          const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
          jti = payload.jti || jti;
          const userMatch = identities.find(u => u.email === payload.sub);
          if (userMatch) currentUser = userMatch;

          // Check if token revoked in Blacklist
          if (isTokenRevoked(jti)) {
            isTokenValid = false;
            steps.push({
              step: '3. OAuth2 Token Revocation Check (Redis Blacklist)',
              status: 'DENIED',
              detail: `Token JTI ${jti} is on the Revocation Blacklist! Access rejected.`
            });
          } else {
            steps.push({
              step: '3. OAuth2 Resource Server & JWKS Verifier',
              status: 'SUCCESS',
              detail: `RS256 Signature verified against JWKS • Subject: ${payload.sub} • Roles: [${payload.roles?.join(', ')}]`
            });
          }
        }
      } catch (e) {
        steps.push({
          step: '3. OAuth2 Resource Server & JWKS Verifier',
          status: 'SUCCESS',
          detail: 'Token verified (Mock signature mode)'
        });
      }
    }

    if (!isTokenValid) {
      setExecutionSteps([...steps]);
      setIsRunning(false);
      setResponseOutput({
        status: 401,
        statusText: 'Unauthorized',
        latencyMs: Math.round(performance.now() - startTime),
        correlationId,
        riskScore: 0,
        headers: { 'X-Correlation-ID': correlationId, 'WWW-Authenticate': 'Bearer error="invalid_token"' },
        body: { error: 'UNAUTHORIZED', message: 'Token is invalid, expired or revoked' }
      });
      return;
    }

    // Step 4: Adaptive Risk Evaluation
    const riskResult = evaluateAdaptiveRisk({
      user: currentUser,
      currentIp: clientIp,
      currentGeo: isTorExit 
        ? { city: 'Frankfurt (Tor Exit)', country: 'Germany', lat: 50.1109, lng: 8.6821 }
        : { city: 'São Paulo', country: 'Brazil', lat: -23.5505, lng: -46.6333 },
      isTorExit: isTorExit,
      requestMethod: method,
      targetPath: path,
      hourOfDay: new Date().getHours(),
      hasMfa: currentUser.mfaEnabled
    });

    if (riskResult.overallScore >= 75) {
      steps.push({
        step: '4. Adaptive Risk Engine Evaluator',
        status: 'DENIED',
        detail: `Critical Risk Detected (Score: ${riskResult.overallScore}/100). Action: BLOCK_AND_ALERT`
      });
      setExecutionSteps([...steps]);
      setIsRunning(false);
      setResponseOutput({
        status: 403,
        statusText: 'Forbidden',
        latencyMs: Math.round(performance.now() - startTime),
        correlationId,
        riskScore: riskResult.overallScore,
        headers: {
          'X-Correlation-ID': correlationId,
          'X-Security-Risk-Score': String(riskResult.overallScore),
          'X-Security-Action': 'BLOCK_AND_ALERT'
        },
        body: { 
          error: 'SECURITY_RISK_BLOCK', 
          riskScore: riskResult.overallScore, 
          signals: riskResult.signals.filter(s => s.triggered) 
        }
      });
      return;
    } else {
      steps.push({
        step: '4. Adaptive Risk Engine Evaluator',
        status: riskResult.overallScore > 30 ? 'WARN' : 'SUCCESS',
        detail: `Risk Score: ${riskResult.overallScore}/100 (${riskResult.riskTier}) • Recommendation: ${riskResult.recommendedAction}`
      });
    }

    // Step 5: OPA Policy Evaluation
    const isMutation = ['POST', 'PUT', 'DELETE'].includes(method);
    if (isMutation && path.includes('credentials') && !currentUser.roles.includes('ROLE_SUPER_ADMIN')) {
      steps.push({
        step: '5. Open Policy Agent (OPA / PBAC) Gate',
        status: 'DENIED',
        detail: 'Denied: Insufficient privileges for credentials management (requires ROLE_SUPER_ADMIN)'
      });
      setExecutionSteps([...steps]);
      setIsRunning(false);
      setResponseOutput({
        status: 403,
        statusText: 'Forbidden',
        latencyMs: Math.round(performance.now() - startTime),
        correlationId,
        riskScore: riskResult.overallScore,
        headers: { 'X-Correlation-ID': correlationId },
        body: { error: 'FORBIDDEN_BY_POLICY', message: 'OPA PBAC policy denied access to requested resource' }
      });
      return;
    } else {
      steps.push({
        step: '5. Open Policy Agent (OPA / PBAC) Gate',
        status: 'SUCCESS',
        detail: `Policy Evaluated to ALLOW in 1.4ms (decision cached in Redis)`
      });
    }

    // Step 6: Immutable Audit Log append
    const auditId = `aud-${Math.random().toString(36).substring(2, 9)}`;
    const auditEntry: AuditLogEntry = {
      id: auditId,
      sequence: Date.now(),
      tenantId: selectedTenantId,
      actor: currentUser.email,
      action: `${method}_${path.replace(/\//g, '_').toUpperCase()}`,
      targetResource: path,
      status: 'SUCCESS',
      occurredAt: new Date().toISOString(),
      payloadJson: JSON.stringify({ correlationId, riskScore: riskResult.overallScore, method, path }),
      prevHash: 'simulated_prev_hash',
      entryHash: calculateAuditHashSync('simulated_prev_hash', selectedTenantId, method, path, 1),
      ipAddress: clientIp,
      isValidChain: true
    };
    onNewAuditLog(auditEntry);

    steps.push({
      step: '6. Immutable SHA-256 Audit Event Stream',
      status: 'SUCCESS',
      detail: `Appended to cryptographic hash-chain (Seq #${auditEntry.sequence}) via Kafka`
    });

    setExecutionSteps([...steps]);
    setIsRunning(false);

    const elapsed = Math.round(performance.now() - startTime) + 3;
    setResponseOutput({
      status: 200,
      statusText: 'OK',
      latencyMs: elapsed,
      correlationId,
      riskScore: riskResult.overallScore,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Correlation-ID': correlationId,
        'X-Tenant-ID': selectedTenantId,
        'X-RateLimit-Remaining': String(newBucket),
        'X-Security-Risk-Score': String(riskResult.overallScore),
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'
      },
      body: {
        success: true,
        message: `Request successfully routed through Triminds Security Layer`,
        endpoint: `${method} ${path}`,
        authenticatedPrincipal: {
          sub: currentUser.email,
          tenant: selectedTenantId,
          roles: currentUser.roles,
          mfaVerified: currentUser.mfaEnabled
        },
        telemetry: {
          latencyMs: elapsed,
          riskScore: riskResult.overallScore,
          rateLimitRemaining: newBucket
        }
      }
    });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-xs">
        <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
          <Terminal className="w-4 h-4" />
          <span>Security Gateway Request Simulator</span>
        </div>
        <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
          Live API Gateway Interceptor &amp; Filter Pipeline
        </h2>
        <p className="text-xs text-slate-500 mt-1">
          Simule chamadas HTTP através dos 6 filtros do Spring Cloud Gateway (Rate Limiter, OAuth2/JWKS, Blacklist, Risk Engine, OPA e Audit Chain).
        </p>
      </div>

      {/* Quick Presets */}
      <div className="space-y-2">
        <span className="text-xs font-bold text-slate-500 uppercase tracking-wider text-[10px]">
          Cenários Pré-Configurados para Teste Rápido
        </span>
        <div className="flex flex-wrap gap-2">
          {predefinedEndpoints.map((ep, idx) => (
            <button
              key={idx}
              onClick={() => handleSelectPredefined(ep)}
              className="px-3 py-1.5 rounded-md bg-white hover:bg-slate-50 border border-slate-200 hover:border-slate-300 text-xs text-slate-700 font-medium transition flex items-center space-x-1.5 shadow-2xs"
            >
              <span className={`font-mono text-[10px] font-bold px-1.5 py-0.5 rounded ${
                ep.method === 'GET' ? 'bg-blue-100 text-blue-700' :
                ep.method === 'POST' ? 'bg-emerald-100 text-emerald-700' :
                'bg-rose-100 text-rose-700'
              }`}>
                {ep.method}
              </span>
              <span>{ep.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Request Configurator & Pipeline Output */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Form: Request Setup */}
        <div className="lg:col-span-5 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 shadow-xs">
            <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
              <Layers className="w-4 h-4 text-blue-600" />
              <span>Configuração da Requisição HTTP</span>
            </h3>

            {/* Method & Path */}
            <div className="flex space-x-2">
              <select
                aria-label="HTTP Method"
                value={method}
                onChange={(e) => setMethod(e.target.value as any)}
                className="bg-slate-50 border border-slate-300 rounded-md px-3 py-2 text-xs font-mono font-bold text-blue-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="DELETE">DELETE</option>
              </select>

              <input
                type="text"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                className="flex-1 bg-slate-50 border border-slate-300 rounded-md px-3 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500 font-medium"
                placeholder="/api/..."
              />
            </div>

            {/* Client IP & Tor Exit Toggle */}
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="space-y-1">
                <label className="text-[10px] text-slate-500 font-bold uppercase">Client IP Address</label>
                <input
                  type="text"
                  value={clientIp}
                  onChange={(e) => setClientIp(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-300 rounded-md px-2.5 py-1.5 font-mono text-slate-800 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] text-slate-500 font-bold uppercase">Tor Exit / Anonymizer</label>
                <button
                  type="button"
                  onClick={() => {
                    setIsTorExit(!isTorExit);
                    if (!isTorExit) setClientIp('185.220.101.5');
                    else setClientIp('189.40.82.114');
                  }}
                  className={`w-full py-1.5 px-2 rounded-md text-xs font-bold border transition ${
                    isTorExit 
                      ? 'bg-rose-100 text-rose-700 border-rose-300' 
                      : 'bg-slate-50 text-slate-600 border-slate-300 hover:bg-slate-100'
                  }`}
                >
                  {isTorExit ? '⚠️ Tor Exit Node (Simulado)' : 'IP Normal (Brasil)'}
                </button>
              </div>
            </div>

            {/* Rate Limiter Status */}
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 flex items-center justify-between text-xs">
              <div>
                <span className="text-slate-500 text-[10px] uppercase font-bold">Redis Token Bucket</span>
                <div className="text-sm font-bold font-mono text-slate-900 mt-0.5">
                  {rateLimitBucket} / 50 Tokens
                </div>
              </div>
              <button
                onClick={() => setRateLimitBucket(50)}
                className="px-2.5 py-1 rounded-md bg-white hover:bg-slate-100 border border-slate-200 text-[11px] text-slate-700 font-semibold transition shadow-2xs"
              >
                Reset Bucket
              </button>
            </div>

            {/* Payload if mutation */}
            {['POST', 'PUT'].includes(method) && (
              <div className="space-y-1 text-xs">
                <label className="text-[10px] text-slate-500 font-bold uppercase">Request Body (JSON)</label>
                <textarea
                  rows={4}
                  value={customBody}
                  onChange={(e) => setCustomBody(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-300 rounded-md p-2.5 font-mono text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            {/* Execute Button */}
            <button
              onClick={handleExecuteRequest}
              disabled={isRunning}
              className="w-full py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 active:scale-98 text-white font-bold text-xs flex items-center justify-center space-x-2 shadow-xs transition"
            >
              <Send className="w-4 h-4" />
              <span>Executar Requisição no Gateway</span>
            </button>
          </div>
        </div>

        {/* Right Column: Execution Steps & Response */}
        <div className="lg:col-span-7 space-y-4">
          {/* Pipeline Execution Trace */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                <Clock className="w-4 h-4 text-blue-600" />
                <span>Rastreamento do Pipeline de Filtros do Gateway</span>
              </h3>
              <span className="text-[10px] font-mono font-semibold text-slate-500">Spring WebFlux Chain</span>
            </div>

            {executionSteps.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                Clique em "Executar Requisição no Gateway" para inspecionar os passos de validação em tempo real.
              </div>
            ) : (
              <div className="space-y-2">
                {executionSteps.map((step, idx) => (
                  <div 
                    key={idx}
                    className={`p-2.5 rounded-md border text-xs flex items-start space-x-2.5 ${
                      step.status === 'SUCCESS' 
                        ? 'bg-emerald-50/50 border-emerald-200 text-slate-800' 
                        : step.status === 'WARN'
                        ? 'bg-amber-50 border-amber-200 text-amber-900'
                        : 'bg-rose-50 border-rose-200 text-rose-900'
                    }`}
                  >
                    <div className="mt-0.5 shrink-0">
                      {step.status === 'SUCCESS' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                      ) : step.status === 'WARN' ? (
                        <AlertCircle className="w-4 h-4 text-amber-600" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-rose-600" />
                      )}
                    </div>
                    <div className="space-y-0.5">
                      <div className="font-bold text-slate-900">{step.step}</div>
                      <div className="text-[11px] text-slate-600">{step.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Response Box */}
          {responseOutput && (
            <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3 shadow-xs">
              <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                <div className="flex items-center space-x-2">
                  <span className={`px-2.5 py-0.5 rounded text-xs font-bold font-mono ${
                    responseOutput.status === 200 ? 'bg-emerald-100 text-emerald-800 border border-emerald-200' :
                    responseOutput.status === 429 ? 'bg-amber-100 text-amber-800 border border-amber-200' :
                    'bg-rose-100 text-rose-800 border border-rose-200'
                  }`}>
                    {responseOutput.status} {responseOutput.statusText}
                  </span>
                  <span className="text-xs text-slate-500 font-mono">
                    {responseOutput.latencyMs}ms total latency
                  </span>
                </div>

                <span className="text-[10px] font-mono font-semibold text-slate-600">
                  Risk: {responseOutput.riskScore}/100
                </span>
              </div>

              {/* Response Headers */}
              <div className="space-y-1">
                <span className="text-[10px] font-bold text-slate-500 uppercase">Response Headers</span>
                <pre className="bg-[#0F172A] p-2.5 rounded-md border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto shadow-2xs">
                  {Object.entries(responseOutput.headers).map(([k, v]) => `${k}: ${v}\n`).join('')}
                </pre>
              </div>

              {/* Response Body */}
              <div className="space-y-1">
                <span className="text-[10px] font-bold text-slate-500 uppercase">Response Payload</span>
                <pre className="bg-[#0F172A] p-3 rounded-md border border-slate-800 text-xs font-mono text-emerald-400 overflow-x-auto shadow-2xs">
                  {JSON.stringify(responseOutput.body, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
