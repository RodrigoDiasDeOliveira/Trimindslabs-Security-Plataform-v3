import React from 'react';
import { 
  ShieldAlert, 
  ShieldCheck, 
  AlertOctagon, 
  Lock, 
  CheckCircle, 
  Zap, 
  FileText, 
  Layers,
  ArrowUpRight,
  Sparkles,
  ArrowRight,
  Activity,
  Server,
  Key,
  Globe,
  Database,
  Gauge
} from 'lucide-react';
import { AuditFinding, ServiceNode, ActiveTab } from '../../types/security';
import { useLanguage } from '../../context/LanguageContext';

interface AuditSummaryProps {
  findings: AuditFinding[];
  services: ServiceNode[];
  onNavigateToFindings: () => void;
  onNavigateToTab: (tab: ActiveTab) => void;
  onApplyAllPatches?: () => void;
  onResetPatches?: () => void;
}

export const AuditSummary: React.FC<AuditSummaryProps> = ({
  findings,
  services,
  onNavigateToFindings,
  onNavigateToTab,
  onApplyAllPatches,
  onResetPatches
}) => {
  const { t } = useLanguage();
  const total = findings.length;
  const resolved = findings.filter(f => f.isResolved).length;
  const critical = findings.filter(f => f.severity === 'CRITICAL');
  const high = findings.filter(f => f.severity === 'HIGH');
  const medium = findings.filter(f => f.severity === 'MEDIUM');

  const resolvedCritical = critical.filter(f => f.isResolved).length;
  const resolvedHigh = high.filter(f => f.isResolved).length;
  const resolvedMedium = medium.filter(f => f.isResolved).length;

  const baseScore = 58;
  const scoreBoost = Math.round((resolved / total) * 42);
  const currentScore = baseScore + scoreBoost;

  return (
    <div className="space-y-6">
      {/* 3 High-Level Stat Cards - Professional Polish Clean White Style */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Card 1: Critical Vulnerabilities */}
        <div className="bg-white p-5 border border-slate-200 rounded-lg shadow-xs hover:border-slate-300 transition">
          <div className="text-xs text-slate-500 font-semibold uppercase tracking-wider mb-1">
            {t.summary.criticalVulnerabilities}
          </div>
          <div className="flex items-baseline justify-between mt-1">
            <div className="flex items-baseline space-x-2">
              <span className={`text-3xl font-extrabold ${critical.length - resolvedCritical === 0 ? 'text-emerald-600' : 'text-rose-600'}`}>
                {critical.length - resolvedCritical}
              </span>
              <span className="text-xs text-slate-400 font-medium">/ {critical.length} {t.common.total.toLowerCase()}</span>
            </div>
            <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${critical.length - resolvedCritical === 0 ? 'bg-emerald-100 text-emerald-700' : 'bg-rose-100 text-rose-700'}`}>
              {critical.length - resolvedCritical === 0 ? t.summary.remediated : t.summary.criticalAlert}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 mt-2">
            {critical.length - resolvedCritical === 0 ? t.summary.allP0Resolved : t.summary.pendingKeysActions}
          </p>
        </div>

        {/* Card 2: Security Health Index */}
        <div className="bg-white p-5 border border-slate-200 rounded-lg shadow-xs hover:border-slate-300 transition">
          <div className="text-xs text-slate-500 font-semibold uppercase tracking-wider mb-1">
            {t.summary.securityHealthIndex}
          </div>
          <div className="flex items-baseline justify-between mt-1">
            <div className="flex items-baseline space-x-2">
              <span className="text-3xl font-extrabold text-slate-900 font-mono">
                {currentScore}
              </span>
              <span className="text-xs text-slate-400 font-medium">/ 100</span>
            </div>
            <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${currentScore === 100 ? 'bg-emerald-100 text-emerald-700' : 'bg-blue-100 text-blue-700'}`}>
              {currentScore === 100 ? t.summary.prodReady : t.summary.inAudit}
            </span>
          </div>
          <div className="w-full bg-slate-100 rounded-full h-1.5 mt-2.5 overflow-hidden">
            <div 
              className={`h-1.5 rounded-full transition-all duration-500 ${currentScore === 100 ? 'bg-emerald-500' : 'bg-blue-600'}`}
              style={{ width: `${currentScore}%` }}
            />
          </div>
        </div>

        {/* Card 3: Microsserviços & Latência P99 */}
        <div className="bg-white p-5 border border-slate-200 rounded-lg shadow-xs hover:border-slate-300 transition">
          <div className="text-xs text-slate-500 font-semibold uppercase tracking-wider mb-1">
            {t.summary.p99Latency}
          </div>
          <div className="flex items-baseline justify-between mt-1">
            <div className="flex items-baseline space-x-2">
              <span className="text-3xl font-extrabold text-slate-900 font-mono">
                14.2ms
              </span>
              <span className="text-xs text-slate-400 font-medium">{t.summary.targetLatency}</span>
            </div>
            <span className="bg-emerald-100 text-emerald-700 px-2 py-0.5 rounded text-[10px] font-bold">
              {t.summary.optimized}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 mt-2">
            {t.summary.activeNodesCount}
          </p>
        </div>

        {/* Card 4: Multi-Tenant Zero Trust */}
        <div className="bg-white p-5 border border-slate-200 rounded-lg shadow-xs hover:border-slate-300 transition">
          <div className="text-xs text-slate-500 font-semibold uppercase tracking-wider mb-1">
            {t.summary.contextIsolation}
          </div>
          <div className="flex items-baseline justify-between mt-1">
            <div className="flex items-baseline space-x-2">
              <span className="text-3xl font-extrabold text-blue-600 font-mono">
                A+
              </span>
              <span className="text-xs text-slate-400 font-medium">Reactor &amp; Scoped</span>
            </div>
            <span className="bg-blue-100 text-blue-700 px-2 py-0.5 rounded text-[10px] font-bold">
              {t.summary.zeroLeak}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 mt-2">
            {t.summary.scopedValueAdvantage}
          </p>
        </div>
      </div>

      {/* Main Executive Banner - Professional Navy #0F172A */}
      <div className="bg-[#0F172A] border border-slate-800 rounded-lg p-6 text-white shadow-sm">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          {/* Left info column */}
          <div className="lg:col-span-8 space-y-3">
            <div className="inline-flex items-center space-x-2 px-2.5 py-1 rounded bg-blue-600/20 text-blue-400 border border-blue-500/30 text-xs font-semibold">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{t.summary.execBannerTitle}</span>
            </div>
            
            <h2 className="text-xl sm:text-2xl font-bold text-white tracking-tight">
              {t.summary.execBannerSubtitle}
            </h2>
            
            <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
              {t.summary.execBannerDesc}
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                onClick={onNavigateToFindings}
                className="inline-flex items-center space-x-2 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold shadow-sm transition active:scale-95"
              >
                <span>{t.summary.exploreFindingsBtn} ({findings.length})</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>

              <button
                onClick={() => onNavigateToTab('gateway-sandbox')}
                className="px-3.5 py-2 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition flex items-center space-x-1.5"
              >
                <Activity className="w-3.5 h-3.5 text-blue-400" />
                <span>{t.summary.gatewaySimulatorBtn}</span>
              </button>

              <button
                onClick={() => onNavigateToTab('devops')}
                className="px-3.5 py-2 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition flex items-center space-x-1.5"
              >
                <Server className="w-3.5 h-3.5 text-emerald-400" />
                <span>{t.summary.k8sManifestsBtn}</span>
              </button>
            </div>
          </div>

          {/* Right profile column */}
          <div className="lg:col-span-4 space-y-3">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
              <div className="flex items-center justify-between text-xs text-slate-400 font-semibold mb-2">
                <span>{t.summary.multiRegionTitle}</span>
                <span className="text-emerald-400">{t.summary.slaValue}</span>
              </div>
              <div className="flex items-center justify-between pt-1">
                <div className="flex -space-x-2">
                  <div className="w-7 h-7 rounded-full border-2 border-slate-900 bg-blue-600 flex items-center justify-center text-[10px] font-bold text-white shadow">
                    US
                  </div>
                  <div className="w-7 h-7 rounded-full border-2 border-slate-900 bg-emerald-600 flex items-center justify-center text-[10px] font-bold text-white shadow">
                    EU
                  </div>
                  <div className="w-7 h-7 rounded-full border-2 border-slate-900 bg-amber-600 flex items-center justify-center text-[10px] font-bold text-white shadow">
                    BR
                  </div>
                </div>
                <span className="text-xs text-slate-300 font-medium">{t.summary.clusterBadge}</span>
              </div>
            </div>

            <div className="bg-blue-600 rounded-lg p-4 text-white shadow-sm flex items-center justify-between">
              <div>
                <div className="text-[10px] uppercase font-bold text-blue-200 tracking-wider">
                  {t.summary.remediatedPatches}
                </div>
                <div className="text-xl font-extrabold font-mono mt-0.5">
                  {resolved} / {total}
                </div>
              </div>
              <div className="text-right">
                <span className="text-xs font-semibold bg-blue-500 px-2 py-1 rounded text-white inline-block">
                  {Math.round((resolved / total) * 100)}% {t.summary.coverage}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Architecture Decision Records (ADR) & Modules Grid - Crisp White Cards */}
      <div>
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-bold text-slate-800 uppercase tracking-wider">
            {t.summary.architectureDecisionsTitle}
          </h3>
          <span className="text-xs text-slate-500">
            {t.summary.architectureDecisionsSubtitle}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div 
            onClick={() => onNavigateToTab('auth-studio')}
            className="bg-white border border-slate-200 hover:border-blue-400 rounded-lg p-5 space-y-2 cursor-pointer shadow-xs hover:shadow-md transition group"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
                <Lock className="w-4 h-4" />
                <span>{t.summary.pillars.zeroTrustTitle}</span>
              </div>
              <ArrowUpRight className="w-4 h-4 text-slate-400 group-hover:text-blue-600 transition" />
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              {t.summary.pillars.zeroTrustDesc}
            </p>
            <div className="text-[11px] text-blue-600 font-mono font-medium pt-1">
              {t.summary.pillars.zeroTrustAdr}
            </div>
          </div>

          <div 
            onClick={() => onNavigateToTab('topology')}
            className="bg-white border border-slate-200 hover:border-blue-400 rounded-lg p-5 space-y-2 cursor-pointer shadow-xs hover:shadow-md transition group"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-2 text-xs font-bold text-indigo-600 uppercase tracking-wider">
                <Layers className="w-4 h-4" />
                <span>{t.summary.pillars.multitenantTitle}</span>
              </div>
              <ArrowUpRight className="w-4 h-4 text-slate-400 group-hover:text-indigo-600 transition" />
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              {t.summary.pillars.multitenantDesc}
            </p>
            <div className="text-[11px] text-indigo-600 font-mono font-medium pt-1">
              {t.summary.pillars.multitenantAdr}
            </div>
          </div>

          <div 
            onClick={() => onNavigateToTab('audit-chain')}
            className="bg-white border border-slate-200 hover:border-blue-400 rounded-lg p-5 space-y-2 cursor-pointer shadow-xs hover:shadow-md transition group"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-2 text-xs font-bold text-teal-600 uppercase tracking-wider">
                <CheckCircle className="w-4 h-4" />
                <span>{t.summary.pillars.integrityTitle}</span>
              </div>
              <ArrowUpRight className="w-4 h-4 text-slate-400 group-hover:text-teal-600 transition" />
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              {t.summary.pillars.integrityDesc}
            </p>
            <div className="text-[11px] text-teal-600 font-mono font-medium pt-1">
              {t.summary.pillars.integrityAdr}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
