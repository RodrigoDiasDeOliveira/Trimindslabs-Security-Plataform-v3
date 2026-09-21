import React, { useState } from 'react';
import { 
  AuditFinding, 
  SeverityLevel, 
  ModuleName, 
  AuditCategory 
} from '../../types/security';
import { 
  AlertOctagon, 
  ShieldAlert, 
  AlertTriangle, 
  Info, 
  CheckCircle2, 
  ArrowRight, 
  FileCode, 
  Search, 
  Filter, 
  Sparkles,
  ChevronDown,
  ChevronUp,
  Check,
  RotateCcw
} from 'lucide-react';
import { useLanguage } from '../../context/LanguageContext';

interface AuditFindingsListProps {
  findings: AuditFinding[];
  onToggleResolve: (id: string) => void;
  onSelectFinding: (finding: AuditFinding) => void;
}

export const AuditFindingsList: React.FC<AuditFindingsListProps> = ({
  findings,
  onToggleResolve,
  onSelectFinding
}) => {
  const { t } = useLanguage();
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [selectedModule, setSelectedModule] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(findings[0]?.id || null);

  const filteredFindings = findings.filter(f => {
    const matchesSeverity = selectedSeverity === 'ALL' || f.severity === selectedSeverity;
    const matchesModule = selectedModule === 'ALL' || f.module === selectedModule;
    const matchesSearch = 
      f.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      f.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
      f.cwe.toLowerCase().includes(searchQuery.toLowerCase()) ||
      f.filePath.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesSeverity && matchesModule && matchesSearch;
  });

  const getSeverityBadge = (severity: SeverityLevel) => {
    switch (severity) {
      case 'CRITICAL':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-bold bg-rose-100 text-rose-700 border border-rose-200">
            <AlertOctagon className="w-3 h-3" />
            <span>{t.common.critical}</span>
          </span>
        );
      case 'HIGH':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-bold bg-amber-100 text-amber-800 border border-amber-200">
            <ShieldAlert className="w-3 h-3" />
            <span>{t.common.high}</span>
          </span>
        );
      case 'MEDIUM':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-bold bg-blue-100 text-blue-700 border border-blue-200">
            <AlertTriangle className="w-3 h-3" />
            <span>{t.common.medium}</span>
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-bold bg-slate-100 text-slate-700 border border-slate-200">
            <Info className="w-3 h-3" />
            <span>{t.common.info}</span>
          </span>
        );
    }
  };

  const modulesList: ModuleName[] = [
    'security-gateway',
    'security-auth',
    'security-identity',
    'security-access-control',
    'security-policy-engine',
    'security-risk-engine',
    'security-audit',
    'shared'
  ];

  return (
    <div className="space-y-4">
      {/* Search & Filter Header - Clean White Box */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-col md:flex-row gap-3 items-center justify-between shadow-xs">
        {/* Search Bar */}
        <div className="relative w-full md:w-80">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder={t.findings.searchPlaceholder}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-50 border border-slate-300 rounded-md pl-9 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
          />
        </div>

        {/* Filters */}
        <div className="flex flex-wrap items-center gap-2 w-full md:w-auto">
          {/* Severity filter */}
          <select
            aria-label="Filter by Severity"
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="bg-slate-50 border border-slate-300 rounded-md px-2.5 py-1.5 text-xs text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500 font-medium"
          >
            <option value="ALL">{t.common.all} {t.findings.filterBySeverity}</option>
            <option value="CRITICAL">{t.common.critical}</option>
            <option value="HIGH">{t.common.high}</option>
            <option value="MEDIUM">{t.common.medium}</option>
          </select>

          {/* Module filter */}
          <select
            aria-label="Filter by Module"
            value={selectedModule}
            onChange={(e) => setSelectedModule(e.target.value)}
            className="bg-slate-50 border border-slate-300 rounded-md px-2.5 py-1.5 text-xs text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500 font-medium"
          >
            <option value="ALL">{t.findings.allModules}</option>
            {modulesList.map(m => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Findings List */}
      <div className="space-y-3">
        {filteredFindings.length === 0 ? (
          <div className="text-center py-12 bg-white border border-slate-200 rounded-lg text-slate-500 shadow-xs">
            {t.common.filter}
          </div>
        ) : (
          filteredFindings.map((finding) => {
            const isExpanded = expandedFindingId === finding.id;
            return (
              <div 
                key={finding.id}
                className={`bg-white rounded-lg border transition-all duration-200 shadow-xs hover:border-slate-300 ${
                  finding.isResolved 
                    ? 'border-emerald-200 bg-emerald-50/20' 
                    : finding.severity === 'CRITICAL'
                    ? 'border-rose-300'
                    : 'border-slate-200'
                }`}
              >
                {/* Finding Header Bar */}
                <div 
                  className="p-4 flex items-start justify-between cursor-pointer select-none"
                  onClick={() => setExpandedFindingId(isExpanded ? null : finding.id)}
                >
                  <div className="space-y-1.5 flex-1 pr-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-bold text-slate-700 bg-slate-100 px-2 py-0.5 rounded border border-slate-200">
                        {finding.id}
                      </span>
                      {getSeverityBadge(finding.severity)}
                      <span className="text-xs font-mono font-semibold text-blue-700 bg-blue-50 px-2 py-0.5 rounded border border-blue-200">
                        {finding.module}
                      </span>
                      <span className="text-xs text-slate-500 font-mono font-medium">
                        {finding.cwe}
                      </span>
                    </div>

                    <h3 className={`text-sm font-bold tracking-tight ${finding.isResolved ? 'text-slate-500 line-through decoration-emerald-500' : 'text-slate-900'}`}>
                      {finding.title}
                    </h3>

                    <div className="flex items-center space-x-2 text-xs text-slate-500">
                      <FileCode className="w-3.5 h-3.5 text-slate-400" />
                      <span className="font-mono text-[11px] text-slate-600">{finding.filePath}</span>
                    </div>
                  </div>

                  {/* Actions & Status */}
                  <div className="flex items-center space-x-2 shrink-0" onClick={(e) => e.stopPropagation()}>
                    <button
                      onClick={() => onToggleResolve(finding.id)}
                      className={`inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-md text-xs font-bold transition shadow-xs ${
                        finding.isResolved
                          ? 'bg-emerald-100 text-emerald-800 border border-emerald-300 hover:bg-emerald-200'
                          : 'bg-blue-600 hover:bg-blue-700 text-white'
                      }`}
                    >
                      {finding.isResolved ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-700" />
                          <span>{t.findings.resolvedStatus}</span>
                        </>
                      ) : (
                        <>
                          <Sparkles className="w-3.5 h-3.5 text-blue-200" />
                          <span>{t.findings.applyPatchBtn}</span>
                        </>
                      )}
                    </button>

                    <button
                      onClick={() => setExpandedFindingId(isExpanded ? null : finding.id)}
                      className="p-1.5 rounded-md bg-slate-100 hover:bg-slate-200 text-slate-600 transition"
                    >
                      {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                {/* Expanded Details & Code Diff */}
                {isExpanded && (
                  <div className="border-t border-slate-200 bg-slate-50/70 p-4 space-y-4 rounded-b-lg">
                    {/* Description & Impact */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                      <div className="bg-white border border-slate-200 rounded-md p-3 space-y-1 shadow-2xs">
                        <span className="text-slate-500 font-bold uppercase text-[10px] tracking-wider">
                          {t.findings.vulnerabilityCard}
                        </span>
                        <p className="text-slate-800 leading-relaxed font-normal">
                          {finding.description}
                        </p>
                      </div>

                      <div className="bg-white border border-slate-200 rounded-md p-3 space-y-1 shadow-2xs">
                        <span className="text-rose-600 font-bold uppercase text-[10px] tracking-wider">
                          {t.findings.impactLabel}
                        </span>
                        <p className="text-slate-800 leading-relaxed font-normal">
                          {finding.impact}
                        </p>
                      </div>
                    </div>

                    {/* Code Diff Box - Professional Navy #0F172A Editor */}
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-xs font-bold text-slate-700">
                        <span>{t.findings.vulnerableCodeTab} vs {t.findings.remediatedCodeTab}</span>
                        {finding.adrReference && (
                          <span className="text-blue-600 font-mono text-[11px] font-semibold">{finding.adrReference}</span>
                        )}
                      </div>

                      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 font-mono text-xs">
                        {/* Vulnerable block */}
                        <div className="bg-[#0F172A] border border-rose-900/60 rounded-md overflow-hidden shadow-xs">
                          <div className="bg-rose-950/80 px-3 py-1.5 text-rose-300 font-bold text-[11px] border-b border-rose-900/50 flex items-center justify-between">
                            <span>❌ {t.findings.vulnerableCodeTab}</span>
                            <span className="text-[10px] opacity-75">{t.findings.openStatus}</span>
                          </div>
                          <pre className="p-3 text-rose-200/90 overflow-x-auto text-[11px] leading-relaxed whitespace-pre-wrap font-mono">
                            {finding.vulnerableCode}
                          </pre>
                        </div>

                        {/* Remediated block */}
                        <div className="bg-[#0F172A] border border-emerald-900/60 rounded-md overflow-hidden shadow-xs">
                          <div className="bg-emerald-950/80 px-3 py-1.5 text-emerald-300 font-bold text-[11px] border-b border-emerald-900/50 flex items-center justify-between">
                            <span>✅ {t.findings.remediatedCodeTab}</span>
                            <span className="text-[10px] opacity-75">{t.findings.resolvedStatus}</span>
                          </div>
                          <pre className="p-3 text-emerald-200/90 overflow-x-auto text-[11px] leading-relaxed whitespace-pre-wrap font-mono">
                            {finding.remediatedCode}
                          </pre>
                        </div>
                      </div>
                    </div>

                    {/* Remediation Explanation */}
                    <div className="bg-emerald-50 border border-emerald-200 rounded-md p-3 text-xs text-emerald-900 leading-relaxed flex items-start space-x-2">
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                      <div>
                        <strong className="font-bold text-emerald-800">{t.findings.explanationLabel}</strong> {finding.remediationExplanation}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
