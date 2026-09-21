import React, { useState } from 'react';
import { 
  Shield, 
  Layers, 
  Activity, 
  Terminal, 
  FileCode2, 
  Link2, 
  Users, 
  Key, 
  Cpu, 
  Download,
  AlertTriangle,
  Globe,
  Check,
  LogOut
} from 'lucide-react';
import { Tenant, AuditFinding, ActiveTab } from '../../types/security';
import { useLanguage } from '../../context/LanguageContext';
import { SupportedLanguage } from '../../types/i18n';

interface NavbarProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  tenants: Tenant[];
  selectedTenantId: string;
  onSelectTenant: (id: string) => void;
  findings: AuditFinding[];
  onLogout?: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  onSelectTab,
  tenants,
  selectedTenantId,
  onSelectTenant,
  findings,
  onLogout
}) => {
  const { language, setLanguage, t, options } = useLanguage();
  const [langMenuOpen, setLangMenuOpen] = useState(false);

  const resolvedCount = findings.filter(f => f.isResolved).length;
  const totalFindings = findings.length;
  const criticalCount = findings.filter(f => f.severity === 'CRITICAL' && !f.isResolved).length;

  const tabs: { id: ActiveTab; label: string; icon: React.ElementType; badge?: string; badgeColor?: string }[] = [
    { id: 'summary', label: t.navbar.tabs.summary, icon: Shield },
    { 
      id: 'findings', 
      label: t.navbar.tabs.findings, 
      icon: AlertTriangle, 
      badge: `${resolvedCount}/${totalFindings} ${t.navbar.fixedBadge}`,
      badgeColor: resolvedCount === totalFindings ? 'bg-emerald-100 text-emerald-700' : 'bg-blue-100 text-blue-700'
    },
    { id: 'topology', label: t.navbar.tabs.topology, icon: Layers },
    { id: 'gateway-sandbox', label: t.navbar.tabs.gatewaySandbox, icon: Terminal },
    { id: 'opa-playground', label: t.navbar.tabs.opaPlayground, icon: FileCode2 },
    { id: 'risk-engine', label: t.navbar.tabs.riskEngine, icon: Activity },
    { id: 'audit-chain', label: t.navbar.tabs.auditChain, icon: Link2 },
    { id: 'identity-rbac', label: t.navbar.tabs.identityRbac, icon: Users },
    { id: 'auth-studio', label: t.navbar.tabs.authStudio, icon: Key },
    { id: 'devops', label: t.navbar.tabs.devops, icon: Cpu },
  ];

  const handleExportReport = () => {
    const reportData = {
      project: 'Triminds Security Layer',
      repository: 'RodrigoDiasDeOliveira/Triminds-Security-Layer',
      exportDate: new Date().toISOString(),
      language: language,
      securityScore: Math.round(58 + (resolvedCount / totalFindings) * 42),
      status: resolvedCount === totalFindings ? 'PRODUCTION_READY' : 'ACTION_REQUIRED',
      findingsSummary: {
        total: totalFindings,
        resolved: resolvedCount,
        criticalPending: criticalCount
      },
      findings: findings
    };

    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Triminds-Security-Audit-Report-${language.toUpperCase()}-${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const currentLangOption = options.find(o => o.code === language) || options[0];

  return (
    <header className="sticky top-0 z-50 shadow-sm">
      {/* Top Main Header - Professional Navy #0F172A */}
      <div className="bg-[#0F172A] text-white border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16">
            {/* Logo & Brand */}
            <div className="flex items-center space-x-3">
              <div className="w-9 h-9 bg-blue-600 rounded-lg flex items-center justify-center shadow-md shadow-blue-500/20">
                <Shield className="w-5 h-5 text-white" />
              </div>
              <div className="flex flex-col">
                <div className="flex items-center space-x-2">
                  <span className="text-lg font-bold tracking-tight text-white font-sans">
                    {t.navbar.title} <span className="text-blue-400 font-medium">{t.navbar.subtitle}</span>
                  </span>
                  <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-blue-500/20 text-blue-300 border border-blue-400/30">
                    {t.navbar.versionBadge}
                  </span>
                </div>
                <span className="text-[11px] text-slate-400 hidden sm:block">
                  Enterprise Production Audit &amp; Hexagonal Security Platform
                </span>
              </div>
            </div>

            {/* Right Meta Controls */}
            <div className="flex items-center space-x-3 sm:space-x-4">
              {/* Project Path */}
              <div className="hidden xl:flex items-center space-x-2 text-xs">
                <span className="text-slate-400 font-medium">{t.navbar.projectLabel}</span>
                <code className="bg-slate-800 px-2 py-1 rounded text-blue-300 font-mono text-[11px] border border-slate-700">
                  RodrigoDiasDeOliveira/TSL
                </code>
              </div>

              {/* Language Selector Button */}
              <div className="relative">
                <div className="flex items-center bg-slate-800 border border-slate-700 rounded-md p-0.5 text-xs">
                  {options.map((opt) => (
                    <button
                      key={opt.code}
                      onClick={() => setLanguage(opt.code)}
                      title={opt.nativeName}
                      className={`flex items-center space-x-1 px-2 py-1 rounded transition text-xs font-semibold ${
                        language === opt.code
                          ? 'bg-blue-600 text-white shadow-xs'
                          : 'text-slate-400 hover:text-slate-200 hover:bg-slate-700/50'
                      }`}
                    >
                      <span>{opt.flag}</span>
                      <span className="uppercase text-[11px]">{opt.code}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="hidden sm:block h-5 w-px bg-slate-700" />

              {/* Tenant Switcher */}
              <div className="flex items-center space-x-1.5 bg-slate-800 border border-slate-700 rounded-md px-2.5 py-1 text-xs">
                <span className="text-slate-400 font-medium hidden md:inline">{t.navbar.tenantLabel}</span>
                <select
                  aria-label="Active Tenant Context"
                  value={selectedTenantId}
                  onChange={(e) => onSelectTenant(e.target.value)}
                  className="bg-transparent text-blue-300 font-semibold focus:outline-none cursor-pointer pr-1 text-xs"
                >
                  {tenants.map(t => (
                    <option key={t.id} value={t.id} className="bg-slate-900 text-slate-100">
                      {t.name} ({t.tier})
                    </option>
                  ))}
                </select>
              </div>

              {/* Audit Status Pill */}
              <div className="hidden lg:flex flex-col text-right">
                <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider">
                  {t.navbar.auditStatusLabel}
                </span>
                <div className="flex items-center space-x-1.5 justify-end">
                  <div className={`w-2 h-2 rounded-full ${resolvedCount === totalFindings ? 'bg-emerald-400' : 'bg-amber-400 animate-pulse'}`} />
                  <span className={`text-xs font-semibold ${resolvedCount === totalFindings ? 'text-emerald-400' : 'text-blue-300'}`}>
                    {resolvedCount === totalFindings ? t.navbar.prodReady : `${resolvedCount}/${totalFindings} ${t.navbar.patchedCount}`}
                  </span>
                </div>
              </div>

              {/* Export Dossier */}
              <button
                onClick={handleExportReport}
                className="flex items-center space-x-1.5 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 active:scale-95 text-xs font-bold text-white shadow-xs transition cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{t.navbar.exportDossier}</span>
              </button>

              {/* Logout Button */}
              {onLogout && (
                <button
                  onClick={onLogout}
                  title="Sign out of session"
                  className="flex items-center space-x-1.5 px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-rose-950/60 hover:text-rose-300 hover:border-rose-800/80 border border-slate-700 text-xs font-medium text-slate-300 transition cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5 text-slate-400 group-hover:text-rose-300" />
                  <span className="hidden md:inline">Sign Out</span>
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Sub-Navigation Bar - Professional Polish Clean Light Style */}
      <div className="bg-white border-b border-slate-200 overflow-x-auto scrollbar-none">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <nav className="flex space-x-1 py-2 min-w-max">
            {tabs.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => onSelectTab(tab.id)}
                  className={`flex items-center space-x-2 px-3 py-1.5 rounded-md text-xs font-semibold transition-all ${
                    isActive
                      ? 'bg-slate-100 text-blue-600 shadow-xs border border-slate-200'
                      : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
                  }`}
                >
                  <Icon className={`w-4 h-4 ${isActive ? 'text-blue-600' : 'text-slate-400'}`} />
                  <span>{tab.label}</span>
                  {tab.badge && (
                    <span className={`text-[10px] px-1.5 py-0.5 rounded font-mono font-bold ${tab.badgeColor || 'bg-slate-100 text-slate-700'}`}>
                      {tab.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </div>
    </header>
  );
};
