import React, { useState } from 'react';
import { Navbar } from './components/layout/Navbar';
import { AuditSummary } from './components/audit/AuditSummary';
import { AuditFindingsList } from './components/audit/AuditFindingsList';
import { MicroserviceTopology } from './components/topology/MicroserviceTopology';
import { GatewaySandbox } from './components/engines/GatewaySandbox';
import { PolicyEnginePlayground } from './components/engines/PolicyEnginePlayground';
import { RiskEngineSimulator } from './components/engines/RiskEngineSimulator';
import { ImmutableAuditChain } from './components/engines/ImmutableAuditChain';
import { IdentityAndRbacManager } from './components/engines/IdentityAndRbacManager';
import { AuthTokenStudio } from './components/engines/AuthTokenStudio';
import { ProductionHardeningSuite } from './components/devops/ProductionHardeningSuite';
import { useLanguage } from './context/LanguageContext';

import { 
  INITIAL_AUDIT_FINDINGS, 
  TOPOLOGY_SERVICES as SERVICE_TOPOLOGY_DATA 
} from './data/auditReportData';
import { 
  INITIAL_TENANTS, 
  INITIAL_IDENTITIES, 
  INITIAL_ROLES, 
  INITIAL_OPA_POLICIES, 
  INITIAL_AUDIT_LOGS 
} from './data/mockSecurityData';
import { 
  AuditFinding, 
  ActiveTab, 
  Tenant, 
  IdentityUser, 
  OpaPolicy, 
  AuditLogEntry 
} from './types/security';
import { Login } from './components/auth/Login';
import { Registration } from './components/auth/Registration';

export const App: React.FC = () => {
  const { t } = useLanguage();
  const [authenticated, setAuthenticated] = useState<boolean>(false);
  const [showRegistration, setShowRegistration] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<ActiveTab>('summary');
  const [findings, setFindings] = useState<AuditFinding[]>(INITIAL_AUDIT_FINDINGS);
  const [tenants] = useState<Tenant[]>(INITIAL_TENANTS);
  const [selectedTenantId, setSelectedTenantId] = useState<string>(INITIAL_TENANTS[0].id);
  const [identities, setIdentities] = useState<IdentityUser[]>(INITIAL_IDENTITIES);
  const [roles] = useState(INITIAL_ROLES);
  const [policies, setPolicies] = useState<OpaPolicy[]>(INITIAL_OPA_POLICIES);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>(INITIAL_AUDIT_LOGS);

  // Authentication state starts empty. Sessions are created only by the V4 backend.
  const [activeJwtToken, setActiveJwtToken] = useState<string>('');

  if (!authenticated) {
    if (showRegistration) {
      return (
        <Registration
          onBackToLogin={() => setShowRegistration(false)}
          onRegistered={(tenantId, username, previewToken) => {
            setSelectedTenantId(tenantId);
            setShowRegistration(false);
            if (previewToken) {
              setActiveJwtToken(previewToken);
              setAuthenticated(true);
            }
          }}
        />
      );
    }
    return (
      <Login
        onRegister={() => setShowRegistration(true)}
        onAuthenticated={(token, tenantId) => {
          setActiveJwtToken(token);
          if (tenantId) {
            setSelectedTenantId(tenantId);
          }
          setAuthenticated(true);
        }}
      />
    );
  }

  // Finding handlers
  const handleToggleResolveFinding = (id: string) => {
    setFindings(prev => prev.map(f => {
      if (f.id === id) {
        return { ...f, isResolved: !f.isResolved };
      }
      return f;
    }));
  };

  const handleSelectFinding = (finding: AuditFinding) => {
    setActiveTab('findings');
  };

  // Identity handlers
  const handleUpdateIdentity = (user: IdentityUser) => {
    setIdentities(prev => prev.map(u => u.id === user.id ? user : u));
  };

  // Policy handlers
  const handleUpdatePolicy = (policy: OpaPolicy) => {
    setPolicies(prev => prev.map(p => p.id === policy.id ? policy : p));
  };

  // Audit Log handlers
  const handleAppendAudit = (entry: AuditLogEntry) => {
    setAuditLogs(prev => [entry, ...prev]);
  };

  const handleUpdateAuditLogs = (logs: AuditLogEntry[]) => {
    setAuditLogs(logs);
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-slate-800 font-sans flex flex-col selection:bg-blue-600 selection:text-white">
      {/* Top Navigation */}
      <Navbar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        tenants={tenants}
        selectedTenantId={selectedTenantId}
        onSelectTenant={setSelectedTenantId}
        findings={findings}
        onLogout={() => {
          setAuthenticated(false);
          setActiveJwtToken('');
        }}
      />

      {/* Main Container */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6">
        {activeTab === 'summary' && (
          <AuditSummary
            findings={findings}
            services={SERVICE_TOPOLOGY_DATA}
            onNavigateToFindings={() => setActiveTab('findings')}
            onNavigateToTab={(tab) => setActiveTab(tab)}
          />
        )}

        {activeTab === 'findings' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-xs">
              <span className="text-xs font-bold text-blue-600 uppercase tracking-wider">
                {t.findings.headerTitle}
              </span>
              <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
                {t.findings.headerSubtitle}
              </h2>
              <p className="text-xs text-slate-500 mt-1">
                {t.findings.headerDesc}
              </p>
            </div>

            <AuditFindingsList
              findings={findings}
              onToggleResolve={handleToggleResolveFinding}
              onSelectFinding={handleSelectFinding}
            />
          </div>
        )}

        {activeTab === 'topology' && (
          <MicroserviceTopology services={SERVICE_TOPOLOGY_DATA} />
        )}

        {activeTab === 'gateway-sandbox' && (
          <GatewaySandbox
            tenants={tenants}
            selectedTenantId={selectedTenantId}
            identities={identities}
            activeJwtToken={activeJwtToken}
            onNewAuditLog={handleAppendAudit}
          />
        )}

        {activeTab === 'opa-playground' && (
          <PolicyEnginePlayground
            policies={policies}
            onUpdatePolicy={handleUpdatePolicy}
          />
        )}

        {activeTab === 'risk-engine' && (
          <RiskEngineSimulator identities={identities} />
        )}

        {activeTab === 'audit-chain' && (
          <ImmutableAuditChain
            auditLogs={auditLogs}
            tenants={tenants}
            selectedTenantId={selectedTenantId}
            onAppendAudit={handleAppendAudit}
            onUpdateAuditLogs={handleUpdateAuditLogs}
          />
        )}

        {activeTab === 'identity-rbac' && (
          <IdentityAndRbacManager
            identities={identities}
            roles={roles}
            tenants={tenants}
            selectedTenantId={selectedTenantId}
            activeJwtToken={activeJwtToken}
          />
        )}

        {activeTab === 'auth-studio' && (
          <AuthTokenStudio
            identities={identities}
            tenants={tenants}
            selectedTenantId={selectedTenantId}
            activeJwtToken={activeJwtToken}
            setActiveJwtToken={setActiveJwtToken}
          />
        )}

        {activeTab === 'devops' && (
          <ProductionHardeningSuite />
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-200 bg-white py-6 text-center text-xs text-slate-500 shadow-xs">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <div className="flex items-center space-x-2">
            <span className="w-2 h-2 rounded-full bg-emerald-500" />
            <span className="font-mono text-slate-700 font-semibold">{t.footer.tagline}</span>
          </div>
          <div>
            {t.footer.architectureInfo}
          </div>
        </div>
      </footer>
    </div>
  );
};
export default App;
