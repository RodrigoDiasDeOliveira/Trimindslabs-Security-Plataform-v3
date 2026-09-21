import React, { useState } from 'react';
import { IdentityUser, RiskEvaluationResult } from '../../types/security';
import { 
  Activity, 
  MapPin, 
  ShieldAlert, 
  ShieldCheck, 
  AlertTriangle, 
  Lock, 
  RefreshCw, 
  Sparkles, 
  Globe, 
  Clock, 
  Zap
} from 'lucide-react';
import { evaluateAdaptiveRisk, haversineDistance } from '../../services/securityEngines';

interface RiskEngineSimulatorProps {
  identities: IdentityUser[];
}

export const RiskEngineSimulator: React.FC<RiskEngineSimulatorProps> = ({ identities }) => {
  const [selectedUserId, setSelectedUserId] = useState<string>(identities[0]?.id || '');
  
  // Simulation parameters
  const [currentCity, setCurrentCity] = useState<string>('São Paulo');
  const [currentCountry, setCurrentCountry] = useState<string>('Brazil');
  const [currentLat, setCurrentLat] = useState<number>(-23.5505);
  const [currentLng, setCurrentLng] = useState<number>(-46.6333);
  const [isTorExit, setIsTorExit] = useState<boolean>(false);
  const [failedAttempts, setFailedAttempts] = useState<number>(0);
  const [hourOfDay, setHourOfDay] = useState<number>(14);
  const [targetEndpoint, setTargetEndpoint] = useState<string>('/api/identity/users');
  const [httpMethod, setHttpMethod] = useState<string>('GET');
  const [mfaActive, setMfaActive] = useState<boolean>(true);

  const selectedUser = identities.find(u => u.id === selectedUserId) || identities[0];

  const cityPresets = [
    { name: 'São Paulo (Origem Normal)', country: 'Brazil', lat: -23.5505, lng: -46.6333, tor: false },
    { name: 'Rio de Janeiro (~360 km)', country: 'Brazil', lat: -22.9068, lng: -43.1729, tor: false },
    { name: 'Lisboa, Portugal (~7,900 km)', country: 'Portugal', lat: 38.7223, lng: -9.1393, tor: false },
    { name: 'Tóquio, Japão (~18,500 km)', country: 'Japan', lat: 35.6762, lng: 139.6503, tor: false },
    { name: 'Frankfurt (Tor Exit Node)', country: 'Germany', lat: 50.1109, lng: 8.6821, tor: true },
  ];

  const handleSelectCityPreset = (city: typeof cityPresets[0]) => {
    setCurrentCity(city.name);
    setCurrentCountry(city.country);
    setCurrentLat(city.lat);
    setCurrentLng(city.lng);
    setIsTorExit(city.tor);
  };

  const calculatedDistance = selectedUser.lastLoginGeo 
    ? Math.round(haversineDistance(selectedUser.lastLoginGeo.lat, selectedUser.lastLoginGeo.lng, currentLat, currentLng))
    : 0;

  // Run live risk evaluation
  const riskResult: RiskEvaluationResult = evaluateAdaptiveRisk({
    user: { ...selectedUser, failedLoginAttempts: failedAttempts, mfaEnabled: mfaActive },
    currentIp: isTorExit ? '185.220.101.5' : '189.40.82.114',
    currentGeo: { city: currentCity, country: currentCountry, lat: currentLat, lng: currentLng },
    isTorExit,
    requestMethod: httpMethod,
    targetPath: targetEndpoint,
    hourOfDay,
    hasMfa: mfaActive
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-xs">
        <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
          <Activity className="w-4 h-4" />
          <span>Continuous Adaptive Risk &amp; Trust Assessment (CARTA)</span>
        </div>
        <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
          Adaptive Security Risk Engine &amp; Anomaly Detection
        </h2>
        <p className="text-xs text-slate-500 mt-1">
          Cálculo dinâmico de pontuação de risco baseado em velocidade geográfica (viagem impossível), nós Tor, anomalias temporais e sensibilidade de endpoint.
        </p>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Risk Parameter Controls */}
        <div className="lg:col-span-6 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 shadow-xs">
            <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
              <Globe className="w-4 h-4 text-blue-600" />
              <span>Contexto do Usuário &amp; Variáveis de Risco</span>
            </h3>

            {/* Target Identity */}
            <div className="space-y-1 text-xs">
              <label className="text-[10px] text-slate-500 font-bold uppercase">Identidade em Avaliação</label>
              <select
                aria-label="Target Identity"
                value={selectedUserId}
                onChange={(e) => setSelectedUserId(e.target.value)}
                className="w-full bg-slate-50 border border-slate-300 rounded-md p-2 text-slate-900 text-xs font-medium focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                {identities.map(u => (
                  <option key={u.id} value={u.id}>
                    {u.fullName} ({u.email}) - {u.roles.join(', ')}
                  </option>
                ))}
              </select>
            </div>

            {/* Geo Location Preset Buttons */}
            <div className="space-y-1.5 text-xs">
              <label className="text-[10px] text-slate-500 font-bold uppercase">
                Simulação de Origem Geográfica &amp; Viagem Impossível
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {cityPresets.map((p, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => handleSelectCityPreset(p)}
                    className={`p-2 rounded-md border text-left text-xs transition ${
                      currentCity === p.name
                        ? 'bg-blue-50 border-blue-400 text-blue-900 font-bold shadow-2xs'
                        : 'bg-white border-slate-200 text-slate-700 hover:border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    <div className="text-[11px] font-semibold">{p.name}</div>
                    <div className="text-[10px] text-slate-500">{p.country}</div>
                  </button>
                ))}
              </div>
            </div>

            {/* Distance / Geo-velocity readout */}
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 flex items-center justify-between text-xs font-mono">
              <span className="text-slate-600 font-medium">Distância da Última Sessão:</span>
              <span className={`font-bold ${calculatedDistance > 1000 ? 'text-rose-600' : 'text-emerald-700'}`}>
                {calculatedDistance.toLocaleString()} km
              </span>
            </div>

            {/* Sliders: Failed Attempts & Hour */}
            <div className="space-y-3 pt-2 border-t border-slate-100 text-xs">
              <div>
                <div className="flex justify-between text-[11px] text-slate-600 mb-1 font-medium">
                  <span>Tentativas Falhas Recentes (Últimos 15 min):</span>
                  <span className="font-mono font-bold text-slate-900">{failedAttempts} falhas</span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="6"
                  value={failedAttempts}
                  onChange={(e) => setFailedAttempts(Number(e.target.value))}
                  className="w-full accent-blue-600 cursor-pointer"
                />
              </div>

              <div>
                <div className="flex justify-between text-[11px] text-slate-600 mb-1 font-medium">
                  <span>Horário Local da Requisição:</span>
                  <span className="font-mono font-bold text-slate-900">{String(hourOfDay).padStart(2, '0')}:00h</span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="23"
                  value={hourOfDay}
                  onChange={(e) => setHourOfDay(Number(e.target.value))}
                  className="w-full accent-blue-600 cursor-pointer"
                />
              </div>
            </div>

            {/* Switches: Tor & MFA */}
            <div className="grid grid-cols-2 gap-2 text-xs pt-2 border-t border-slate-100">
              <button
                type="button"
                onClick={() => setIsTorExit(!isTorExit)}
                className={`p-2 rounded-md border text-center font-bold transition shadow-2xs ${
                  isTorExit 
                    ? 'bg-rose-100 text-rose-700 border-rose-300' 
                    : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                }`}
              >
                {isTorExit ? '🛡️ Tor Exit (Ativo)' : 'IP Residencial/Datacenter'}
              </button>

              <button
                type="button"
                onClick={() => setMfaActive(!mfaActive)}
                className={`p-2 rounded-md border text-center font-bold transition shadow-2xs ${
                  mfaActive 
                    ? 'bg-emerald-100 text-emerald-800 border-emerald-300' 
                    : 'bg-amber-100 text-amber-800 border-amber-300'
                }`}
              >
                {mfaActive ? '🔑 MFA Verificado' : 'Sem MFA Ativo'}
              </button>
            </div>
          </div>
        </div>

        {/* Right Column: Score Gauge & Step-Up Decisions */}
        <div className="lg:col-span-6 space-y-4">
          {/* Real-Time Risk Score Panel */}
          <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                <Zap className="w-4 h-4 text-blue-600" />
                <span>Pontuação de Risco em Tempo Real</span>
              </h3>
              <span className={`px-2.5 py-0.5 rounded text-xs font-bold font-mono ${
                riskResult.riskTier === 'LOW' ? 'bg-emerald-100 text-emerald-800 border border-emerald-200' :
                riskResult.riskTier === 'MEDIUM' ? 'bg-blue-100 text-blue-800 border border-blue-200' :
                riskResult.riskTier === 'HIGH' ? 'bg-amber-100 text-amber-800 border border-amber-200' :
                'bg-rose-100 text-rose-800 border border-rose-200'
              }`}>
                RISK TIER: {riskResult.riskTier}
              </span>
            </div>

            {/* Score Metric Card */}
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-500 font-bold uppercase text-[10px]">Índice Composto de Risco</span>
                <div className="text-4xl font-extrabold font-mono text-slate-900 mt-1">
                  <span className={
                    riskResult.overallScore >= 75 ? 'text-rose-600' :
                    riskResult.overallScore >= 50 ? 'text-amber-600' :
                    riskResult.overallScore >= 25 ? 'text-blue-600' :
                    'text-emerald-600'
                  }>
                    {riskResult.overallScore}
                  </span>
                  <span className="text-sm text-slate-400 font-normal"> / 100</span>
                </div>
                <div className="mt-2 text-xs font-bold flex items-center space-x-1.5">
                  <span className="text-slate-500">Ação Recomendada:</span>
                  <span className="text-slate-900 bg-white px-2 py-0.5 rounded border border-slate-200 font-bold shadow-2xs">
                    {riskResult.recommendedAction}
                  </span>
                </div>
              </div>

              <div className="text-right">
                <div className={`w-16 h-16 rounded-full flex items-center justify-center border-4 ${
                  riskResult.overallScore >= 75 ? 'border-rose-500 text-rose-600' :
                  riskResult.overallScore >= 50 ? 'border-amber-500 text-amber-600' :
                  riskResult.overallScore >= 25 ? 'border-blue-500 text-blue-600' :
                  'border-emerald-500 text-emerald-600'
                }`}>
                  <span className="font-mono text-lg font-bold">{riskResult.overallScore}</span>
                </div>
              </div>
            </div>

            {/* Triggered Risk Signals */}
            <div className="space-y-2">
              <span className="text-xs font-bold text-slate-500 uppercase tracking-wider text-[10px]">
                Sinais de Telemetria &amp; Heurísticas Analisadas
              </span>

              <div className="space-y-2">
                {riskResult.signals.map((sig, idx) => (
                  <div
                    key={idx}
                    className={`p-3 rounded-md border text-xs flex items-start justify-between ${
                      sig.triggered
                        ? sig.score > 0 ? 'bg-rose-50 border-rose-200 text-rose-900' : 'bg-emerald-50 border-emerald-200 text-emerald-900'
                        : 'bg-white border-slate-200 text-slate-500'
                    }`}
                  >
                    <div className="space-y-0.5">
                      <div className="font-bold text-slate-900">{sig.type}</div>
                      <div className="text-[11px] text-slate-600">{sig.detail}</div>
                    </div>
                    <span className="font-mono font-bold text-xs shrink-0 ml-2">
                      {sig.score > 0 ? `+${sig.score}` : sig.score} pts
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
