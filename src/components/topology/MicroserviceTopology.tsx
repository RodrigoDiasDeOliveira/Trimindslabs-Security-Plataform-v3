import React, { useState } from 'react';
import { ServiceNode } from '../../types/security';
import { 
  Layers, 
  Activity, 
  Cpu, 
  HardDrive, 
  CheckCircle2, 
  AlertTriangle, 
  ArrowRight, 
  Server, 
  Database, 
  Radio, 
  FileCode2,
  RefreshCw
} from 'lucide-react';

interface MicroserviceTopologyProps {
  services: ServiceNode[];
}

export const MicroserviceTopology: React.FC<MicroserviceTopologyProps> = ({ services }) => {
  const [selectedServiceId, setSelectedServiceId] = useState<string>('gateway');
  const [isSimulatingTraffic, setIsSimulatingTraffic] = useState<boolean>(true);

  const selectedService = services.find(s => s.id === selectedServiceId) || services[0];

  const infraNodes = [
    { id: 'postgres', name: 'PostgreSQL 16', type: 'Database (Multi-DB)', port: 5432, status: 'HEALTHY' },
    { id: 'redis', name: 'Redis 7.2', type: 'Distributed Cache & Rate Limiter', port: 6379, status: 'HEALTHY' },
    { id: 'kafka', name: 'Apache Kafka', type: 'Event-Driven Audit Stream', port: 29092, status: 'HEALTHY' },
    { id: 'opa', name: 'Open Policy Agent', type: 'Decentralized Policy Daemon', port: 8181, status: 'HEALTHY' },
  ];

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-white border border-slate-200 rounded-lg p-5 shadow-xs">
        <div>
          <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
            <Layers className="w-4 h-4" />
            <span>Hexagonal Microservice Mesh &amp; Event Topology</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
            Triminds Architecture &amp; Service Interconnect
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Visualização em tempo real das portas de entrada, latência de rede, dependências e barramento Kafka/Redis.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={() => setIsSimulatingTraffic(!isSimulatingTraffic)}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-md text-xs font-bold border transition shadow-2xs ${
              isSimulatingTraffic
                ? 'bg-emerald-50 border-emerald-300 text-emerald-700'
                : 'bg-slate-100 border-slate-300 text-slate-700'
            }`}
          >
            <Activity className={`w-3.5 h-3.5 ${isSimulatingTraffic ? 'animate-pulse text-emerald-600' : ''}`} />
            <span>{isSimulatingTraffic ? 'Tráfego Ativo (Mesh)' : 'Pausado'}</span>
          </button>
        </div>
      </div>

      {/* Main Grid Layout: Service Cards and Detail Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Microservices Graph */}
        <div className="lg:col-span-8 space-y-6">
          {/* Services Section */}
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs font-bold text-slate-600 uppercase tracking-wider">
              <span>Serviços de Segurança (Hexagonal Spring Boot 3 Core)</span>
              <span className="text-[11px] text-blue-600 font-mono font-semibold">8 Microservices Active</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {services.map((svc) => {
                const isSelected = selectedServiceId === svc.id;
                return (
                  <div
                    key={svc.id}
                    onClick={() => setSelectedServiceId(svc.id)}
                    className={`p-4 rounded-lg border cursor-pointer transition-all duration-200 ${
                      isSelected
                        ? 'bg-blue-50/40 border-blue-500 shadow-sm ring-1 ring-blue-500'
                        : 'bg-white border-slate-200 hover:border-slate-300 hover:bg-slate-50/60 shadow-2xs'
                    }`}
                  >
                    <div className="flex items-start justify-between">
                      <div className="space-y-1">
                        <div className="flex items-center space-x-2">
                          <Server className={`w-4 h-4 ${isSelected ? 'text-blue-600' : 'text-slate-500'}`} />
                          <h3 className="text-sm font-bold text-slate-900">{svc.name}</h3>
                        </div>
                        <span className="text-xs font-mono text-slate-500 block">
                          Port: :{svc.port} • {svc.module}
                        </span>
                      </div>
                      <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-100 text-emerald-700 border border-emerald-200">
                        <div className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                        <span>{svc.status}</span>
                      </span>
                    </div>

                    <p className="text-xs text-slate-600 mt-2.5 line-clamp-2">
                      {svc.description}
                    </p>

                    <div className="mt-3 pt-3 border-t border-slate-100 flex items-center justify-between text-[11px] font-mono text-slate-500">
                      <span className="flex items-center space-x-1">
                        <Activity className="w-3 h-3 text-blue-600" />
                        <span>{svc.latencyMs}ms avg</span>
                      </span>
                      <span className="font-semibold text-slate-700">{svc.requestsPerSec} req/s</span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Infrastructure Sub-grid */}
          <div className="space-y-3">
            <div className="text-xs font-bold text-slate-600 uppercase tracking-wider">
              Infraestrutura Compartilhada &amp; Message Broker
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {infraNodes.map((infra) => (
                <div key={infra.id} className="bg-white border border-slate-200 rounded-lg p-3 space-y-1 shadow-2xs">
                  <div className="flex items-center justify-between">
                    <Database className="w-4 h-4 text-blue-600" />
                    <span className="text-[10px] font-mono text-slate-500 font-bold">Port :{infra.port}</span>
                  </div>
                  <div className="text-xs font-bold text-slate-900">{infra.name}</div>
                  <div className="text-[10px] text-slate-500 leading-tight">{infra.type}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Right Column: Selected Node Deep Dive */}
        <div className="lg:col-span-4 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 sticky top-24 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div>
                <span className="text-[10px] font-bold text-blue-600 uppercase tracking-wider">Service Inspector</span>
                <h3 className="text-lg font-bold text-slate-900">{selectedService.name}</h3>
              </div>
              <span className="text-xs font-mono bg-slate-100 px-2 py-1 rounded border border-slate-200 text-slate-700 font-semibold">
                :{selectedService.port}
              </span>
            </div>

            <p className="text-xs text-slate-600 leading-relaxed">
              {selectedService.description}
            </p>

            {/* Performance Stats */}
            <div className="space-y-2">
              <span className="text-xs font-bold text-slate-500 uppercase tracking-wider text-[10px]">
                Métricas de Produção em Tempo Real
              </span>
              
              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                  <span className="text-slate-500 text-[10px] font-semibold">P99 Latency</span>
                  <div className="text-sm font-bold font-mono text-slate-900 mt-0.5">
                    {selectedService.latencyMs} ms
                  </div>
                </div>

                <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                  <span className="text-slate-500 text-[10px] font-semibold">Throughput</span>
                  <div className="text-sm font-bold font-mono text-slate-900 mt-0.5">
                    {selectedService.requestsPerSec} rps
                  </div>
                </div>

                <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                  <span className="text-slate-500 text-[10px] font-semibold">Memory Allocated</span>
                  <div className="text-sm font-bold font-mono text-slate-900 mt-0.5">
                    {selectedService.memoryMb} MB
                  </div>
                </div>

                <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                  <span className="text-slate-500 text-[10px] font-semibold">Health Check</span>
                  <div className="text-sm font-bold text-emerald-700 mt-0.5 flex items-center space-x-1">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                    <span>Passing</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Downstream Dependencies */}
            <div className="space-y-2">
              <span className="text-xs font-bold text-slate-500 uppercase tracking-wider text-[10px]">
                Dependências Diretas (Ports &amp; Adapters)
              </span>
              <div className="flex flex-wrap gap-1.5">
                {selectedService.dependencies.map(dep => (
                  <span key={dep} className="px-2 py-1 rounded bg-slate-100 border border-slate-200 text-[11px] font-mono text-slate-700">
                    &rarr; {dep}
                  </span>
                ))}
              </div>
            </div>

            {/* Tech Stack */}
            <div className="space-y-2 pt-2 border-t border-slate-100">
              <span className="text-xs font-bold text-slate-500 uppercase tracking-wider text-[10px]">
                Tecnologias &amp; Frameworks
              </span>
              <div className="flex flex-wrap gap-1.5">
                {selectedService.techStack.map(tech => (
                  <span key={tech} className="px-2 py-0.5 rounded bg-blue-50 border border-blue-200 text-[11px] font-semibold text-blue-700">
                    {tech}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
