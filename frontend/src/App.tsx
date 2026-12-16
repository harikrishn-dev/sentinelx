import React, { useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  Briefcase,
  FlaskConical,
  Globe,
  Grid3x3,
  LayoutDashboard,
  Network,
  Settings,
  Shield,
} from 'lucide-react'
import { OverviewPage } from './pages/OverviewPage'
import { EventsPage } from './pages/EventsPage'
import { AlertsPage } from './pages/AlertsPage'
import { GraphPage } from './pages/GraphPage'
import { MitrePage } from './pages/MitrePage'
import { ThreatIntelPage } from './pages/ThreatIntelPage'
import { InvestigationsPage } from './pages/InvestigationsPage'
import { RuleLabPage } from './pages/RuleLabPage'
import { MlExplorerPage } from './pages/MlExplorerPage'
import { SettingsPage } from './pages/SettingsPage'

const NAV_ITEMS = [
  { id: 'overview', label: 'Security Overview', icon: LayoutDashboard },
  { id: 'events', label: 'Event Explorer', icon: Activity },
  { id: 'alerts', label: 'Detection Alerts', icon: AlertTriangle },
  { id: 'graph', label: 'Attack Correlation Graph', icon: Network },
  { id: 'mitre', label: 'MITRE ATT&CK Coverage', icon: Grid3x3 },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: Globe },
  { id: 'investigations', label: 'Incident Investigation', icon: Briefcase },
  { id: 'rule-lab', label: 'Detection Rule Lab', icon: FlaskConical },
  { id: 'ml', label: 'ML Anomaly Explorer', icon: BrainCircuit },
  { id: 'settings', label: 'System Settings', icon: Settings },
]

export default function App() {
  const [activeTab, setActiveTab] = useState<string>(() => {
    const hash = window.location.hash.replace('#', '')
    return NAV_ITEMS.some((n) => n.id === hash) ? hash : 'overview'
  })

  const navigate = (tab: string) => {
    setActiveTab(tab)
    window.location.hash = tab
  }

  return (
    <div className="min-h-screen flex bg-[#070b14] text-slate-100">
      <aside className="w-64 shrink-0 bg-[#0b1120] border-r border-slate-800/90 flex flex-col">
        <div className="p-5 border-b border-slate-800/90 flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-sky-500/20 border border-sky-400/40 flex items-center justify-center">
            <Shield className="w-5 h-5 text-sky-400" />
          </div>
          <div>
            <div className="text-base font-bold tracking-tight text-white">SentinelX</div>
            <div className="text-[10px] font-mono uppercase tracking-wider text-sky-400">SOC Defense Platform</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = activeTab === item.id
            return (
              <button
                key={item.id}
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium transition ${
                  active
                    ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/90 text-[11px] text-slate-500 space-y-1">
          <div className="flex items-center gap-1.5 text-emerald-400 font-medium">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" /> Engine Online (Local CPU)
          </div>
          <div className="font-mono">v1.0.0 • Defensive SOC</div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-6 lg:p-8 overflow-y-auto">
        {activeTab === 'overview' && <OverviewPage onNavigate={navigate} />}
        {activeTab === 'events' && <EventsPage />}
        {activeTab === 'alerts' && <AlertsPage onNavigate={navigate} />}
        {activeTab === 'graph' && <GraphPage />}
        {activeTab === 'mitre' && <MitrePage />}
        {activeTab === 'threat-intel' && <ThreatIntelPage />}
        {activeTab === 'investigations' && <InvestigationsPage />}
        {activeTab === 'rule-lab' && <RuleLabPage />}
        {activeTab === 'ml' && <MlExplorerPage />}
        {activeTab === 'settings' && <SettingsPage />}
      </main>
    </div>
  )
}
