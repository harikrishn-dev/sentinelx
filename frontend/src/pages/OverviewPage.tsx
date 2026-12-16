import React, { useEffect, useState } from 'react'
import { Activity, AlertTriangle, BrainCircuit, Briefcase, Database, ShieldAlert } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge'

export const OverviewPage: React.FC<{ onNavigate: (tab: string) => void }> = ({ onNavigate }) => {
  const [data, setData] = useState<any>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.getOverview().then(setData).finally(() => setLoading(false))
  }, [])

  if (loading || !data) {
    return <div className="p-8 text-slate-400">Loading security posture overview...</div>
  }

  const kpis = [
    { label: 'Total Events Processed', value: data.kpis.total_events, icon: Database, color: 'text-sky-400', tab: 'events' },
    { label: 'Total Alerts Generated', value: data.kpis.total_alerts, icon: AlertTriangle, color: 'text-amber-400', tab: 'alerts' },
    { label: 'Critical & High Alerts', value: data.kpis.critical_high_alerts, icon: ShieldAlert, color: 'text-red-400', tab: 'alerts' },
    { label: 'Open Investigations', value: data.kpis.open_investigations, icon: Briefcase, color: 'text-pink-400', tab: 'investigations' },
    { label: 'ML Anomalies Flagged', value: data.kpis.ml_anomalies_flagged, icon: BrainCircuit, color: 'text-purple-400', tab: 'ml' },
    { label: 'Active TI Indicators', value: data.kpis.active_threat_indicators, icon: Activity, color: 'text-emerald-400', tab: 'threat-intel' },
  ]

  const maxTimeline = Math.max(1, ...data.activity_timeline.map((t: any) => t.events))

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Security Overview</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Real-time posture across multi-source telemetry, Sigma detection engine, Attack Correlation Graph &amp; ML baselines
          </p>
        </div>
        <span className="px-3 py-1 rounded-full text-xs font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30">
          ACTIVE SCENARIO: Operation Midnight Pivot (SIMULATION)
        </span>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        {kpis.map((k) => {
          const Icon = k.icon
          return (
            <button
              key={k.label}
              onClick={() => onNavigate(k.tab)}
              className="text-left bg-[#0f172a] border border-slate-800 hover:border-slate-600 rounded-xl p-4 transition"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">{k.label}</span>
                <Icon className={`w-4 h-4 ${k.color}`} />
              </div>
              <div className="text-2xl font-bold text-white mt-2">{k.value}</div>
            </button>
          )
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Threat Activity Timeline (Hourly Events vs Alerts)</h2>
            <div className="flex items-center gap-4 text-xs text-slate-400">
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-sm bg-sky-500/70" /> Events</span>
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-sm bg-red-500" /> Alerts</span>
            </div>
          </div>
          <div className="flex items-end gap-2 h-44 pt-4 overflow-x-auto">
            {data.activity_timeline.map((pt: any) => (
              <div key={pt.bucket} className="flex-1 min-w-[36px] flex flex-col items-center gap-1 group">
                <div className="w-full flex items-end justify-center gap-1 h-32">
                  <div
                    className="w-3 bg-sky-500/70 rounded-t transition-all"
                    style={{ height: `${Math.max(4, (pt.events / maxTimeline) * 100)}%` }}
                    title={`${pt.bucket}: ${pt.events} events`}
                  />
                  {pt.alerts > 0 && (
                    <div
                      className="w-3 bg-red-500 rounded-t transition-all"
                      style={{ height: `${Math.max(12, (pt.alerts / maxTimeline) * 100 * 3)}%` }}
                      title={`${pt.bucket}: ${pt.alerts} alerts`}
                    />
                  )}
                </div>
                <span className="text-[10px] text-slate-500 font-mono">{pt.bucket.slice(11, 16)}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-white mb-3">Telemetry Sources</h2>
            <div className="space-y-2.5">
              {Object.entries(data.events_by_source).map(([src, cnt]: any) => {
                const pct = Math.round((cnt / Math.max(1, data.kpis.total_events)) * 100)
                return (
                  <div key={src}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="font-mono text-slate-300">{src}</span>
                      <span className="text-slate-400">{cnt} ({pct}%)</span>
                    </div>
                    <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                      <div className="h-full bg-sky-400 rounded-full" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                )
              })}
            </div>
          </div>

          <div className="pt-2 border-t border-slate-800">
            <h2 className="text-sm font-semibold text-white mb-3">Alerts by Severity</h2>
            <div className="grid grid-cols-2 gap-2">
              {['critical', 'high', 'medium', 'low'].map((sev) => (
                <div key={sev} className="bg-[#070b14] border border-slate-800 rounded-lg p-2.5 flex items-center justify-between">
                  <SeverityBadge level={sev} />
                  <span className="text-base font-bold text-white">{data.alerts_by_severity[sev] || 0}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-3">Top Detection Rule Triggers</h2>
          <div className="space-y-2">
            {data.rule_performance.map((r: any) => (
              <div key={r.rule_id} className="flex items-center justify-between bg-[#070b14] border border-slate-800/80 rounded-lg px-3 py-2 text-xs">
                <div className="truncate pr-3">
                  <div className="font-medium text-slate-200 truncate">{r.rule_title}</div>
                  <div className="text-[11px] font-mono text-slate-500">{r.rule_id}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <SeverityBadge level={r.severity} />
                  <span className="font-mono font-bold text-white w-6 text-right">{r.alert_count}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-3">Highest-Risk Correlated Entities</h2>
          <div className="space-y-2">
            {data.suspicious_entities.map((e: any, idx: number) => (
              <div key={`${e.entity_type}-${e.value}-${idx}`} className="flex items-center justify-between bg-[#070b14] border border-slate-800/80 rounded-lg px-3 py-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300 font-mono text-[10px] uppercase">{e.entity_type}</span>
                  <span className="font-mono text-slate-200 truncate">{e.value}</span>
                </div>
                <span className="text-red-300 font-semibold shrink-0">{e.alert_hits} alert(s)</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-white">Recent High-Priority Alerts</h2>
          <button onClick={() => onNavigate('alerts')} className="text-xs text-sky-400 hover:underline">
            View all alerts →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Rule</th>
                <th className="py-2 pr-3">ATT&amp;CK</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">First Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.recent_alerts.map((a: any) => (
                <tr key={a.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3"><SeverityBadge level={a.severity} /></td>
                  <td className="py-2.5 pr-3 font-medium text-slate-200">{a.rule_title}</td>
                  <td className="py-2.5 pr-3 font-mono text-sky-300">{(a.mitre_techniques || []).join(', ') || '—'}</td>
                  <td className="py-2.5 pr-3"><StatusBadge status={a.status} /></td>
                  <td className="py-2.5 font-mono text-slate-400">{a.first_seen.slice(0, 19).replace('T', ' ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
