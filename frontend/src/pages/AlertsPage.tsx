import React, { useEffect, useState } from 'react'
import { Briefcase } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge'

const STATUSES = ['New', 'Investigating', 'Escalated', 'Resolved', 'False Positive']

export const AlertsPage: React.FC<{ onNavigate: (tab: string) => void }> = ({ onNavigate }) => {
  const [alerts, setAlerts] = useState<any[]>([])
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')

  const load = () => {
    api.getAlerts({ severity: severity || undefined, status: status || undefined }).then((r) => setAlerts(r.items))
  }

  useEffect(() => {
    load()
  }, [severity, status])

  const handleStatusChange = async (id: number, newStatus: string) => {
    await api.updateAlertStatus(id, newStatus)
    load()
  }

  const handleCreateCase = async (alert: any) => {
    await api.createCase({
      title: `Investigation: ${alert.rule_title}`,
      description: alert.explanation,
      severity: alert.severity,
      assignee: 'SOC Tier-2 Analyst',
      alert_ids: [alert.id],
    })
    onNavigate('investigations')
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Detection Alerts Queue</h1>
          <p className="text-sm text-slate-400">Explainable Sigma, threshold, and multi-stage correlation detections ({alerts.length} alerts)</p>
        </div>
        <div className="flex items-center gap-2">
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="bg-[#0f172a] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200">
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select value={status} onChange={(e) => setStatus(e.target.value)} className="bg-[#0f172a] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200">
            <option value="">All Statuses</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
      </div>

      <div className="space-y-3">
        {alerts.map((a) => (
          <div key={a.id} className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge level={a.severity} />
                  <StatusBadge status={a.status} />
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px] uppercase">{a.detection_type}</span>
                  <span className="text-xs font-mono text-slate-500">{a.rule_id}</span>
                </div>
                <h3 className="text-base font-semibold text-white">{a.rule_title}</h3>
                <p className="text-xs text-slate-300">{a.explanation}</p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <select
                  value={a.status}
                  onChange={(e) => handleStatusChange(a.id, e.target.value)}
                  className="bg-[#070b14] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
                >
                  {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
                {!a.case_id && (
                  <button
                    onClick={() => handleCreateCase(a)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/40 text-sky-300 text-xs font-medium"
                  >
                    <Briefcase className="w-3.5 h-3.5" /> Open Case
                  </button>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                {(a.mitre_techniques || []).map((t: string) => (
                  <span key={t} className="px-2 py-0.5 rounded bg-indigo-500/20 border border-indigo-500/30 text-indigo-300 font-mono text-[11px]">
                    {t}
                  </span>
                ))}
                {Object.entries(a.entities || {}).flatMap(([k, vals]: any) =>
                  vals.slice(0, 2).map((v: string) => (
                    <span key={`${k}-${v}`} className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[11px]">
                      {k}: {v}
                    </span>
                  ))
                )}
              </div>
              <span className="font-mono text-slate-500">
                {a.matched_event_ids?.length || 0} event(s) | {a.first_seen.slice(0, 19).replace('T', ' ')}
              </span>
            </div>

            {a.false_positive_notes && (
              <div className="text-[11px] text-amber-300/80 bg-amber-500/5 border border-amber-500/20 rounded-lg px-3 py-1.5">
                <strong>False-Positive Considerations:</strong> {a.false_positive_notes}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
