import React, { useEffect, useState } from 'react'
import { Play, RefreshCw, ShieldCheck } from 'lucide-react'
import { api } from '../api/client'

export const SettingsPage: React.FC = () => {
  const [status, setStatus] = useState<any>(null)
  const [actionMsg, setActionMsg] = useState('')
  const [busy, setBusy] = useState(false)

  const load = () => api.getSystemStatus().then(setStatus)

  useEffect(() => {
    load()
  }, [])

  const handleResetDemo = async () => {
    setBusy(true)
    try {
      const res = await api.loadDemo(true)
      setActionMsg(`Replayed Operation Midnight Pivot (SIMULATION): ${res.alerts_created} alerts generated, Case ${res.case_number} initialized.`)
      load()
    } finally {
      setBusy(false)
    }
  }

  const handleRunDetection = async () => {
    setBusy(true)
    try {
      const res = await api.runDetection()
      setActionMsg(`Detection engine sweep completed. New alerts generated: ${res.alerts_created}.`)
      load()
    } finally {
      setBusy(false)
    }
  }

  if (!status) return <div className="p-8 text-slate-400">Loading system settings...</div>

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white">System Settings &amp; Replay Controls</h1>
        <p className="text-sm text-slate-400">Platform configuration, defensive safety policy, showcase replay controls, and ingestion audit history</p>
      </div>

      {actionMsg && <div className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/30 rounded-xl px-4 py-2.5">{actionMsg}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">Showcase Scenario &amp; Engine Controls</h2>
          <p className="text-xs text-slate-400">
            Reset the local database and replay the complete synthetic <strong>Operation Midnight Pivot</strong> telemetry dataset across Windows Sysmon, Linux auth.log, Suricata EVE, Zeek JSON, and STIX 2.1 threat intelligence.
          </p>
          <div className="flex flex-wrap gap-3">
            <button onClick={handleResetDemo} disabled={busy} className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs">
              <RefreshCw className={`w-4 h-4 ${busy ? 'animate-spin' : ''}`} /> Reset &amp; Replay Showcase Scenario
            </button>
            <button onClick={handleRunDetection} disabled={busy} className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white font-semibold text-xs">
              <Play className="w-4 h-4" /> Re-Run Detection Rules
            </button>
          </div>
          <div className="text-xs font-mono text-slate-400 pt-2 border-t border-slate-800 space-y-1">
            <div>Platform Version: <span className="text-white">{status.app_name} v{status.version}</span></div>
            <div>Database Backend: <span className="text-sky-300 uppercase">{status.database_backend}</span> (SQLAlchemy ORM; PostgreSQL-ready)</div>
          </div>
        </div>

        <div className="bg-[#0f172a] border border-emerald-500/30 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-emerald-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4" /> Defensive Security &amp; Ethics Policy
          </h2>
          <ul className="text-xs text-slate-300 space-y-2 list-disc list-inside">
            <li><strong>Defensive Only:</strong> No public IP scanning, no malware execution, no offensive exploitation.</li>
            <li><strong>Safe Telemetry:</strong> Showcase uses RFC 5737 TEST-NET IPs &amp; RFC 2606 <code>.example</code> domains.</li>
            <li><strong>Human-in-the-Loop Containment:</strong> Automated destructive remediation is disabled; all containment actions require analyst approval.</li>
            <li><strong>Zero Paid API Lock-In:</strong> Runs 100% locally on CPU with SQLite, local STIX 2.1 bundles, and open-source ML.</li>
          </ul>
        </div>
      </div>

      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-white mb-3">Telemetry Ingestion Audit Log</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Source Name</th>
                <th className="py-2 pr-3">Parser</th>
                <th className="py-2 pr-3">Parsed / Inserted / Dedup</th>
                <th className="py-2 pr-3">Malformed</th>
                <th className="py-2">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {status.ingestion_runs.map((r: any) => (
                <tr key={r.id}>
                  <td className="py-2 pr-3 text-slate-400">{r.created_at.slice(0, 19).replace('T', ' ')}</td>
                  <td className="py-2 pr-3 text-slate-200">{r.source_name}</td>
                  <td className="py-2 pr-3 text-sky-300">{r.source_type}</td>
                  <td className="py-2 pr-3 text-slate-300">{r.events_parsed} / {r.events_inserted} / {r.events_deduplicated}</td>
                  <td className="py-2 pr-3 text-amber-300">{r.events_malformed}</td>
                  <td className="py-2 text-emerald-300">{r.duration_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
