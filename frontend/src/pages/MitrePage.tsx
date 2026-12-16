import React, { useEffect, useState } from 'react'
import { Download, ExternalLink } from 'lucide-react'
import { api } from '../api/client'

export const MitrePage: React.FC = () => {
  const [data, setData] = useState<any>(null)
  const [selectedTech, setSelectedTech] = useState<any>(null)

  useEffect(() => {
    api.getMitreCoverage().then(setData)
  }, [])

  const handleExportNavigator = async () => {
    const layer = await api.getMitreNavigatorLayer()
    const blob = new Blob([JSON.stringify(layer, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'sentinelx-mitre-attack-navigator-layer.json'
    a.click()
    URL.revokeObjectURL(url)
  }

  if (!data) return <div className="p-8 text-slate-400">Loading MITRE ATT&amp;CK Enterprise matrix...</div>

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">MITRE ATT&amp;CK Coverage Matrix</h1>
          <p className="text-sm text-slate-400">
            Enterprise ATT&amp;CK v{data.attack_version} | {data.summary.covered_by_rules}/{data.summary.tracked_techniques} tracked techniques covered ({data.summary.coverage_pct}%) | {data.summary.detected_in_telemetry} actively detected
          </p>
        </div>
        <button
          onClick={handleExportNavigator}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-indigo-500 hover:bg-indigo-400 text-white font-semibold text-xs"
        >
          <Download className="w-4 h-4" /> Export ATT&amp;CK Navigator JSON (v4.5)
        </button>
      </div>

      <div className="flex items-center gap-5 text-xs text-slate-300">
        <span className="flex items-center gap-2"><span className="w-3 h-3 rounded bg-red-500/80" /> Active Alert Detected</span>
        <span className="flex items-center gap-2"><span className="w-3 h-3 rounded bg-sky-500/70" /> Covered by Sigma Rule</span>
        <span className="flex items-center gap-2"><span className="w-3 h-3 rounded bg-slate-800 border border-slate-700" /> Tracked (No Rule Yet)</span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
        {data.matrix.map((tactic: any) => (
          <div key={tactic.tactic_id} className="bg-[#0f172a] border border-slate-800 rounded-xl p-3 space-y-2">
            <div className="border-b border-slate-800 pb-2">
              <div className="text-[10px] font-mono text-slate-500">{tactic.tactic_id}</div>
              <div className="text-xs font-bold text-white">{tactic.name}</div>
            </div>
            <div className="space-y-1.5">
              {tactic.techniques.map((tech: any) => {
                const bg =
                  tech.status === 'detected'
                    ? 'bg-red-500/20 border-red-500/50 text-red-200'
                    : tech.status === 'covered'
                    ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                    : 'bg-[#070b14] border-slate-800 text-slate-400'
                return (
                  <button
                    key={`${tactic.shortname}-${tech.technique_id}`}
                    onClick={() => setSelectedTech(tech)}
                    className={`w-full text-left p-2 rounded-lg border text-xs transition hover:brightness-125 ${bg}`}
                  >
                    <div className="flex items-center justify-between font-mono text-[10px]">
                      <span>{tech.technique_id}</span>
                      <span>R:{tech.rule_count} A:{tech.alert_count}</span>
                    </div>
                    <div className="font-medium mt-0.5 leading-snug">{tech.name}</div>
                  </button>
                )
              })}
            </div>
          </div>
        ))}
      </div>

      {selectedTech && (
        <div className="bg-[#0f172a] border border-indigo-500/40 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <span className="font-mono text-xs text-indigo-300">{selectedTech.technique_id}</span>
              <h3 className="text-base font-bold text-white">{selectedTech.name}</h3>
            </div>
            <a
              href={selectedTech.url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-xs text-sky-400 hover:underline"
            >
              MITRE ATT&amp;CK Reference <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <div className="font-semibold text-slate-300 mb-1">Mapped Detection Rules ({selectedTech.rules.length})</div>
              {selectedTech.rules.length ? selectedTech.rules.map((r: any) => (
                <div key={r.rule_id} className="bg-[#070b14] rounded p-2 mb-1 font-mono text-slate-300">{r.rule_id}: {r.title}</div>
              )) : <div className="text-slate-500">No rules mapped yet.</div>}
            </div>
            <div>
              <div className="font-semibold text-slate-300 mb-1">Active Incident Alerts ({selectedTech.alerts.length})</div>
              {selectedTech.alerts.length ? selectedTech.alerts.map((a: any) => (
                <div key={a.alert_id} className="bg-red-500/10 border border-red-500/30 rounded p-2 mb-1 text-red-200">#{a.alert_id} [{a.severity.toUpperCase()}] {a.rule_title}</div>
              )) : <div className="text-slate-500">No active alerts for this technique.</div>}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
