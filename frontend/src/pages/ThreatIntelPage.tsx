import React, { useEffect, useState } from 'react'
import { Plus, Upload, Info } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge } from '../components/SeverityBadge'

export const ThreatIntelPage: React.FC = () => {
  const [indicators, setIndicators] = useState<any[]>([])
  const [filterType, setFilterType] = useState('')
  const [showAdd, setShowAdd] = useState(false)
  const [showStix, setShowStix] = useState(false)
  const [newInd, setNewInd] = useState({ indicator_type: 'ip', value: '', threat_type: 'command-and-control', source_name: 'Local Analyst Feed', confidence: 75, severity: 'high', description: '' })
  const [stixJson, setStixJson] = useState('')
  const [msg, setMsg] = useState('')

  const load = () => {
    api.getIndicators(filterType || undefined).then((r) => setIndicators(r.items))
  }

  useEffect(() => {
    load()
  }, [filterType])

  const handleAdd = async () => {
    if (!newInd.value.trim()) return
    await api.createIndicator(newInd)
    setNewInd({ ...newInd, value: '', description: '' })
    setShowAdd(false)
    setMsg('Indicator saved and telemetry enrichment refreshed.')
    load()
  }

  const handleStixImport = async () => {
    try {
      const parsed = JSON.parse(stixJson)
      const res = await api.importStix(parsed)
      setMsg(`STIX 2.1 import complete: ${res.imported} imported, ${res.skipped_or_updated} updated (stix2 validated: ${res.stix_validated}).`)
      setShowStix(false)
      setStixJson('')
      load()
    } catch (e: any) {
      setMsg(`Invalid JSON: ${e.message}`)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Intelligence Enrichment</h1>
          <p className="text-sm text-slate-400">Local &amp; STIX 2.1 indicator matching with source attribution, confidence, and freshness decay</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => setShowAdd(!showAdd)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs">
            <Plus className="w-4 h-4" /> Add Indicator
          </button>
          <button onClick={() => setShowStix(!showStix)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-500 hover:bg-indigo-400 text-white font-semibold text-xs">
            <Upload className="w-4 h-4" /> Import STIX 2.1 Bundle
          </button>
        </div>
      </div>

      <div className="flex items-start gap-2.5 bg-amber-500/10 border border-amber-500/30 rounded-xl p-3 text-xs text-amber-200">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
        <span>
          <strong>Analyst Guidance:</strong> A threat-intelligence match does <em>not</em> automatically prove malicious compromise. Always review source attribution, confidence decay, and host/process evidence before taking containment action.
        </span>
      </div>

      {msg && <div className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/30 rounded-lg px-3 py-2">{msg}</div>}

      {showAdd && (
        <div className="bg-[#0f172a] border border-slate-700 rounded-xl p-4 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <select value={newInd.indicator_type} onChange={(e) => setNewInd({ ...newInd, indicator_type: e.target.value })} className="bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-slate-200">
            <option value="ip">IP Address</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="sha256">SHA-256 Hash</option>
            <option value="md5">MD5 Hash</option>
          </select>
          <input value={newInd.value} onChange={(e) => setNewInd({ ...newInd, value: e.target.value })} placeholder="Indicator value (e.g. 192.0.2.55)" className="bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-slate-200" />
          <input value={newInd.source_name} onChange={(e) => setNewInd({ ...newInd, source_name: e.target.value })} placeholder="Source attribution" className="bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-slate-200" />
          <input value={newInd.description} onChange={(e) => setNewInd({ ...newInd, description: e.target.value })} placeholder="Context / description" className="md:col-span-2 bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-slate-200" />
          <button onClick={handleAdd} className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold">Save &amp; Enrich</button>
        </div>
      )}

      {showStix && (
        <div className="bg-[#0f172a] border border-indigo-500/40 rounded-xl p-4 space-y-3 text-xs">
          <div className="font-semibold text-white">Paste STIX 2.1 JSON Bundle</div>
          <textarea rows={5} value={stixJson} onChange={(e) => setStixJson(e.target.value)} placeholder='{"type": "bundle", "id": "bundle--...", "objects": [...]}' className="w-full bg-[#070b14] border border-slate-700 rounded-lg p-3 font-mono text-slate-200" />
          <button onClick={handleStixImport} className="px-4 py-1.5 rounded-lg bg-indigo-500 hover:bg-indigo-400 text-white font-semibold">Import &amp; Validate STIX Bundle</button>
        </div>
      )}

      <div className="flex items-center gap-2">
        {['', 'ip', 'domain', 'url', 'sha256'].map((t) => (
          <button key={t} onClick={() => setFilterType(t)} className={`px-3 py-1 rounded-lg text-xs font-medium ${filterType === t ? 'bg-sky-500 text-slate-950' : 'bg-[#0f172a] border border-slate-800 text-slate-300'}`}>
            {t ? t.toUpperCase() : 'All Types'}
          </button>
        ))}
      </div>

      <div className="bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#0b1222] text-slate-400 border-b border-slate-800">
            <tr>
              <th className="p-3">Type</th>
              <th className="p-3">Indicator Value</th>
              <th className="p-3">Threat / Severity</th>
              <th className="p-3">Source Attribution</th>
              <th className="p-3">Confidence &amp; Freshness</th>
              <th className="p-3">ATT&amp;CK</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {indicators.map((ind) => (
              <tr key={ind.id} className="hover:bg-slate-800/30">
                <td className="p-3 font-mono uppercase text-sky-300">{ind.indicator_type}</td>
                <td className="p-3 font-mono text-slate-200 break-all max-w-xs">{ind.value}</td>
                <td className="p-3 space-y-1">
                  <SeverityBadge level={ind.severity} />
                  <div className="text-[11px] text-slate-400">{ind.threat_type}</div>
                </td>
                <td className="p-3 text-slate-300">
                  <div>{ind.source_name}</div>
                  <div className="text-[11px] text-slate-500 truncate max-w-xs">{ind.description}</div>
                </td>
                <td className="p-3 font-mono">
                  <div className="text-white">{ind.confidence}% (eff. {ind.effective_confidence}%)</div>
                  <div className="text-[11px] text-emerald-400 uppercase">{ind.freshness}</div>
                </td>
                <td className="p-3 font-mono text-indigo-300">{(ind.mitre_techniques || []).join(', ') || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
