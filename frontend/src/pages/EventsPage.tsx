import React, { useEffect, useState } from 'react'
import { Search, Upload, ShieldCheck } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge } from '../components/SeverityBadge'

export const EventsPage: React.FC = () => {
  const [events, setEvents] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [sourceType, setSourceType] = useState('')
  const [search, setSearch] = useState('')
  const [onlyEnriched, setOnlyEnriched] = useState(false)
  const [selected, setSelected] = useState<any>(null)
  const [showIngest, setShowIngest] = useState(false)
  const [ingestSource, setIngestSource] = useState('auto')
  const [ingestText, setIngestText] = useState('')
  const [ingestResult, setIngestResult] = useState<any>(null)

  const load = () => {
    api.getEvents({ source_type: sourceType, search, only_enriched: onlyEnriched, limit: 150 }).then((r) => {
      setEvents(r.items)
      setTotal(r.total)
    })
  }

  useEffect(() => {
    load()
  }, [sourceType, onlyEnriched])

  const handleIngest = async () => {
    if (!ingestText.trim()) return
    const res = await api.ingestTelemetry({
      source_type: ingestSource,
      payload: ingestText,
      source_name: 'analyst_console_replay',
      is_simulated: true,
      run_detection: true,
    })
    setIngestResult(res)
    load()
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Live / Replay Event Explorer</h1>
          <p className="text-sm text-slate-400">
            Normalized Common Event Model (CEM) across Windows Sysmon, Linux auth.log, Suricata EVE &amp; Zeek JSON ({total} matching events)
          </p>
        </div>
        <button
          onClick={() => setShowIngest(!showIngest)}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs"
        >
          <Upload className="w-4 h-4" /> Ingest / Replay Telemetry
        </button>
      </div>

      {showIngest && (
        <div className="bg-[#0f172a] border border-sky-500/30 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Ingest Raw Security Logs (Sysmon XML/JSON, Linux auth.log, Suricata EVE, Zeek JSON)</h2>
            <select
              value={ingestSource}
              onChange={(e) => setIngestSource(e.target.value)}
              className="bg-[#070b14] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200"
            >
              <option value="auto">Auto-Detect Format</option>
              <option value="sysmon">Windows Sysmon</option>
              <option value="linux_auth">Linux auth.log</option>
              <option value="suricata">Suricata EVE JSON</option>
              <option value="zeek">Zeek JSON</option>
            </select>
          </div>
          <textarea
            rows={4}
            value={ingestText}
            onChange={(e) => setIngestText(e.target.value)}
            placeholder="Paste raw syslog lines, Sysmon XML/JSON, Suricata EVE JSON, or Zeek JSON lines..."
            className="w-full bg-[#070b14] border border-slate-700 rounded-lg p-3 font-mono text-xs text-slate-200"
          />
          <div className="flex items-center justify-between">
            <button onClick={handleIngest} className="px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs">
              Parse, Enrich &amp; Run Detection
            </button>
            {ingestResult && (
              <span className="text-xs font-mono text-emerald-300">
                Parsed: {ingestResult.events_parsed} | Inserted: {ingestResult.events_inserted} | Malformed: {ingestResult.events_malformed} | New Alerts: {ingestResult.alerts_generated}
              </span>
            )}
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3 bg-[#0f172a] border border-slate-800 rounded-xl p-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && load()}
            placeholder="Search host, user, IP, domain, process, command line..."
            className="w-full bg-[#070b14] border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200"
          />
        </div>
        <select
          value={sourceType}
          onChange={(e) => setSourceType(e.target.value)}
          className="bg-[#070b14] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Sources</option>
          <option value="sysmon">Windows Sysmon</option>
          <option value="linux_auth">Linux Auth</option>
          <option value="suricata">Suricata EVE</option>
          <option value="zeek">Zeek JSON</option>
        </select>
        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input type="checkbox" checked={onlyEnriched} onChange={(e) => setOnlyEnriched(e.target.checked)} />
          TI Enriched Only
        </label>
        <button onClick={load} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white">
          Apply
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className={`${selected ? 'lg:col-span-2' : 'lg:col-span-3'} bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden`}>
          <div className="overflow-x-auto max-h-[600px]">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0b1222] text-slate-400 sticky top-0 border-b border-slate-800">
                <tr>
                  <th className="p-3">Timestamp</th>
                  <th className="p-3">Source</th>
                  <th className="p-3">Action</th>
                  <th className="p-3">Host / User</th>
                  <th className="p-3">Network / Process</th>
                  <th className="p-3">TI</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {events.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelected(ev)}
                    className={`cursor-pointer hover:bg-slate-800/50 ${selected?.id === ev.id ? 'bg-sky-500/10' : ''}`}
                  >
                    <td className="p-3 font-mono text-slate-400 whitespace-nowrap">{ev.timestamp.slice(0, 19).replace('T', ' ')}</td>
                    <td className="p-3 font-mono text-sky-300">{ev.source_type}</td>
                    <td className="p-3">
                      <span className="text-slate-200 font-medium">{ev.event_action}</span>
                      <div className="mt-0.5"><SeverityBadge level={ev.severity} /></div>
                    </td>
                    <td className="p-3 font-mono text-slate-300">
                      <div>{ev.host_name || '—'}</div>
                      <div className="text-slate-500">{ev.user_name || ''}</div>
                    </td>
                    <td className="p-3 font-mono text-slate-300 max-w-xs truncate">
                      {ev.process_name ? `${ev.process_name} ${ev.command_line || ''}` : `${ev.src_ip || ''} → ${ev.dst_ip || ev.domain || ''}${ev.dst_port ? `:${ev.dst_port}` : ''}`}
                    </td>
                    <td className="p-3">
                      {ev.enrichment_matches?.length > 0 ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 text-[10px] font-semibold">
                          <ShieldCheck className="w-3 h-3" /> {ev.enrichment_matches.length} Hit
                        </span>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {selected && (
          <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 space-y-4 max-h-[600px] overflow-y-auto">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Event #{selected.id} Inspector</h3>
              <button onClick={() => setSelected(null)} className="text-xs text-slate-400 hover:text-white">Close</button>
            </div>
            {selected.enrichment_matches?.length > 0 && (
              <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-3 space-y-2">
                <div className="text-xs font-semibold text-red-300">Threat Intelligence Enrichment Matches</div>
                {selected.enrichment_matches.map((m: any, idx: number) => (
                  <div key={idx} className="text-xs text-slate-300 space-y-1">
                    <div className="font-mono text-white">{m.value} ({m.indicator_type}) — {m.source_name}</div>
                    <div className="text-[11px] text-amber-300">Confidence: {m.confidence}% (Effective: {m.effective_confidence}%, {m.freshness})</div>
                    <div className="text-[11px] text-slate-400 italic">{m.uncertainty_note}</div>
                  </div>
                ))}
              </div>
            )}
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-1">Preserved Raw Telemetry</div>
              <pre className="bg-[#070b14] border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-slate-300 overflow-x-auto">
                {JSON.stringify(selected.raw_event, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
