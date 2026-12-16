import React, { useEffect, useState } from 'react'
import { Download, MessageSquarePlus, ShieldAlert } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge'

const STATUSES = ['New', 'Investigating', 'Escalated', 'Resolved', 'False Positive']

export const InvestigationsPage: React.FC = () => {
  const [cases, setCases] = useState<any[]>([])
  const [selected, setSelected] = useState<any>(null)
  const [noteText, setNoteText] = useState('')
  const [noteAuthor] = useState('Harikrishnaa S (SOC Analyst)')
  const [reportMd, setReportMd] = useState<string | null>(null)

  const load = async (keepId?: number) => {
    const res = await api.getCases()
    setCases(res.items)
    if (res.items.length) {
      const target = keepId ? res.items.find((c: any) => c.id === keepId) : res.items[0]
      setSelected(target || res.items[0])
    }
  }

  useEffect(() => {
    load()
  }, [])

  const handleUpdate = async (patch: any) => {
    if (!selected) return
    const updated = await api.updateCase(selected.id, patch)
    setSelected(updated)
    load(updated.id)
  }

  const handleAddNote = async () => {
    if (!selected || !noteText.trim()) return
    const updated = await api.addCaseNote(selected.id, noteAuthor, noteText)
    setSelected(updated)
    setNoteText('')
    load(updated.id)
  }

  const handleExportReport = async () => {
    if (!selected) return
    const rep = await api.getCaseReport(selected.id)
    setReportMd(rep.markdown)
    const blob = new Blob([rep.markdown], { type: 'text/markdown' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${selected.case_number}-incident-report.md`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white">Incident Investigation &amp; Case Management</h1>
        <p className="text-sm text-slate-400">End-to-end SOC triage workflow: case assignment, status lifecycle, evidence correlation, analyst notes, and report export</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="space-y-3">
          {cases.map((c) => (
            <button
              key={c.id}
              onClick={() => { setSelected(c); setReportMd(null) }}
              className={`w-full text-left p-4 rounded-xl border transition ${selected?.id === c.id ? 'bg-sky-500/10 border-sky-500/50' : 'bg-[#0f172a] border-slate-800 hover:border-slate-700'}`}
            >
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <span className="font-mono text-xs text-sky-300 font-semibold">{c.case_number}</span>
                <SeverityBadge level={c.severity} />
              </div>
              <div className="text-sm font-semibold text-white leading-snug">{c.title}</div>
              <div className="flex items-center justify-between mt-3 text-xs">
                <StatusBadge status={c.status} />
                <span className="text-slate-400">{c.alert_count} alerts | {c.notes.length} notes</span>
              </div>
            </button>
          ))}
        </div>

        {selected && (
          <div className="lg:col-span-2 bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  <span className="font-mono text-xs text-sky-400 font-bold">{selected.case_number}</span>
                  <SeverityBadge level={selected.severity} />
                  <StatusBadge status={selected.status} />
                </div>
                <h2 className="text-lg font-bold text-white">{selected.title}</h2>
                <p className="text-xs text-slate-300 mt-1">{selected.description}</p>
              </div>
              <button
                onClick={handleExportReport}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs shrink-0"
              >
                <Download className="w-4 h-4" /> Export Incident Report (.md)
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="text-slate-400 block mb-1">Investigation Status</label>
                <select
                  value={selected.status}
                  onChange={(e) => handleUpdate({ status: e.target.value })}
                  className="w-full bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-slate-200"
                >
                  {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Assigned Analyst</label>
                <input
                  value={selected.assignee}
                  onChange={(e) => setSelected({ ...selected, assignee: e.target.value })}
                  onBlur={() => handleUpdate({ assignee: selected.assignee })}
                  className="w-full bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-slate-200"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="bg-[#070b14] border border-slate-800 rounded-lg p-3">
                <div className="font-semibold text-slate-300 mb-2">MITRE ATT&amp;CK Techniques</div>
                <div className="flex flex-wrap gap-1.5">
                  {(selected.mitre_techniques || []).map((t: string) => (
                    <span key={t} className="px-2 py-0.5 rounded bg-indigo-500/20 border border-indigo-500/30 text-indigo-300 font-mono">{t}</span>
                  ))}
                </div>
              </div>
              <div className="bg-[#070b14] border border-slate-800 rounded-lg p-3">
                <div className="font-semibold text-slate-300 mb-2">Correlated Entities</div>
                <div className="space-y-1 font-mono text-[11px] text-slate-300">
                  {Object.entries(selected.related_entities || {}).map(([k, vals]: any) => (
                    <div key={k}><span className="text-slate-500">{k}:</span> {vals.join(', ')}</div>
                  ))}
                </div>
              </div>
            </div>

            <div className="bg-amber-500/5 border border-amber-500/30 rounded-lg p-3 space-y-2 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-amber-300">
                <ShieldAlert className="w-4 h-4" /> Recommended Containment Actions (Human Approval Required — Simulation Only)
              </div>
              {(selected.recommended_actions || []).map((act: any, idx: number) => (
                <div key={idx} className="flex items-center justify-between bg-[#070b14] rounded px-3 py-2">
                  <span className="text-slate-200">{act.action}</span>
                  <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 font-mono text-[10px]">PENDING APPROVAL</span>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-300">Linked Evidence Alerts ({selected.alerts.length})</div>
              <div className="space-y-1.5 max-h-48 overflow-y-auto">
                {selected.alerts.map((a: any) => (
                  <div key={a.id} className="bg-[#070b14] border border-slate-800 rounded-lg p-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-200">{a.rule_title}</span>
                      <SeverityBadge level={a.severity} />
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">{a.explanation}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-3 border-t border-slate-800 pt-4">
              <div className="text-xs font-semibold text-slate-300">Analyst Investigation Notes</div>
              <div className="space-y-2">
                {selected.notes.map((n: any) => (
                  <div key={n.id} className="bg-[#070b14] border border-slate-800 rounded-lg p-3 text-xs">
                    <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                      <span className="font-semibold text-sky-300">{n.author}</span>
                      <span className="font-mono">{n.created_at.slice(0, 19).replace('T', ' ')}</span>
                    </div>
                    <p className="text-slate-200">{n.content}</p>
                  </div>
                ))}
              </div>
              <div className="flex gap-2">
                <input
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  placeholder="Add triage observation, evidence link, or containment decision..."
                  className="flex-1 bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
                />
                <button onClick={handleAddNote} className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs">
                  <MessageSquarePlus className="w-4 h-4" /> Add Note
                </button>
              </div>
            </div>

            {reportMd && (
              <div className="border-t border-slate-800 pt-4">
                <div className="text-xs font-semibold text-emerald-300 mb-2">Generated Incident Report Preview (Downloaded)</div>
                <pre className="bg-[#070b14] border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-slate-300 max-h-60 overflow-auto whitespace-pre-wrap">
                  {reportMd}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
