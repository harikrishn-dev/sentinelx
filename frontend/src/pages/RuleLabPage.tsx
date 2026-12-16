import React, { useEffect, useState } from 'react'
import { CheckCircle2, Play, XCircle } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge } from '../components/SeverityBadge'

export const RuleLabPage: React.FC = () => {
  const [data, setData] = useState<any>(null)
  const [bench, setBench] = useState<any>(null)
  const [selected, setSelected] = useState<any>(null)
  const [yamlText, setYamlText] = useState('')
  const [sampleJson, setSampleJson] = useState(
    JSON.stringify(
      [
        {
          source_type: 'sysmon',
          event_category: 'process',
          process_name: 'powershell.exe',
          command_line: 'powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA',
        },
        {
          source_type: 'sysmon',
          event_category: 'process',
          process_name: 'powershell.exe',
          command_line: 'powershell.exe -Command Get-Date',
        },
      ],
      null,
      2
    )
  )
  const [testResult, setTestResult] = useState<any>(null)

  useEffect(() => {
    api.getRules().then((r) => {
      setData(r)
      if (r.items.length) {
        setSelected(r.items[0])
        setYamlText(r.items[0].raw_yaml)
      }
    })
    api.getRulesBenchmark().then(setBench)
  }, [])

  const handleRunTest = async () => {
    try {
      const events = JSON.parse(sampleJson)
      const res = await api.testRule(yamlText, Array.isArray(events) ? events : [events])
      setTestResult(res)
    } catch (e: any) {
      setTestResult({ error: e.message })
    }
  }

  if (!data) return <div className="p-8 text-slate-400">Loading Detection Rule Laboratory...</div>

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Detection Rule Laboratory</h1>
          <p className="text-sm text-slate-400">
            Sigma-compatible YAML rules ({data.total} rules | Unit Test Pass Rate: {Math.round(data.unit_test_summary.pass_rate * 100)}% | pySigma installed: {String(data.sigma_capabilities.pysigma_installed)})
          </p>
        </div>
        {bench && (
          <div className="flex items-center gap-3 text-xs font-mono bg-[#0f172a] border border-slate-800 rounded-xl px-4 py-2">
            <span className="text-emerald-300">Precision: {bench.replay_benchmark.precision}</span>
            <span className="text-sky-300">Recall: {bench.replay_benchmark.recall}</span>
            <span className="text-indigo-300">F1: {bench.replay_benchmark.f1_score}</span>
            <span className="text-amber-300">FPR: {bench.replay_benchmark.false_positive_rate}</span>
            <span className="text-slate-400">Latency: {bench.replay_benchmark.replay_latency_ms}ms</span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="space-y-2 max-h-[680px] overflow-y-auto pr-1">
          {data.items.map((r: any) => (
            <button
              key={r.id}
              onClick={() => { setSelected(r); setYamlText(r.raw_yaml); setTestResult(null) }}
              className={`w-full text-left p-3 rounded-xl border transition ${selected?.id === r.id ? 'bg-sky-500/10 border-sky-500/50' : 'bg-[#0f172a] border-slate-800 hover:border-slate-700'}`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <SeverityBadge level={r.level} />
                <div className="flex items-center gap-1.5 text-[10px]">
                  {r.pysigma_valid && <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono">pySigma ✓</span>}
                  {r.test_summary?.passed ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <XCircle className="w-3.5 h-3.5 text-red-400" />
                  )}
                </div>
              </div>
              <div className="text-xs font-semibold text-white">{r.title}</div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">{r.id}</div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 space-y-4">
          <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Sigma-Compatible YAML Rule Definition</h2>
              {selected && <span className="text-xs font-mono text-slate-400">{selected.pysigma_notes}</span>}
            </div>
            <textarea
              rows={13}
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
              className="w-full bg-[#070b14] border border-slate-800 rounded-lg p-3 font-mono text-xs text-sky-200"
            />
          </div>

          <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Live Rule Test Bench (Sample Normalized Events JSON)</h2>
              <button onClick={handleRunTest} className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs">
                <Play className="w-3.5 h-3.5" /> Run Rule Test
              </button>
            </div>
            <textarea
              rows={7}
              value={sampleJson}
              onChange={(e) => setSampleJson(e.target.value)}
              className="w-full bg-[#070b14] border border-slate-800 rounded-lg p-3 font-mono text-xs text-slate-200"
            />
            {testResult && (
              <div className="bg-[#070b14] border border-slate-700 rounded-lg p-3 text-xs font-mono space-y-1">
                {testResult.error ? (
                  <div className="text-red-400">{testResult.error}</div>
                ) : (
                  <>
                    <div className="text-emerald-300">
                      Rule: {testResult.rule_id} | pySigma Valid: {String(testResult.pysigma_valid)} | Matches Triggered: {testResult.alerts_triggered}
                    </div>
                    {testResult.matches?.map((m: any) => (
                      <div key={m.index} className={m.matched ? 'text-amber-300' : 'text-slate-500'}>
                        Event #{m.index + 1}: {m.matched ? `MATCH (${m.reasons.join(', ')})` : 'No Match'}
                      </div>
                    ))}
                  </>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
