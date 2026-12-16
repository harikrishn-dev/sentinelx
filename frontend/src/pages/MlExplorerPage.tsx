import React, { useEffect, useState } from 'react'
import { BrainCircuit, RefreshCw } from 'lucide-react'
import { api } from '../api/client'

export const MlExplorerPage: React.FC = () => {
  const [data, setData] = useState<any>(null)
  const [onlyAnomalous, setOnlyAnomalous] = useState(true)
  const [contamination, setContamination] = useState(0.05)
  const [running, setRunning] = useState(false)

  const load = () => {
    api.getMlAnomalies(onlyAnomalous).then(setData)
  }

  useEffect(() => {
    load()
  }, [onlyAnomalous])

  const handleRerun = async () => {
    setRunning(true)
    try {
      await api.runMl(contamination, 15)
      load()
    } finally {
      setRunning(false)
    }
  }

  if (!data) return <div className="p-8 text-slate-400">Loading ML Behavioral Anomaly Explorer...</div>

  const comp = data.comparison || {}

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">ML Behavioral Anomaly Explorer</h1>
          <p className="text-sm text-slate-400">
            Unsupervised Isolation Forest + Robust Z-Score (Median/MAD) over 15-minute telemetry windows ({data.anomalies_flagged} anomalies / {data.total_windows} windows)
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="text-xs text-slate-300 flex items-center gap-2">
            Contamination:
            <select
              value={contamination}
              onChange={(e) => setContamination(Number(e.target.value))}
              className="bg-[#0f172a] border border-slate-700 rounded-lg px-2 py-1 text-xs text-white"
            >
              <option value={0.05}>0.05 (Balanced SOC)</option>
              <option value={0.1}>0.10 (Sensitive)</option>
              <option value={0.15}>0.15 (High Recall)</option>
            </select>
          </label>
          <button
            onClick={handleRerun}
            disabled={running}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-purple-500 hover:bg-purple-400 text-white font-semibold text-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${running ? 'animate-spin' : ''}`} /> Retrain &amp; Score
          </button>
        </div>
      </div>

      {comp.labelled_windows > 0 && (
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <BrainCircuit className="w-4 h-4 text-purple-400" /> ML Anomaly Detection vs Rule-Based Detection (Window-Level Evaluation)
            </h2>
            <span className="text-xs font-mono text-purple-300">
              ML-Only True Positives: {comp.true_positive_overlap.detected_by_ml_only} | Overlap: {comp.true_positive_overlap.detected_by_both}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Detection Approach</th>
                  <th className="py-2 pr-3">TP / FP / TN / FN</th>
                  <th className="py-2 pr-3">Precision</th>
                  <th className="py-2 pr-3">Recall</th>
                  <th className="py-2 pr-3">F1-Score</th>
                  <th className="py-2">False Positive Rate</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {[
                  ['Rule-Based Sigma Engine', comp.rule_based_engine],
                  ['ML (Isolation Forest + Robust Z)', comp.ml_anomaly_detector],
                  ['Hybrid Union (Rules ∪ ML)', comp.hybrid_union],
                ].map(([label, m]: any) => (
                  <tr key={label}>
                    <td className="py-2.5 pr-3 font-sans font-medium text-slate-200">{label}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{m.tp} / {m.fp} / {m.tn} / {m.fn}</td>
                    <td className="py-2.5 pr-3 text-emerald-300">{(m.precision * 100).toFixed(1)}%</td>
                    <td className="py-2.5 pr-3 text-sky-300">{(m.recall * 100).toFixed(1)}%</td>
                    <td className="py-2.5 pr-3 text-indigo-300">{(m.f1_score * 100).toFixed(1)}%</td>
                    <td className="py-2.5 text-amber-300">{(m.false_positive_rate * 100).toFixed(2)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-[11px] text-slate-400 italic">{comp.limitation_note}</p>
        </div>
      )}

      <div className="flex items-center gap-2">
        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input type="checkbox" checked={onlyAnomalous} onChange={(e) => setOnlyAnomalous(e.target.checked)} />
          Show Flagged Anomalies Only
        </label>
      </div>

      <div className="space-y-3">
        {data.items.slice(0, 20).map((rec: any) => (
          <div key={rec.id} className={`bg-[#0f172a] border rounded-xl p-4 space-y-3 ${rec.is_anomalous ? 'border-purple-500/40' : 'border-slate-800'}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="font-mono text-sm font-bold text-white">{rec.entity_key}</span>
                <span className="font-mono text-xs text-slate-400">{rec.window_start.slice(0, 19).replace('T', ' ')} UTC</span>
                {rec.is_anomalous && <span className="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/40 text-[10px] font-bold">ANOMALOUS</span>}
                {rec.is_anomalous && !rec.matched_by_rules && (
                  <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10px] font-bold">ML-ONLY CATCH</span>
                )}
              </div>
              <div className="flex items-center gap-4 text-xs font-mono">
                <span className="text-purple-300">Combined: {rec.combined_anomaly_score}</span>
                <span className="text-sky-300">IF Score: {rec.isolation_forest_score}</span>
                <span className="text-amber-300">Robust Z: {rec.robust_z_score}</span>
              </div>
            </div>

            {rec.feature_contributions?.length > 0 && (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2 pt-2 border-t border-slate-800/80">
                {rec.feature_contributions.map((fc: any) => (
                  <div key={fc.feature} className="bg-[#070b14] border border-slate-800 rounded-lg p-2.5 text-xs">
                    <div className="flex justify-between font-mono text-[11px]">
                      <span className="text-slate-200">{fc.feature}</span>
                      <span className="text-purple-300">{fc.contribution_pct}%</span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      Observed: <strong className="text-white">{fc.value}</strong> vs Median: {fc.baseline_median} (z={fc.robust_z})
                    </div>
                    <div className="w-full h-1 bg-slate-800 rounded-full mt-1.5 overflow-hidden">
                      <div className="h-full bg-purple-400" style={{ width: `${Math.min(100, fc.contribution_pct)}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
