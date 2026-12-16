import React, { useEffect, useState } from 'react'
import { api } from '../api/client'
import { CytoscapeGraph } from '../components/CytoscapeGraph'
import { SeverityBadge } from '../components/SeverityBadge'

const LEGEND = [
  { type: 'ip', label: 'IP Address', color: '#38bdf8' },
  { type: 'host', label: 'Host', color: '#818cf8' },
  { type: 'user', label: 'User', color: '#34d399' },
  { type: 'process', label: 'Process', color: '#fbbf24' },
  { type: 'domain', label: 'Domain', color: '#c084fc' },
  { type: 'file_hash', label: 'File Hash', color: '#fb7185' },
  { type: 'alert', label: 'Alert', color: '#f87171' },
  { type: 'case', label: 'Case', color: '#f472b6' },
]

export const GraphPage: React.FC = () => {
  const [graph, setGraph] = useState<any>(null)
  const [onlyAlertLinked, setOnlyAlertLinked] = useState(true)
  const [layout, setLayout] = useState('cose')
  const [selectedNode, setSelectedNode] = useState<any>(null)
  const [selectedEdge, setSelectedEdge] = useState<any>(null)
  const [evidence, setEvidence] = useState<any[]>([])

  useEffect(() => {
    api.getGraph(onlyAlertLinked).then(setGraph)
  }, [onlyAlertLinked])

  const handleSelectNode = async (nodeData: any) => {
    setSelectedEdge(null)
    setSelectedNode(nodeData)
    if (nodeData.event_ids?.length) {
      const res = await api.getNodeEvidence(nodeData.event_ids)
      setEvidence(res.events)
    } else {
      setEvidence([])
    }
  }

  const handleSelectEdge = async (edgeData: any) => {
    setSelectedNode(null)
    setSelectedEdge(edgeData)
    if (edgeData.event_ids?.length) {
      const res = await api.getNodeEvidence(edgeData.event_ids)
      setEvidence(res.events)
    } else {
      setEvidence([])
    }
  }

  if (!graph) return <div className="p-8 text-slate-400">Building NetworkX Attack Correlation Graph...</div>

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Attack Correlation Graph</h1>
          <p className="text-sm text-slate-400">
            Explainable entity-to-alert relationship graph ({graph.stats.total_nodes} nodes, {graph.stats.total_edges} telemetry-backed edges, {graph.stats.cluster_count} cluster(s))
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-slate-300">
            <input type="checkbox" checked={onlyAlertLinked} onChange={(e) => setOnlyAlertLinked(e.target.checked)} />
            Alert-Linked Entities Only
          </label>
          <select value={layout} onChange={(e) => setLayout(e.target.value)} className="bg-[#0f172a] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200">
            <option value="cose">Force-Directed (CoSE)</option>
            <option value="breadthfirst">Attack Chain (Breadthfirst)</option>
            <option value="circle">Circular</option>
          </select>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-4 bg-[#0f172a] border border-slate-800 rounded-xl px-4 py-2.5 text-xs">
        {LEGEND.map((item) => (
          <span key={item.type} className="inline-flex items-center gap-1.5 text-slate-300">
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }} />
            {item.label} ({graph.stats.node_type_counts[item.type] || 0})
          </span>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2">
          <CytoscapeGraph
            nodes={graph.nodes}
            edges={graph.edges}
            layoutName={layout}
            onSelectNode={handleSelectNode}
            onSelectEdge={handleSelectEdge}
          />
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 space-y-4 h-[540px] overflow-y-auto">
          <h2 className="text-sm font-semibold text-white border-b border-slate-800 pb-2">
            Node / Edge Evidence Inspector
          </h2>
          {!selectedNode && !selectedEdge && (
            <div className="text-xs text-slate-400 space-y-3">
              <p>Click any node or edge in the correlation graph to inspect its verified telemetry evidence and relationship explanation.</p>
              <div className="space-y-2 pt-2">
                <div className="font-semibold text-slate-300">Detected Activity Clusters</div>
                {graph.clusters.map((c: any) => (
                  <div key={c.cluster_id} className="bg-[#070b14] border border-slate-800 rounded-lg p-2.5">
                    <div className="font-semibold text-sky-300">Cluster #{c.cluster_id}</div>
                    <div className="text-[11px] text-slate-400">{c.node_count} nodes | {c.alert_count} alerts | {c.event_count} events</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {selectedNode && (
            <div className="space-y-3 text-xs">
              <div className="bg-[#070b14] border border-slate-800 rounded-lg p-3 space-y-1">
                <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300 font-mono text-[10px] uppercase">{selectedNode.node_type}</span>
                <div className="text-sm font-mono font-semibold text-white break-all mt-1">{selectedNode.full_value}</div>
                <div className="text-slate-400">Degree: {selectedNode.degree} | Events: {selectedNode.event_count} | Alerts: {selectedNode.alert_count}</div>
                {selectedNode.meta?.explanation && (
                  <p className="text-slate-300 pt-1">{selectedNode.meta.explanation}</p>
                )}
              </div>
            </div>
          )}

          {selectedEdge && (
            <div className="bg-[#070b14] border border-sky-500/30 rounded-lg p-3 space-y-1 text-xs">
              <div className="font-semibold text-sky-300">Relationship: {selectedEdge.relation}</div>
              <div className="font-mono text-slate-300">{selectedEdge.source} → {selectedEdge.target}</div>
              <div className="text-slate-300 pt-1">{selectedEdge.explanation}</div>
              <div className="text-[11px] text-slate-500">Observed {selectedEdge.count} time(s)</div>
            </div>
          )}

          {evidence.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-300">Associated Telemetry Events ({evidence.length})</div>
              {evidence.slice(0, 12).map((ev) => (
                <div key={ev.id} className="bg-[#070b14] border border-slate-800 rounded-lg p-2.5 text-[11px] space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-sky-300">{ev.source_type}:{ev.event_action}</span>
                    <SeverityBadge level={ev.severity} />
                  </div>
                  <div className="font-mono text-slate-400">{ev.timestamp.slice(0, 19).replace('T', ' ')}</div>
                  <div className="font-mono text-slate-300 break-all">
                    {ev.command_line || `${ev.src_ip || ''} → ${ev.dst_ip || ev.domain || ''}`}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
        <h2 className="text-sm font-semibold text-white mb-3">Correlated Chronological Timeline</h2>
        <div className="space-y-1.5 max-h-60 overflow-y-auto">
          {graph.timeline.slice(0, 40).map((item: any, idx: number) => (
            <div key={idx} className={`flex items-center gap-3 px-3 py-1.5 rounded-lg text-xs ${item.type === 'alert' ? 'bg-red-500/10 border border-red-500/20' : 'bg-[#070b14]'}`}>
              <span className="font-mono text-slate-500 shrink-0">{item.timestamp.slice(0, 19).replace('T', ' ')}</span>
              <SeverityBadge level={item.severity} />
              <span className="font-mono text-slate-200 truncate">{item.summary}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
