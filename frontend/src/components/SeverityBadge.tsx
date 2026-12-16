import React from 'react'

const SEV_STYLES: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-slate-700/60 text-slate-300 border-slate-600/60',
}

const STATUS_STYLES: Record<string, string> = {
  New: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  Investigating: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  Escalated: 'bg-red-500/20 text-red-300 border-red-500/40',
  Resolved: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  'False Positive': 'bg-slate-600/40 text-slate-300 border-slate-500/50',
}

export const SeverityBadge: React.FC<{ level: string }> = ({ level }) => {
  const key = (level || 'info').toLowerCase()
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-semibold uppercase tracking-wider rounded border ${SEV_STYLES[key] || SEV_STYLES.info}`}>
      {key}
    </span>
  )
}

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <span className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border ${STATUS_STYLES[status] || STATUS_STYLES.New}`}>
    {status}
  </span>
)
