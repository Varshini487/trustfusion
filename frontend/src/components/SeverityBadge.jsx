export function SeverityBadge({ severity, className = '' }) {
  const s = (severity || 'Low').toLowerCase()
  const styles = {
    critical: 'bg-red-500/20 text-red-300 border-red-500/50 shadow-[0_0_10px_rgba(239,68,68,0.25)]',
    malicious: 'bg-red-500/20 text-red-300 border-red-500/50 shadow-[0_0_10px_rgba(239,68,68,0.25)]',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/45',
    medium: 'bg-amber-500/20 text-amber-300 border-amber-500/45',
    suspicious: 'bg-amber-500/20 text-amber-300 border-amber-500/45',
    low: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/45',
    safe: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/45',
    trusted: 'bg-cyan-500/20 text-cyan-200 border-cyan-400/45',
    'highly trusted': 'bg-emerald-500/20 text-emerald-300 border-emerald-400/50',
    degraded: 'bg-amber-500/20 text-amber-300 border-amber-400/50',
    untrusted: 'bg-red-500/20 text-red-300 border-red-500/50',
  }
  const cls = styles[s] || 'bg-slate-700/40 text-slate-300 border-slate-600/50'
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-md border text-[10px] font-bold uppercase tracking-wider whitespace-nowrap ${cls} ${className}`}
    >
      {severity}
    </span>
  )
}

export function DataModeBanner({ mode = 'Demonstration Data', compact = false }) {
  return (
    <div
      className={`inline-flex items-center gap-1.5 rounded-full border border-cyan-400/35 bg-cyan-500/10 text-cyan-200 ${
        compact ? 'px-2 py-0.5 text-[10px]' : 'px-3 py-1 text-xs'
      } font-medium`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-cyan-400 animate-pulse" />
      <span>{mode}</span>
    </div>
  )
}
