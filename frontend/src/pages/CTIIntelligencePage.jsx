import { useCallback, useEffect, useState } from 'react'
import { Globe, Search, ShieldAlert, Sparkles } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader } from '../components/AppShell'
import { DataModeBanner, SeverityBadge } from '../components/SeverityBadge'

export default function CTIIntelligencePage() {
  const [entries, setEntries] = useState([])
  const [tactics, setTactics] = useState([])
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('All')
  const [tactic, setTactic] = useState('All')
  const [enrichInput, setEnrichInput] = useState('')
  const [enrichResult, setEnrichResult] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadEntries = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.get('/api/agents/cti/entries', {
        params: {
          query: query || undefined,
          severity: severity !== 'All' ? severity : undefined,
          tactic: tactic !== 'All' ? tactic : undefined,
        },
      })
      setEntries(res.data.entries || [])
      setTactics(res.data.tactics || [])
      setError('')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [query, severity, tactic])

  useEffect(() => {
    loadEntries()
  }, [loadEntries])

  const handleEnrich = async (e) => {
    e.preventDefault()
    if (!enrichInput.trim()) return
    try {
      const res = await api.post('/api/agents/cti/enrich', { prompt: enrichInput })
      setEnrichResult(res.data)
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={Globe}
        title="CTI Intelligence Agent"
        subtitle="MITRE ATT&CK tactic/technique mapping and NVD vulnerability enrichment with CVSS severity scores."
        badge={<DataModeBanner mode="Curated Local MITRE / NVD Snapshot" />}
      />

      {/* Interactive Threat Indicator Enricher */}
      <form onSubmit={handleEnrich} className="soc-panel p-5">
        <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-300 mb-3">
          <Sparkles className="h-3.5 w-3.5" />
          <span>Enrich Detection Finding / Indicator</span>
        </div>
        <div className="flex flex-col sm:flex-row gap-3">
          <input
            value={enrichInput}
            onChange={(e) => setEnrichInput(e.target.value)}
            placeholder="e.g., ssh brute force, http/2 ddos flood, prompt injection, container escape..."
            className="tf-input flex-1"
          />
          <button type="submit" className="tf-btn-primary px-6 py-2.5 text-sm shrink-0">
            Enrich Indicator
          </button>
        </div>
        {enrichResult && (
          <div className="mt-4 pt-4 border-t border-cyan-500/20">
            <p className="text-xs text-slate-300 mb-3">
              Matched <strong className="text-cyan-300">{enrichResult.match_count}</strong> threat intelligence record(s) for{' '}
              <span className="font-mono text-white">&ldquo;{enrichResult.query}&rdquo;</span>:
            </p>
            {enrichResult.matches.length === 0 ? (
              <p className="text-xs text-slate-400">No direct matches found in local curated snapshot.</p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {enrichResult.matches.map((m) => (
                  <div key={m.cve_id} className="rounded-xl bg-navy-900/80 border border-cyan-400/35 p-3.5">
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="font-mono text-xs font-bold text-cyan-300">{m.cve_id}</span>
                      <div className="flex items-center gap-2">
                        <span className="text-[11px] font-mono text-white">CVSS {m.cvss_score}</span>
                        <SeverityBadge severity={m.severity} />
                      </div>
                    </div>
                    <div className="text-xs font-semibold text-white">{m.title}</div>
                    <div className="text-[11px] text-purple-300 mt-1">
                      MITRE ATT&CK: {m.mitre_tactic} &bull; {m.mitre_technique} ({m.technique_name})
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1.5">{m.recommendation}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </form>

      {/* Filters */}
      <div className="soc-panel p-4 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search CVE ID, technique, keyword..."
            className="tf-input pl-9"
          />
        </div>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="tf-input sm:w-44">
          <option value="All">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
        <select value={tactic} onChange={(e) => setTactic(e.target.value)} className="tf-input sm:w-52">
          <option value="All">All MITRE Tactics</option>
          {tactics.map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
      </div>

      {error && <div className="text-xs text-red-300">{error}</div>}

      {/* Intelligence Cards */}
      {loading ? (
        <div className="text-center py-10 text-sm text-cyan-200/75">Loading threat intelligence snapshot...</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {entries.map((item) => (
            <div key={item.id} className="soc-panel p-5 flex flex-col justify-between gap-3">
              <div>
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span className="inline-flex items-center gap-1.5 font-mono text-xs font-bold text-cyan-300">
                    <ShieldAlert className="h-4 w-4 text-red-400" />
                    {item.cve_id}
                  </span>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono font-bold text-white bg-navy-900 border border-cyan-500/30 rounded px-2 py-0.5">
                      CVSS {item.cvss_score}
                    </span>
                    <SeverityBadge severity={item.severity} />
                  </div>
                </div>
                <h3 className="text-sm font-bold text-white">{item.title}</h3>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{item.description}</p>
              </div>
              <div className="pt-3 border-t border-cyan-500/15 space-y-1.5 text-[11px]">
                <div className="text-purple-300 font-medium">
                  {item.mitre_tactic} &rarr; <span className="font-mono">{item.mitre_technique}</span> ({item.technique_name})
                </div>
                <div className="text-slate-400">
                  <strong className="text-slate-200">Mitigation:</strong> {item.recommendation}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
