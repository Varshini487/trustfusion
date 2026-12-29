import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import { Search, ShieldAlert } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader } from '../components/AppShell'
import { DataModeBanner, SeverityBadge } from '../components/SeverityBadge'

const ESCALATION_OPTIONS = [
  'Pending Analyst Review',
  'Investigating',
  'Escalated to IR',
  'Mitigated',
  'False Positive Closed',
]

export default function RiskAssessmentPage() {
  const [latest, setLatest] = useState(null)
  const [threats, setThreats] = useState([])
  const [sevFilter, setSevFilter] = useState('All')
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadData = useCallback(async () => {
    try {
      const [hRes, tRes] = await Promise.all([
        api.get('/api/fusion/history?limit=1'),
        api.get('/api/threats', {
          params: {
            severity: sevFilter !== 'All' ? sevFilter : undefined,
            search: search || undefined,
          },
        }),
      ])
      setLatest(hRes.data.runs?.[0] || null)
      setThreats(tRes.data.threats || [])
      setError('')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [sevFilter, search])

  useEffect(() => {
    loadData()
  }, [loadData])

  const updateEscalation = async (status) => {
    if (!latest) return
    try {
      await api.patch(`/api/fusion/${latest.id}/escalation`, { escalation_status: status })
      setLatest((prev) => ({ ...prev, escalation_status: status }))
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  const score = latest?.fused_risk_score ?? 0
  const gaugeColor = score >= 80 ? '#ef4444' : score >= 60 ? '#f97316' : score >= 35 ? '#eab308' : '#22c55e'
  const gaugeData = [
    { name: 'Risk', value: score },
    { name: 'Remaining', value: Math.max(0, 100 - score) },
  ]

  return (
    <div className="space-y-5">
      <PageHeader
        icon={ShieldAlert}
        title="Risk Assessment & Threats"
        subtitle="Fused cybersecurity risk evaluation with transparent verification status. Unverified predictions are never presented as confirmed threats."
        badge={latest?.is_demo ? <DataModeBanner mode="Demo Baseline Fusion" /> : null}
        actions={
          <Link to="/fusion" className="tf-btn-primary px-4 py-2 text-xs">
            Run New Fusion
          </Link>
        }
      />

      {error && <div className="rounded-xl bg-red-500/15 border border-red-500/40 px-4 py-2.5 text-xs text-red-200">{error}</div>}

      {!loading && latest && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Risk Score Gauge */}
          <div className="soc-panel p-5 flex flex-col items-center justify-center text-center">
            <h2 className="text-xs font-bold uppercase tracking-widest text-cyan-300 mb-2">Overall Cybersecurity Risk</h2>
            <div className="relative h-44 w-44">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={gaugeData}
                    dataKey="value"
                    startAngle={210}
                    endAngle={-30}
                    innerRadius={58}
                    outerRadius={76}
                    stroke="none"
                  >
                    <Cell fill={gaugeColor} />
                    <Cell fill="rgba(30,41,59,0.55)" />
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-4xl font-extrabold text-white tabular-nums">{score}</span>
                <span className="text-[11px] text-slate-400">out of 100</span>
              </div>
            </div>
            <SeverityBadge severity={latest.severity} className="mt-1" />
            <p className="text-[11px] text-amber-200/90 mt-2">{latest.verification_status}</p>
          </div>

          {/* Summary & Escalation */}
          <div className="lg:col-span-2 soc-panel p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-white">Threat Summary &amp; Explanation</h2>
                <p className="text-[11px] text-slate-400">
                  Method: {latest.details?.fusion_method} &bull; Conflict: {latest.conflict_score} &bull; Uncertainty: {latest.uncertainty}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[11px] text-slate-400">Escalation:</span>
                <select
                  value={latest.escalation_status}
                  onChange={(e) => updateEscalation(e.target.value)}
                  className="bg-navy-800 border border-cyan-400/40 text-xs text-cyan-100 rounded-lg px-2.5 py-1.5"
                >
                  {ESCALATION_OPTIONS.map((o) => (
                    <option key={o} value={o}>{o}</option>
                  ))}
                </select>
              </div>
            </div>

            <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">{latest.details?.explanation}</p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <div className="text-[11px] font-bold uppercase tracking-wider text-cyan-300 mb-2">
                  Agent Contribution Breakdown
                </div>
                <div className="space-y-2">
                  {(latest.details?.agent_contributions || []).map((c) => (
                    <div key={c.agent_id} className="flex items-center justify-between text-xs bg-navy-900/70 rounded-lg px-3 py-2">
                      <span className="text-slate-200">{c.short_name}</span>
                      <span className="font-mono text-cyan-300">
                        {c.weight_share_percent}% share &bull; {c.threat_percent}% risk
                      </span>
                    </div>
                  ))}
                </div>
              </div>
              <div>
                <div className="text-[11px] font-bold uppercase tracking-wider text-cyan-300 mb-2">
                  Recommended Defensive Actions
                </div>
                <ul className="space-y-1.5 text-xs text-slate-300">
                  {(latest.details?.recommended_actions || []).map((a, i) => (
                    <li key={i} className="flex items-start gap-2">
                      <span className="text-emerald-400 font-bold">&bull;</span>
                      <span>{a}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Searchable Threat Events List */}
      <div className="soc-panel p-5 space-y-4">
        <div className="flex flex-col sm:flex-row gap-3 justify-between">
          <h3 className="text-sm font-bold text-white">Threat Event Queue</h3>
          <div className="flex flex-col sm:flex-row gap-2">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search title, source, MITRE..."
                className="tf-input pl-8 py-1.5 text-xs sm:w-56"
              />
            </div>
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="tf-input py-1.5 text-xs sm:w-36"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="border-b border-cyan-500/20 text-slate-400 uppercase text-[10px]">
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Event</th>
                <th className="py-2 pr-3">Vector</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">MITRE</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Data Mode</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyan-500/10">
              {threats.map((t) => (
                <tr key={t.id} className="hover:bg-cyan-500/5">
                  <td className="py-2.5 pr-3"><SeverityBadge severity={t.severity} /></td>
                  <td className="py-2.5 pr-3 text-white font-medium">{t.title}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{t.vector}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{t.source}</td>
                  <td className="py-2.5 pr-3 font-mono text-purple-300">{t.mitre_id || '—'}</td>
                  <td className="py-2.5 pr-3 text-cyan-200">{t.status}</td>
                  <td className="py-2.5 text-[11px] text-slate-400">{t.is_demo ? 'Demo' : 'Live'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
