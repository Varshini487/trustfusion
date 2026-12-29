import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Area,
  AreaChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts'
import {
  BrainCircuit,
  CheckCircle2,
  Cloud,
  FileSearch,
  Globe,
  Laptop,
  Lock,
  MessageSquareWarning,
  Network,
  RefreshCw,
  Scale,
  Shield,
  ShieldCheck,
  TrendingDown,
  TrendingUp,
} from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import GlobalThreatMap from '../components/GlobalThreatMap'
import { DataModeBanner, SeverityBadge } from '../components/SeverityBadge'

const VECTOR_COLORS = {
  Malware: '#ef4444',
  Phishing: '#f43f5e',
  Exploits: '#f97316',
  'Unauthorized Access': '#eab308',
  Other: '#22c55e',
}

const COMPLIANCE_ICONS = {
  iso27001: ShieldCheck,
  soc2: Lock,
  gdpr: Scale,
  hipaa: Shield,
}

const AGENT_ICONS = {
  network_agent: Network,
  log_agent: FileSearch,
  prompt_agent: MessageSquareWarning,
  cti_agent: Globe,
}

export default function DashboardPage() {
  const [data, setData] = useState(null)
  const [vectorFilter, setVectorFilter] = useState('All')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [refreshing, setRefreshing] = useState(false)

  const fetchOverview = useCallback(async (isPoll = false) => {
    if (!isPoll) setRefreshing(true)
    try {
      const res = await api.get('/api/dashboard/overview', {
        params: vectorFilter !== 'All' ? { vector: vectorFilter } : {},
      })
      setData(res.data)
      setError('')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }, [vectorFilter])

  useEffect(() => {
    fetchOverview(false)
    const id = setInterval(() => fetchOverview(true), 15000)
    return () => clearInterval(id)
  }, [fetchOverview])

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[65vh] gap-4">
        <div className="h-14 w-14 rounded-full border-2 border-cyan-400/30 border-t-cyan-300 animate-spin" />
        <p className="text-sm text-cyan-200/80 tracking-wider uppercase">Initializing TrustFusion SOC Telemetry...</p>
      </div>
    )
  }

  if (error && !data) {
    return (
      <div className="soc-panel p-8 max-w-xl mx-auto mt-12 text-center">
        <h2 className="text-lg font-bold text-red-300 mb-2">Backend Connection Unavailable</h2>
        <p className="text-sm text-slate-300 mb-5">{error}</p>
        <button onClick={() => fetchOverview(false)} className="tf-btn-primary px-5 py-2.5 text-sm">
          Retry Connection
        </button>
      </div>
    )
  }

  const kpis = data.kpis
  const sev = data.severity_distribution
  const highCount = sev.find((s) => s.name === 'High')?.value ?? 0
  const medCount = sev.find((s) => s.name === 'Medium')?.value ?? 0
  const lowCount = sev.find((s) => s.name === 'Low')?.value ?? 0
  const sparkData = data.risk_trend || []

  const assetSpark = (base) =>
    [0, 1, 2, 3, 4, 5, 6, 7].map((i) => ({
      t: i,
      v: Math.max(2, base + ((i * 5) % 9) - 3 + (i > 4 ? 3 : 0)),
    }))

  return (
    <div className="space-y-4">
      {/* Compact status strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-1">
        <div className="flex flex-wrap items-center gap-2.5">
          <DataModeBanner mode={data.data_mode} />
          <span className="text-[11px] text-slate-400">
            Scans: <strong className="text-cyan-200">{kpis.total_scans}</strong> &bull; Avg Agent Trust:{' '}
            <strong className="text-emerald-300">{kpis.avg_trust_score}%</strong> &bull; Fused Risk:{' '}
            <strong className="text-orange-300">{kpis.overall_risk_score}/100 ({kpis.overall_severity})</strong>
          </span>
        </div>
        <div className="flex items-center gap-2">
          <Link to="/trust-manager" className="tf-btn-ghost px-3 py-1 text-[11px] font-medium">
            Dynamic Trust
          </Link>
          <Link to="/fusion" className="tf-btn-ghost px-3 py-1 text-[11px] font-medium">
            Evidence Fusion
          </Link>
          <button
            onClick={() => fetchOverview(false)}
            className="tf-btn-ghost px-2.5 py-1 text-[11px] inline-flex items-center gap-1.5"
            title="Refresh Dashboard"
          >
            <RefreshCw className={`h-3 w-3 ${refreshing ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Main 3-Column CyberShield-Inspired SOC Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* LEFT COLUMN (3 cols) */}
        <div className="lg:col-span-3 flex flex-col gap-4">
          {/* 1. THREAT OVERVIEW */}
          <div className="soc-panel p-4">
            <div className="flex items-center justify-between mb-1">
              <div>
                <h2 className="text-xs font-bold tracking-[0.1em] uppercase text-white">Threat Overview</h2>
                <p className="text-[10px] text-cyan-300/70">Real-time Summary</p>
              </div>
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            </div>

            <div className="h-16 mt-2 -mx-1">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={sparkData}>
                  <defs>
                    <linearGradient id="threatArea" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <Tooltip
                    contentStyle={{
                      background: '#040d21',
                      border: '1px solid rgba(56,189,248,0.4)',
                      borderRadius: 8,
                      fontSize: 11,
                    }}
                  />
                  <Area type="monotone" dataKey="risk" stroke="#ef4444" strokeWidth={2} fill="url(#threatArea)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            <div className="grid grid-cols-4 gap-2 mt-2 pt-2 border-t border-cyan-500/15 text-center">
              <div>
                <div className="text-[9px] text-slate-400 uppercase font-semibold">Total</div>
                <div className="text-base font-bold text-white tabular-nums">{kpis.detected_threats}</div>
                <div className="text-[9px] text-red-400 inline-flex items-center gap-0.5">
                  <TrendingUp className="h-2.5 w-2.5" />Live
                </div>
              </div>
              <div>
                <div className="text-[9px] text-slate-400 uppercase font-semibold">High</div>
                <div className="text-base font-bold text-orange-300 tabular-nums">{highCount}</div>
                <div className="text-[9px] text-orange-400">
                  {Math.round((highCount / Math.max(1, kpis.detected_threats)) * 100)}%
                </div>
              </div>
              <div>
                <div className="text-[9px] text-slate-400 uppercase font-semibold">Medium</div>
                <div className="text-base font-bold text-amber-300 tabular-nums">{medCount}</div>
                <div className="text-[9px] text-amber-400">
                  {Math.round((medCount / Math.max(1, kpis.detected_threats)) * 100)}%
                </div>
              </div>
              <div>
                <div className="text-[9px] text-slate-400 uppercase font-semibold">Low</div>
                <div className="text-base font-bold text-emerald-300 tabular-nums">{lowCount}</div>
                <div className="text-[9px] text-emerald-400 inline-flex items-center gap-0.5">
                  <TrendingDown className="h-2.5 w-2.5" />
                  {Math.round((lowCount / Math.max(1, kpis.detected_threats)) * 100)}%
                </div>
              </div>
            </div>
          </div>

          {/* 2. ACTIVE THREATS DONUT */}
          <div className="soc-panel p-4">
            <div className="flex items-center justify-between mb-2">
              <div>
                <h2 className="text-xs font-bold tracking-[0.1em] uppercase text-white">Active Threats</h2>
                <p className="text-[10px] text-cyan-300/70">By Severity</p>
              </div>
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            </div>

            <div className="flex items-center gap-3">
              <div className="relative h-32 w-32 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={sev}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={38}
                      outerRadius={54}
                      stroke="none"
                      paddingAngle={3}
                    >
                      {sev.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        background: '#040d21',
                        border: '1px solid rgba(56,189,248,0.4)',
                        borderRadius: 8,
                        fontSize: 11,
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-lg font-extrabold text-white tabular-nums">{kpis.detected_threats}</span>
                  <span className="text-[9px] uppercase tracking-wider text-slate-400">Total</span>
                </div>
              </div>

              <div className="flex-1 space-y-2 text-xs">
                {sev.map((s) => (
                  <div key={s.name} className="flex items-center justify-between">
                    <span className="flex items-center gap-2 text-slate-300">
                      <span className="h-2 w-2 rounded-full" style={{ background: s.color }} />
                      {s.name}
                    </span>
                    <span className="font-bold text-white tabular-nums">{s.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* 3. THREAT ACTIVITY FEED */}
          <div className="soc-panel p-4 flex-1 flex flex-col min-h-[260px]">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h2 className="text-xs font-bold tracking-[0.1em] uppercase text-white">Threat Activity Feed</h2>
                <p className="text-[10px] text-cyan-300/70">Live Updates</p>
              </div>
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            </div>

            <div className="space-y-2.5 overflow-y-auto max-h-[250px] pr-1">
              {data.recent_events.slice(0, 8).map((ev) => (
                <div
                  key={ev.id}
                  className="flex items-start gap-2.5 p-2 rounded-lg bg-navy-900/65 border border-cyan-500/15 hover:border-cyan-400/35 transition"
                >
                  <SeverityBadge severity={ev.severity} className="mt-0.5 text-[9px] px-1.5 py-0.5" />
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-semibold text-slate-100 truncate">{ev.title}</div>
                    <div className="text-[10px] text-slate-400 truncate">
                      {ev.source} &bull; {ev.status}
                    </div>
                  </div>
                  <span className="text-[9px] font-mono text-slate-500 shrink-0">
                    {String(ev.created_at).slice(11, 16)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* CENTER COLUMN (6 cols) */}
        <div className="lg:col-span-6 flex flex-col gap-4">
          <GlobalThreatMap
            points={data.map_points}
            vectorFilter={vectorFilter}
            onVectorFilterChange={setVectorFilter}
            overallRisk={kpis.overall_risk_score}
          />

          {/* Bottom 3 Security Monitoring Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            {[
              {
                key: 'endpoint',
                title: 'Endpoints',
                icon: Laptop,
                link: '/endpoints',
                color: '#06b6d4',
                base: 14,
              },
              {
                key: 'cloud',
                title: 'Cloud Systems',
                icon: Cloud,
                link: '/cloud',
                color: '#3b82f6',
                base: 10,
              },
              {
                key: 'network',
                title: 'Network',
                icon: Network,
                link: '/network',
                color: '#22d3ee',
                base: 18,
              },
            ].map((card) => {
              const Icon = card.icon
              const stats = data.assets[card.key] || { protected: 0, at_risk: 0, status: 'Protected' }
              return (
                <Link
                  key={card.key}
                  to={card.link}
                  className="soc-panel p-4 flex flex-col justify-between transition hover:-translate-y-0.5"
                >
                  <div className="flex items-center justify-between">
                    <div>
                      <h3 className="text-xs font-bold tracking-[0.08em] uppercase text-white">{card.title}</h3>
                      <p className="text-[10px] text-slate-400">Security Status</p>
                    </div>
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  </div>

                  <div className="flex items-center gap-3 my-3">
                    <div className="h-11 w-11 rounded-xl bg-cyan-500/12 border border-cyan-400/35 flex items-center justify-center shrink-0">
                      <Icon className="h-5 w-5 text-cyan-300" />
                    </div>
                    <div>
                      <div className="text-[10px] text-emerald-300 font-semibold">Protected</div>
                      <div className="text-xl font-bold text-white leading-tight tabular-nums">
                        {stats.protected}
                      </div>
                      <div className="text-[10px] text-slate-400">
                        At Risk:{' '}
                        <span className={stats.at_risk > 0 ? 'text-red-400 font-bold' : 'text-emerald-300'}>
                          {stats.at_risk}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="h-9 -mx-1">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={assetSpark(card.base)}>
                        <defs>
                          <linearGradient id={`grad-${card.key}`} x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor={card.color} stopOpacity={0.4} />
                            <stop offset="95%" stopColor={card.color} stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <Area
                          type="monotone"
                          dataKey="v"
                          stroke={card.color}
                          strokeWidth={1.6}
                          fill={`url(#grad-${card.key})`}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </Link>
              )
            })}
          </div>
        </div>

        {/* RIGHT COLUMN (3 cols) */}
        <div className="lg:col-span-3 flex flex-col gap-4">
          {/* 1. AI THREAT DETECTION ENGINE */}
          <div className="soc-panel p-4">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h2 className="text-xs font-bold tracking-[0.1em] uppercase text-white">Threat Detection Engine</h2>
                <p className="text-[10px] text-cyan-300/70">Dynamic Trust Multi-Agent AI</p>
              </div>
              <Link to="/trust-manager" className="text-[10px] text-cyan-300 hover:underline">
                Details
              </Link>
            </div>

            <div className="flex items-center gap-3 mb-3">
              <div className="hidden sm:flex h-20 w-16 rounded-xl bg-cyan-500/10 border border-cyan-400/25 items-center justify-center shrink-0">
                <BrainCircuit className="h-10 w-10 text-cyan-300 drop-shadow-[0_0_12px_rgba(0,229,255,0.7)] animate-pulse-slow" />
              </div>
              <div className="flex-1 space-y-2 min-w-0">
                {data.agents.map((ag) => {
                  const Icon = AGENT_ICONS[ag.agent_id] || Shield
                  return (
                    <div key={ag.agent_id} className="flex items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-2 min-w-0">
                        <Icon className="h-3.5 w-3.5 text-cyan-300 shrink-0" />
                        <div className="min-w-0">
                          <div className="text-slate-100 font-medium truncate">{ag.short_name}</div>
                          <div className="text-[9px] text-slate-400">{ag.status}</div>
                        </div>
                      </div>
                      <span className="font-mono font-bold text-cyan-300 shrink-0">{ag.trust_percent}%</span>
                    </div>
                  )
                })}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-[10px] text-slate-300 mb-1">
                <span>Average Agent Trust</span>
                <span className="font-mono font-bold text-cyan-300">{kpis.avg_trust_score}%</span>
              </div>
              <div className="h-2 rounded-full bg-navy-900 overflow-hidden border border-cyan-500/25">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-blue-500 via-cyan-400 to-emerald-400 transition-all duration-700"
                  style={{ width: `${Math.min(100, kpis.avg_trust_score)}%` }}
                />
              </div>
            </div>
          </div>

          {/* 2. TOP ATTACK VECTORS */}
          <div className="soc-panel p-4">
            <div className="mb-3">
              <h2 className="text-xs font-bold tracking-[0.1em] uppercase text-white">Top Attack Vectors</h2>
              <p className="text-[10px] text-cyan-300/70">By Percentage</p>
            </div>
            <div className="space-y-3">
              {data.attack_vectors.map((v) => (
                <div key={v.name}>
                  <div className="flex items-center justify-between text-[11px] mb-1">
                    <span className="text-slate-200">{v.name}</span>
                    <span className="font-mono font-semibold text-white">{v.percent}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-navy-950/90 overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all duration-700"
                      style={{
                        width: `${Math.max(4, v.percent)}%`,
                        backgroundColor: VECTOR_COLORS[v.name] || '#06b6d4',
                        boxShadow: `0 0 10px ${VECTOR_COLORS[v.name] || '#06b6d4'}66`,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* 3. COMPLIANCE STATUS (Demo Assessment Clearly Labeled) */}
          <div className="soc-panel p-4 flex-1 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-3">
                <div>
                  <h2 className="text-xs font-bold tracking-[0.1em] uppercase text-white">Compliance Status</h2>
                  <p className="text-[10px] text-amber-300/85">Demonstration Assessment (Not Certified)</p>
                </div>
              </div>
              <div className="grid grid-cols-4 gap-2 text-center my-2">
                {data.compliance.map((c) => {
                  const Icon = COMPLIANCE_ICONS[c.id] || Shield
                  return (
                    <div key={c.id} className="flex flex-col items-center">
                      <div className="h-11 w-11 rounded-full border-2 border-cyan-400/50 bg-cyan-500/10 flex items-center justify-center shadow-[0_0_12px_rgba(0,229,255,0.2)]">
                        <Icon className="h-4 w-4 text-cyan-300" />
                      </div>
                      <span className="text-[10px] font-bold text-white mt-1.5">{c.name}</span>
                      <span className="text-[9px] text-amber-300/85">Demo {c.score}%</span>
                    </div>
                  )
                })}
              </div>
            </div>
            <Link
              to="/reports"
              className="mt-3 block w-full text-center tf-btn-ghost py-2 text-xs font-semibold"
            >
              View Compliance Report
            </Link>
          </div>
        </div>
      </div>
    </div>
  )
}
