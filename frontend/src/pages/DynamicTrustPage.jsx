import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { AlertTriangle, CheckCircle2, RefreshCw, ShieldCheck, TrendingDown, TrendingUp } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader, StatCard } from '../components/AppShell'
import { SeverityBadge } from '../components/SeverityBadge'

const AGENT_COLORS = {
  network_agent: '#00e5ff',
  log_agent: '#a855f7',
  prompt_agent: '#f97316',
  cti_agent: '#22c55e',
}

export default function DynamicTrustPage() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  // Manual ground-truth evaluation form
  const [evalAgent, setEvalAgent] = useState('network_agent')
  const [predLabel, setPredLabel] = useState(1)
  const [actualLabel, setActualLabel] = useState(1)
  const [conf, setConf] = useState(0.9)
  const [note, setNote] = useState('')

  const fetchTrust = useCallback(async () => {
    try {
      const res = await api.get('/api/trust/agents')
      setData(res.data)
      setError('')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchTrust()
  }, [fetchTrust])

  const triggerScenario = async (agentId, scenario) => {
    setBusy(true)
    setMessage('')
    try {
      const res = await api.post('/api/trust/scenario', { agent_id: agentId, scenario })
      setMessage(
        `Applied '${scenario}' (${res.data.events_added} labeled evaluation rows recorded). Updated trust: ${res.data.updated_metrics.trust_percent}%`
      )
      await fetchTrust()
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  const submitEvaluation = async (e) => {
    e.preventDefault()
    setBusy(true)
    setMessage('')
    try {
      const res = await api.post('/api/trust/evaluate', {
        agent_id: evalAgent,
        predicted_label: Number(predLabel),
        actual_label: Number(actualLabel),
        confidence: Number(conf),
        note,
      })
      setMessage(`Evaluation recorded! New trust score: ${res.data.updated_metrics.trust_percent}%`)
      setNote('')
      await fetchTrust()
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  // Build aligned history series for multi-line chart
  const historySeries = useMemo(() => {
    if (!data?.agents?.length) return []
    const maxLen = Math.max(...data.agents.map((a) => a.history.length))
    const rows = []
    for (let i = 0; i < maxLen; i++) {
      const pt = { step: `E${i + 1}` }
      data.agents.forEach((a) => {
        if (a.history[i]) pt[a.agent_id] = a.history[i].trust_percent
      })
      rows.push(pt)
    }
    return rows
  }, [data])

  const comparisonSeries = useMemo(() => {
    if (!data?.agents?.length) return []
    return data.agents.map((a) => ({
      name: a.short_name,
      Accuracy: a.accuracy,
      Calibration: a.calibration,
      Consistency: a.consistency,
      '1 - FPR': a.specificity_score,
    }))
  }, [data])

  if (loading) {
    return <div className="py-20 text-center text-cyan-200/80 text-sm">Computing Dynamic Trust scores from SQLite evaluations...</div>
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={ShieldCheck}
        title="Dynamic Trust Manager"
        subtitle="Core IEEE Research Contribution — Evaluation-driven agent reliability tracking over time (no random scores)."
        actions={
          <button onClick={fetchTrust} className="tf-btn-ghost px-3.5 py-2 text-xs inline-flex items-center gap-1.5">
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Recompute</span>
          </button>
        }
      />

      {/* Formula banner */}
      <div className="soc-panel p-4 bg-gradient-to-r from-cyan-950/45 to-purple-950/35 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-[10px] font-bold uppercase tracking-widest text-cyan-300">Dynamic Trust Formula</div>
          <div className="font-mono text-xs sm:text-sm text-white mt-1">{data?.formula}</div>
        </div>
        <div className="text-right">
          <div className="text-[10px] text-slate-400 uppercase">Ensemble Average Trust</div>
          <div className="text-2xl font-extrabold text-cyan-300">{data?.avg_trust_percent}%</div>
        </div>
      </div>

      {error && <div className="rounded-xl bg-red-500/15 border border-red-500/40 px-4 py-2.5 text-xs text-red-200">{error}</div>}
      {message && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/40 px-4 py-2.5 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{message}</span>
        </div>
      )}

      {/* 4 Agent Trust Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {data.agents.map((a) => (
          <div key={a.agent_id} className="soc-panel p-5 flex flex-col justify-between gap-3">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-bold text-white">{a.short_name}</span>
                <SeverityBadge severity={a.status} />
              </div>
              <div className="mt-3 flex items-baseline gap-2">
                <span className="text-3xl font-extrabold tabular-nums" style={{ color: AGENT_COLORS[a.agent_id] }}>
                  {a.trust_percent}%
                </span>
                <span className="text-xs text-slate-400 inline-flex items-center gap-1 capitalize">
                  {a.trend === 'recovering' && <TrendingUp className="h-3.5 w-3.5 text-emerald-400" />}
                  {a.trend === 'degrading' && <TrendingDown className="h-3.5 w-3.5 text-red-400" />}
                  {a.trend}
                </span>
              </div>
              <div className="mt-3 grid grid-cols-2 gap-2 text-[11px]">
                <div className="rounded-lg bg-navy-900/75 px-2.5 py-1.5">
                  <div className="text-slate-400">Accuracy</div>
                  <div className="font-mono font-bold text-white">{a.accuracy}%</div>
                </div>
                <div className="rounded-lg bg-navy-900/75 px-2.5 py-1.5">
                  <div className="text-slate-400">Calibration</div>
                  <div className="font-mono font-bold text-white">{a.calibration}%</div>
                </div>
                <div className="rounded-lg bg-navy-900/75 px-2.5 py-1.5">
                  <div className="text-slate-400">Consistency</div>
                  <div className="font-mono font-bold text-white">{a.consistency}%</div>
                </div>
                <div className="rounded-lg bg-navy-900/75 px-2.5 py-1.5">
                  <div className="text-slate-400">FPR</div>
                  <div className="font-mono font-bold text-orange-300">{a.fpr}%</div>
                </div>
              </div>
              <div className="text-[10px] text-slate-400 mt-2">
                Evaluations: {a.sample_count} &bull; Brier: {a.brier_score} &bull; FP: {a.false_positives} / FN: {a.false_negatives}
              </div>
            </div>

            {/* Real SQLite Degradation & Recovery Scenario Triggers */}
            <div className="pt-3 border-t border-cyan-500/15 flex gap-2">
              <button
                disabled={busy}
                onClick={() => triggerScenario(a.agent_id, 'degrade')}
                className="flex-1 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/35 text-[10px] font-semibold text-red-200 py-1.5 transition"
                title="Append false-positive / missed-attack evaluation rows"
              >
                Test Degrade
              </button>
              <button
                disabled={busy}
                onClick={() => triggerScenario(a.agent_id, 'recover')}
                className="flex-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-[10px] font-semibold text-emerald-200 py-1.5 transition"
                title="Append calibrated accurate evaluation rows"
              >
                Test Recover
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="soc-panel p-5">
          <h3 className="text-sm font-bold text-white mb-1">Trust Score History (Degradation &amp; Recovery)</h3>
          <p className="text-xs text-slate-400 mb-4">Deterministic trajectory computed across every stored evaluation event</p>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={historySeries}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56,189,248,0.1)" />
                <XAxis dataKey="step" stroke="#94a3b8" fontSize={10} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ background: '#040d21', border: '1px solid rgba(56,189,248,0.4)', borderRadius: 8, fontSize: 11 }} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                {data.agents.map((a) => (
                  <Line
                    key={a.agent_id}
                    type="monotone"
                    dataKey={a.agent_id}
                    name={a.short_name}
                    stroke={AGENT_COLORS[a.agent_id]}
                    strokeWidth={2.2}
                    dot={{ r: 2.5 }}
                    connectNulls
                  />
                ))}
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel p-5">
          <h3 className="text-sm font-bold text-white mb-1">Agent Reliability Pillar Comparison</h3>
          <p className="text-xs text-slate-400 mb-4">Accuracy, Calibration (1−Brier), Consistency, and Specificity (1−FPR)</p>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparisonSeries}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56,189,248,0.1)" />
                <XAxis dataKey="name" stroke="#cbd5e1" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ background: '#040d21', border: '1px solid rgba(56,189,248,0.4)', borderRadius: 8, fontSize: 11 }} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                <Bar dataKey="Accuracy" fill="#00e5ff" radius={[4, 4, 0, 0]} />
                <Bar dataKey="Calibration" fill="#a855f7" radius={[4, 4, 0, 0]} />
                <Bar dataKey="Consistency" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                <Bar dataKey="1 - FPR" fill="#22c55e" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Record Analyst Ground-Truth Feedback */}
      <form onSubmit={submitEvaluation} className="soc-panel p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-bold text-white">
          <AlertTriangle className="h-4 w-4 text-cyan-300" />
          <span>Record Ground-Truth Analyst Evaluation</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          <div>
            <label className="text-[11px] text-slate-400 block mb-1">Detection Agent</label>
            <select value={evalAgent} onChange={(e) => setEvalAgent(e.target.value)} className="tf-input text-xs">
              {data.agents.map((a) => (
                <option key={a.agent_id} value={a.agent_id}>{a.short_name}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-[11px] text-slate-400 block mb-1">Agent Predicted</label>
            <select value={predLabel} onChange={(e) => setPredLabel(e.target.value)} className="tf-input text-xs">
              <option value={1}>Threat (1)</option>
              <option value={0}>Benign (0)</option>
            </select>
          </div>
          <div>
            <label className="text-[11px] text-slate-400 block mb-1">Verified Ground Truth</label>
            <select value={actualLabel} onChange={(e) => setActualLabel(e.target.value)} className="tf-input text-xs">
              <option value={1}>Confirmed Threat (1)</option>
              <option value={0}>Confirmed Benign (0)</option>
            </select>
          </div>
          <div>
            <label className="text-[11px] text-slate-400 block mb-1">Confidence ({Math.round(conf * 100)}%)</label>
            <input
              type="range"
              min="0.05"
              max="0.99"
              step="0.01"
              value={conf}
              onChange={(e) => setConf(e.target.value)}
              className="w-full accent-cyan-400 mt-2"
            />
          </div>
          <div>
            <label className="text-[11px] text-slate-400 block mb-1">Analyst Note</label>
            <input
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="e.g., Verified PCAP"
              className="tf-input text-xs"
            />
          </div>
        </div>
        <div className="flex justify-end">
          <button type="submit" disabled={busy} className="tf-btn-primary px-5 py-2 text-xs">
            Submit Evaluation &amp; Update Trust
          </button>
        </div>
      </form>
    </div>
  )
}
