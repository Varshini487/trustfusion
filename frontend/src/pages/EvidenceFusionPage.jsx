import { useCallback, useEffect, useState } from 'react'
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { AlertTriangle, GitMerge, RefreshCw, Zap } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader, StatCard } from '../components/AppShell'
import { SeverityBadge } from '../components/SeverityBadge'

export default function EvidenceFusionPage() {
  const [inputs, setInputs] = useState([])
  const [result, setResult] = useState(null)
  const [history, setHistory] = useState([])
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')

  const loadInitial = useCallback(async () => {
    setLoading(true)
    try {
      const [inRes, histRes] = await Promise.all([
        api.get('/api/fusion/latest-inputs'),
        api.get('/api/fusion/history?limit=8'),
      ])
      setInputs(inRes.data.inputs || [])
      const runs = histRes.data.runs || []
      setHistory(runs)
      if (runs[0]?.details) setResult(runs[0].details)
      setError('')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadInitial()
  }, [loadInitial])

  const updateField = (idx, field, val) => {
    setInputs((prev) => prev.map((it, i) => (i === idx ? { ...it, [field]: Number(val) } : it)))
  }

  const runFusion = async () => {
    setRunning(true)
    setError('')
    try {
      const payload = {
        agent_inputs: inputs.map((it) => ({
          agent_id: it.agent_id,
          threat_probability: Number(it.threat_probability),
          confidence: Number(it.confidence),
          label: it.label,
          evidence: it.evidence,
        })),
      }
      const res = await api.post('/api/fusion/run', payload)
      setResult(res.data)
      const histRes = await api.get('/api/fusion/history?limit=8')
      setHistory(histRes.data.runs || [])
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setRunning(false)
    }
  }

  const loadConflictPreset = () => {
    setInputs((prev) =>
      prev.map((it) => {
        if (it.agent_id === 'network_agent') return { ...it, threat_probability: 0.94, confidence: 0.92, label: 'Severe DDoS Signal' }
        if (it.agent_id === 'log_agent') return { ...it, threat_probability: 0.10, confidence: 0.88, label: 'Normal Logs' }
        if (it.agent_id === 'prompt_agent') return { ...it, threat_probability: 0.89, confidence: 0.90, label: 'Override Attack' }
        return { ...it, threat_probability: 0.18, confidence: 0.80, label: 'No Matching IOC' }
      })
    )
  }

  if (loading) {
    return <div className="py-20 text-center text-cyan-200/80 text-sm">Loading Dynamic Trust-Weighted Fusion Engine...</div>
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={GitMerge}
        title="Evidence Fusion Engine"
        subtitle="Combine multi-agent threat signals using Shafer-discounted Dempster-Shafer belief fusion with conflict-aware Yager safety fallback."
        actions={
          <div className="flex gap-2">
            <button onClick={loadConflictPreset} className="tf-btn-ghost px-3.5 py-2 text-xs font-medium">
              Simulate Conflicting Evidence
            </button>
            <button onClick={loadInitial} className="tf-btn-ghost px-3 py-2 text-xs">
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        }
      />

      {error && <div className="rounded-xl bg-red-500/15 border border-red-500/40 px-4 py-2.5 text-xs text-red-200">{error}</div>}

      {/* Agent Evidence Input Sliders */}
      <div className="soc-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-white">Multi-Agent Evidence Inputs</h2>
            <p className="text-xs text-slate-400">
              Dynamic trust weights are fetched automatically from the live Dynamic Trust Manager.
            </p>
          </div>
          <button onClick={runFusion} disabled={running} className="tf-btn-primary px-6 py-2.5 text-sm inline-flex items-center gap-2">
            <Zap className="h-4 w-4" />
            <span>{running ? 'Fusing Evidence...' : 'Run Evidence Fusion'}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {inputs.map((item, idx) => (
            <div key={item.agent_id} className="rounded-xl bg-navy-900/75 border border-cyan-500/20 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-bold text-white">{item.agent_name}</div>
                  <div className="text-[11px] text-slate-400">{item.label}</div>
                </div>
                <span className="px-2.5 py-1 rounded-full bg-cyan-500/15 border border-cyan-400/40 font-mono text-[11px] font-bold text-cyan-300">
                  Trust {item.trust_percent}%
                </span>
              </div>

              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-slate-300">Threat Probability</span>
                  <span className="font-mono text-orange-300">{Math.round(item.threat_probability * 100)}%</span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="1"
                  step="0.01"
                  value={item.threat_probability}
                  onChange={(e) => updateField(idx, 'threat_probability', e.target.value)}
                  className="w-full accent-orange-400"
                />
              </div>

              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-slate-300">Agent Confidence</span>
                  <span className="font-mono text-cyan-300">{Math.round(item.confidence * 100)}%</span>
                </div>
                <input
                  type="range"
                  min="0.1"
                  max="1"
                  step="0.01"
                  value={item.confidence}
                  onChange={(e) => updateField(idx, 'confidence', e.target.value)}
                  className="w-full accent-cyan-400"
                />
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Fusion Results */}
      {result && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              label="Fused Risk Score"
              value={`${result.fused_risk_score}/100`}
              sublabel={`vs ${result.unweighted_baseline_score} unweighted (${result.trust_adjustment_delta >= 0 ? '+' : ''}${result.trust_adjustment_delta})`}
              accent={result.fused_risk_score >= 70 ? 'red' : result.fused_risk_score >= 40 ? 'amber' : 'green'}
            />
            <StatCard label="Belief / Plausibility" value={`${result.belief_threat} / ${result.plausibility_threat}`} sublabel="Dempster-Shafer interval" accent="cyan" />
            <StatCard label="Conflict Mass (K)" value={result.conflict_score} sublabel={result.high_conflict ? 'High disagreement!' : 'Aligned evidence'} accent={result.high_conflict ? 'red' : 'green'} />
            <StatCard label="Uncertainty (U)" value={result.uncertainty} sublabel={result.fusion_method} accent="purple" />
          </div>

          {result.high_conflict && (
            <div className="rounded-xl bg-amber-500/15 border border-amber-400/45 p-4 flex items-start gap-3 text-xs text-amber-100">
              <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-bold text-amber-300 uppercase tracking-wider">Conflict Detected (K = {result.conflict_score})</div>
                <p className="mt-1">
                  Detection agents strongly disagreed. TrustFusion switched conflict mass into epistemic uncertainty so an
                  unverified conflict is never silently presented as a confirmed threat.
                </p>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="soc-panel p-5">
              <h3 className="text-sm font-bold text-white mb-1">Agent Contribution Share (%)</h3>
              <p className="text-xs text-slate-400 mb-4">Higher-trust &amp; higher-confidence agents carry stronger decision weight</p>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={result.agent_contributions} layout="vertical" margin={{ left: 20, right: 20 }}>
                    <XAxis type="number" domain={[0, 100]} stroke="#64748b" fontSize={11} />
                    <YAxis type="category" dataKey="short_name" stroke="#cbd5e1" fontSize={11} width={105} />
                    <Tooltip contentStyle={{ background: '#040d21', border: '1px solid rgba(56,189,248,0.4)', borderRadius: 8, fontSize: 11 }} />
                    <Bar dataKey="weight_share_percent" name="Contribution Share %" radius={[0, 6, 6, 0]}>
                      {result.agent_contributions.map((c, i) => (
                        <Cell key={c.agent_id} fill={['#00e5ff', '#3b82f6', '#a855f7', '#22c55e'][i % 4]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="soc-panel p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-bold text-white">Fusion Explanation</h3>
                <SeverityBadge severity={result.severity} />
              </div>
              <p className="text-xs text-cyan-200/90 font-medium bg-cyan-500/10 border border-cyan-400/25 rounded-lg px-3 py-2">
                Status: {result.verification_status}
              </p>
              <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">{result.explanation}</p>
              <div>
                <div className="text-[11px] font-bold uppercase tracking-wider text-cyan-300 mb-2">
                  Recommended Defensive Actions
                </div>
                <ul className="space-y-1.5 text-xs text-slate-300">
                  {result.recommended_actions.map((act, i) => (
                    <li key={i} className="flex items-start gap-2">
                      <span className="text-cyan-400 font-bold">&bull;</span>
                      <span>{act}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          {/* Fusion History Table */}
          {history.length > 0 && (
            <div className="soc-panel p-5 overflow-x-auto">
              <h3 className="text-sm font-bold text-white mb-3">Recent Evidence Fusion Runs</h3>
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-cyan-500/20 text-slate-400 uppercase text-[10px]">
                    <th className="py-2 pr-3">Run</th>
                    <th className="py-2 pr-3">Timestamp (UTC)</th>
                    <th className="py-2 pr-3">Risk Score</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Conflict (K)</th>
                    <th className="py-2 pr-3">Uncertainty</th>
                    <th className="py-2">Escalation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyan-500/10">
                  {history.map((h) => (
                    <tr key={h.id} className="hover:bg-cyan-500/5">
                      <td className="py-2 pr-3 font-mono text-cyan-300">#{h.id}</td>
                      <td className="py-2 pr-3 font-mono text-slate-400">{String(h.created_at).slice(0, 16).replace('T', ' ')}</td>
                      <td className="py-2 pr-3 font-bold text-white">{h.fused_risk_score}/100</td>
                      <td className="py-2 pr-3"><SeverityBadge severity={h.severity} /></td>
                      <td className="py-2 pr-3 font-mono">{h.conflict_score}</td>
                      <td className="py-2 pr-3 font-mono">{h.uncertainty}</td>
                      <td className="py-2 text-slate-300">{h.escalation_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
