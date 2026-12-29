import { useEffect, useState } from 'react'
import { BarChart3, Download, FileText } from 'lucide-react'
import api, { API_BASE_URL, getErrorMessage } from '../api/client'
import { PageHeader, StatCard } from '../components/AppShell'
import { SeverityBadge } from '../components/SeverityBadge'

export default function ReportsPage() {
  const [data, setData] = useState(null)
  const [tab, setTab] = useState('scans')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    api
      .get('/api/reports/summary')
      .then((res) => setData(res.data))
      .catch((err) => setError(getErrorMessage(err)))
      .finally(() => setLoading(false))
  }, [])

  const downloadFile = (url) => {
    window.open(url, '_blank', 'noopener,noreferrer')
  }

  if (loading) return <div className="py-20 text-center text-cyan-200/80 text-sm">Loading reports &amp; analytics...</div>

  return (
    <div className="space-y-5">
      <PageHeader
        icon={BarChart3}
        title="Reports & Analytics"
        subtitle="Export real ReportLab PDF security reports and CSV datasets for scans, agent trust scores, and threat history."
        actions={
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => downloadFile(`${API_BASE_URL}/api/reports/export/pdf`)}
              className="tf-btn-primary px-4 py-2 text-xs inline-flex items-center gap-1.5"
            >
              <FileText className="h-3.5 w-3.5" />
              <span>Export PDF Report</span>
            </button>
            <button
              onClick={() => downloadFile(`${API_BASE_URL}/api/reports/export/csv?report_type=${tab === 'trust' ? 'trust' : tab === 'threats' ? 'threats' : 'scans'}`)}
              className="tf-btn-ghost px-4 py-2 text-xs inline-flex items-center gap-1.5"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        }
      />

      {error && <div className="rounded-xl bg-red-500/15 border border-red-500/40 px-4 py-2.5 text-xs text-red-200">{error}</div>}

      {data && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard label="Security Scans" value={data.scans.length} sublabel="Stored in SQLite" accent="cyan" />
            <StatCard label="Threat History" value={data.threats.length} sublabel="Logged events" accent="red" />
            <StatCard label="Fusion Audits" value={data.fusion_runs.length} sublabel="Evidence runs" accent="purple" />
            <StatCard label="Tracked Agents" value={data.trust_agents.length} sublabel="Trust evaluated" accent="green" />
          </div>

          {/* Compliance Note */}
          <div className="soc-panel p-4 border-amber-400/35 bg-amber-950/15 text-xs text-amber-200">
            <strong>Compliance Transparency Notice:</strong> ISO 27001, SOC 2, GDPR, and HIPAA indicators shown on the dashboard represent
            demonstration readiness checklists for academic presentation, not formal audited certifications.
          </div>

          {/* Report Tabs */}
          <div className="flex gap-2 flex-wrap">
            {[
              { id: 'scans', label: 'Security Scan Reports' },
              { id: 'trust', label: 'Agent Trust Report' },
              { id: 'threats', label: 'Threat History' },
              { id: 'fusion', label: 'Fusion Risk Reports' },
            ].map((t) => (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`px-4 py-2 rounded-lg text-xs font-semibold transition ${
                  tab === t.id
                    ? 'bg-cyan-500/25 border border-cyan-400/60 text-cyan-100'
                    : 'bg-navy-900/70 border border-cyan-500/20 text-slate-400 hover:text-white'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="soc-panel p-5 overflow-x-auto">
            {tab === 'scans' && (
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-cyan-500/20 text-slate-400 uppercase text-[10px]">
                    <th className="py-2 pr-3">Timestamp</th>
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Source</th>
                    <th className="py-2 pr-3">Records</th>
                    <th className="py-2 pr-3">Anomalies</th>
                    <th className="py-2 pr-3">Risk</th>
                    <th className="py-2">Mode</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyan-500/10">
                  {data.scans.map((s) => (
                    <tr key={s.id} className="hover:bg-cyan-500/5">
                      <td className="py-2 pr-3 font-mono text-slate-400">{String(s.created_at).slice(0, 16).replace('T', ' ')}</td>
                      <td className="py-2 pr-3 text-cyan-200">{s.agent_id}</td>
                      <td className="py-2 pr-3 text-white">{s.source_name}</td>
                      <td className="py-2 pr-3 font-mono">{s.total_records}</td>
                      <td className="py-2 pr-3 font-mono text-orange-300">{s.anomalous_count}</td>
                      <td className="py-2 pr-3"><SeverityBadge severity={s.severity} /> <span className="font-mono ml-1">{s.risk_score}</span></td>
                      <td className="py-2 text-slate-400">{s.is_demo ? 'Demo' : 'Live'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {tab === 'trust' && (
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-cyan-500/20 text-slate-400 uppercase text-[10px]">
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Trust %</th>
                    <th className="py-2 pr-3">Accuracy %</th>
                    <th className="py-2 pr-3">Calibration %</th>
                    <th className="py-2 pr-3">Consistency %</th>
                    <th className="py-2 pr-3">FPR %</th>
                    <th className="py-2 pr-3">Samples</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyan-500/10">
                  {data.trust_agents.map((a) => (
                    <tr key={a.agent_id} className="hover:bg-cyan-500/5">
                      <td className="py-2.5 pr-3 font-semibold text-white">{a.name}</td>
                      <td className="py-2.5 pr-3 font-mono font-bold text-cyan-300">{a.trust_percent}%</td>
                      <td className="py-2.5 pr-3 font-mono">{a.accuracy}%</td>
                      <td className="py-2.5 pr-3 font-mono">{a.calibration}%</td>
                      <td className="py-2.5 pr-3 font-mono">{a.consistency}%</td>
                      <td className="py-2.5 pr-3 font-mono text-orange-300">{a.fpr}%</td>
                      <td className="py-2.5 pr-3 font-mono">{a.sample_count}</td>
                      <td className="py-2.5"><SeverityBadge severity={a.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {tab === 'threats' && (
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-cyan-500/20 text-slate-400 uppercase text-[10px]">
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Title</th>
                    <th className="py-2 pr-3">Vector</th>
                    <th className="py-2 pr-3">Source</th>
                    <th className="py-2 pr-3">MITRE</th>
                    <th className="py-2">Mode</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyan-500/10">
                  {data.threats.map((t) => (
                    <tr key={t.id} className="hover:bg-cyan-500/5">
                      <td className="py-2 pr-3"><SeverityBadge severity={t.severity} /></td>
                      <td className="py-2 pr-3 text-white">{t.title}</td>
                      <td className="py-2 pr-3 text-slate-300">{t.vector}</td>
                      <td className="py-2 pr-3 font-mono text-slate-400">{t.source}</td>
                      <td className="py-2 pr-3 font-mono text-purple-300">{t.mitre_id || '—'}</td>
                      <td className="py-2 text-slate-400">{t.is_demo ? 'Demo' : 'Live'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {tab === 'fusion' && (
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-cyan-500/20 text-slate-400 uppercase text-[10px]">
                    <th className="py-2 pr-3">Run</th>
                    <th className="py-2 pr-3">Timestamp</th>
                    <th className="py-2 pr-3">Risk Score</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Conflict (K)</th>
                    <th className="py-2 pr-3">Uncertainty</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyan-500/10">
                  {data.fusion_runs.map((f) => (
                    <tr key={f.id} className="hover:bg-cyan-500/5">
                      <td className="py-2 pr-3 font-mono text-cyan-300">#{f.id}</td>
                      <td className="py-2 pr-3 font-mono text-slate-400">{String(f.created_at).slice(0, 16).replace('T', ' ')}</td>
                      <td className="py-2 pr-3 font-bold text-white">{f.fused_risk_score}/100</td>
                      <td className="py-2 pr-3"><SeverityBadge severity={f.severity} /></td>
                      <td className="py-2 pr-3 font-mono">{f.conflict_score}</td>
                      <td className="py-2 pr-3 font-mono">{f.uncertainty}</td>
                      <td className="py-2 text-slate-300">{f.escalation_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </div>
  )
}
