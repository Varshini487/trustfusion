import { useRef, useState } from 'react'
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { AlertCircle, FileSpreadsheet, Network, Play, Upload } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader, StatCard } from '../components/AppShell'
import { DataModeBanner, SeverityBadge } from '../components/SeverityBadge'

export default function NetworkDetectionPage() {
  const inputRef = useRef(null)
  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleAnalyzeFile = async (e) => {
    e.preventDefault()
    if (!file) {
      setError('Select a CIC-IDS2017-compatible CSV file first or run the sample dataset.')
      return
    }
    setLoading(true)
    setError('')
    try {
      const form = new FormData()
      form.append('file', file)
      const res = await api.post('/api/agents/network/analyze', form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })
      setResult(res.data)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  const runSample = async () => {
    setLoading(true)
    setError('')
    try {
      const res = await api.post('/api/agents/network/sample')
      setResult(res.data)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={Network}
        title="Network Detection Agent"
        subtitle="Upload CIC-IDS2017-compatible network flow CSVs for IsolationForest anomaly detection and SHAP-style feature attribution."
        badge={result ? <DataModeBanner mode={result.is_demo ? 'Demo Sample Dataset' : 'Live Uploaded Analysis'} /> : null}
        actions={
          <button onClick={runSample} disabled={loading} className="tf-btn-ghost px-4 py-2 text-xs font-semibold inline-flex items-center gap-2">
            <Play className="h-3.5 w-3.5 text-cyan-300" />
            <span>Run Sample CIC-IDS2017 CSV</span>
          </button>
        }
      />

      {/* Upload Box */}
      <form onSubmit={handleAnalyzeFile} className="soc-panel p-5">
        <div
          onClick={() => inputRef.current?.click()}
          className="cursor-pointer rounded-xl border-2 border-dashed border-cyan-500/35 hover:border-cyan-400 bg-navy-900/50 p-7 text-center transition"
        >
          <input
            ref={inputRef}
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => {
              setFile(e.target.files?.[0] || null)
              setError('')
            }}
          />
          <Upload className="h-9 w-9 text-cyan-300 mx-auto mb-2" />
          <p className="text-sm font-semibold text-white">
            {file ? file.name : 'Click to select a network traffic CSV file'}
          </p>
          <p className="text-xs text-slate-400 mt-1">
            Expects numeric flow features such as Flow Duration, Flow Packets/s, Flow Bytes/s, SYN/ACK Flag Count, Destination Port.
          </p>
        </div>

        {error && (
          <div className="mt-4 flex items-center gap-2 text-xs text-red-200 bg-red-500/15 border border-red-500/40 rounded-lg px-3 py-2">
            <AlertCircle className="h-4 w-4 text-red-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-400 inline-flex items-center gap-2">
            <FileSpreadsheet className="h-4 w-4 text-cyan-400" />
            <span>Files validated &amp; processed locally by Python scikit-learn IsolationForest.</span>
          </div>
          <button type="submit" disabled={loading || !file} className="tf-btn-primary px-5 py-2.5 text-sm">
            {loading ? 'Analyzing Flows...' : 'Analyze Uploaded CSV'}
          </button>
        </div>
      </form>

      {/* Results */}
      {result && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard label="Flows Analyzed" value={result.total_records} sublabel={result.filename} accent="cyan" />
            <StatCard
              label="Anomalies Flagged"
              value={result.anomalous_count}
              sublabel={`${result.anomaly_rate_percent}% anomaly rate`}
              accent="red"
            />
            <StatCard label="Avg Confidence" value={`${result.avg_confidence}%`} sublabel="Calibrated score" accent="purple" />
            <StatCard
              label="Agent Risk Score"
              value={`${result.risk_score}/100`}
              sublabel={`Severity: ${result.severity}`}
              accent={result.risk_score >= 70 ? 'red' : result.risk_score >= 40 ? 'amber' : 'green'}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Threat Classification Distribution */}
            <div className="soc-panel p-5">
              <h3 className="text-sm font-bold text-white mb-1">Threat Classification Breakdown</h3>
              <p className="text-xs text-slate-400 mb-4">{result.model}</p>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={result.class_distribution} layout="vertical" margin={{ left: 25, right: 20 }}>
                    <XAxis type="number" stroke="#64748b" fontSize={11} />
                    <YAxis type="category" dataKey="name" stroke="#cbd5e1" fontSize={11} width={135} />
                    <Tooltip
                      contentStyle={{ background: '#040d21', border: '1px solid rgba(56,189,248,0.4)', borderRadius: 8, fontSize: 12 }}
                    />
                    <Bar dataKey="count" radius={[0, 6, 6, 0]}>
                      {result.class_distribution.map((entry, idx) => (
                        <Cell key={entry.name} fill={entry.name === 'Normal' ? '#22c55e' : idx === 1 ? '#ef4444' : '#06b6d4'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* SHAP-Style Feature Attribution */}
            <div className="soc-panel p-5">
              <h3 className="text-sm font-bold text-white mb-1">Top Contributing Flow Features</h3>
              <p className="text-xs text-slate-400 mb-4">{result.explainability}</p>
              <div className="space-y-3">
                {result.feature_importance.map((f) => (
                  <div key={f.feature}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-slate-200 truncate">{f.feature}</span>
                      <span className="font-mono text-cyan-300">{f.importance}%</span>
                    </div>
                    <div className="h-2 rounded-full bg-navy-950 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-blue-500 to-cyan-300"
                        style={{ width: `${Math.max(4, Math.min(100, f.importance * 2.5))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Anomalous Flow Table */}
          <div className="soc-panel p-5 overflow-hidden">
            <h3 className="text-sm font-bold text-white mb-3">Detected Anomalous Flows</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-cyan-500/20 text-slate-400 uppercase tracking-wider text-[10px]">
                    <th className="py-2 pr-3">Row</th>
                    <th className="py-2 pr-3">Source &rarr; Dest</th>
                    <th className="py-2 pr-3">Classification</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Anomaly</th>
                    <th className="py-2 pr-3">Confidence</th>
                    <th className="py-2">Top Local Feature Attribution</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyan-500/10">
                  {result.top_anomalies.slice(0, 15).map((r) => (
                    <tr key={r.row_id} className="hover:bg-cyan-500/5">
                      <td className="py-2.5 pr-3 font-mono text-slate-400">#{r.row_id}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-200 whitespace-nowrap">
                        {r.src_ip} &rarr; {r.dst_ip}
                      </td>
                      <td className="py-2.5 pr-3 text-white font-medium">{r.classification}</td>
                      <td className="py-2.5 pr-3"><SeverityBadge severity={r.severity} /></td>
                      <td className="py-2.5 pr-3 font-mono text-orange-300">{r.anomaly_score}%</td>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">{r.confidence}%</td>
                      <td className="py-2.5 text-slate-400">{r.top_factors.join(', ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
