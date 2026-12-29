import { useRef, useState } from 'react'
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { AlertCircle, FileText, Play, Upload } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader, StatCard } from '../components/AppShell'
import { DataModeBanner, SeverityBadge } from '../components/SeverityBadge'

export default function LogAnalysisPage() {
  const inputRef = useRef(null)
  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleUpload = async (e) => {
    e.preventDefault()
    if (!file) {
      setError('Select a log file (.log, .txt, .csv, .json) or run the sample Loghub dataset.')
      return
    }
    setLoading(true)
    setError('')
    try {
      const form = new FormData()
      form.append('file', file)
      const res = await api.post('/api/agents/logs/analyze', form, {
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
      const res = await api.post('/api/agents/logs/sample')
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
        icon={FileText}
        title="Log Analysis Agent"
        subtitle="Analyze system and security logs (HDFS, OpenStack, BGL, Linux auth) for rare templates, intrusions, and anomaly patterns."
        badge={result ? <DataModeBanner mode={result.is_demo ? 'Demo Sample Logs' : 'Live Uploaded Logs'} /> : null}
        actions={
          <button onClick={runSample} disabled={loading} className="tf-btn-ghost px-4 py-2 text-xs font-semibold inline-flex items-center gap-2">
            <Play className="h-3.5 w-3.5 text-cyan-300" />
            <span>Run Sample Loghub File</span>
          </button>
        }
      />

      <form onSubmit={handleUpload} className="soc-panel p-5">
        <div
          onClick={() => inputRef.current?.click()}
          className="cursor-pointer rounded-xl border-2 border-dashed border-cyan-500/35 hover:border-cyan-400 bg-navy-900/50 p-7 text-center transition"
        >
          <input
            ref={inputRef}
            type="file"
            accept=".log,.txt,.csv,.json"
            className="hidden"
            onChange={(e) => {
              setFile(e.target.files?.[0] || null)
              setError('')
            }}
          />
          <Upload className="h-9 w-9 text-cyan-300 mx-auto mb-2" />
          <p className="text-sm font-semibold text-white">
            {file ? file.name : 'Click to upload a .log, .txt, .csv, or .json log file'}
          </p>
          <p className="text-xs text-slate-400 mt-1">
            Detects SSH brute force, privilege escalation, SQLi/JNDI payloads, kernel panics, and rare event templates.
          </p>
        </div>

        {error && (
          <div className="mt-4 flex items-center gap-2 text-xs text-red-200 bg-red-500/15 border border-red-500/40 rounded-lg px-3 py-2">
            <AlertCircle className="h-4 w-4 text-red-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="mt-4 flex justify-end">
          <button type="submit" disabled={loading || !file} className="tf-btn-primary px-5 py-2.5 text-sm">
            {loading ? 'Scanning Logs...' : 'Analyze Log File'}
          </button>
        </div>
      </form>

      {result && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard label="Log Lines Parsed" value={result.total_records} sublabel={`${result.unique_templates} templates`} accent="cyan" />
            <StatCard label="Suspicious Events" value={result.anomalous_count} sublabel={`${result.anomaly_rate_percent}% anomaly rate`} accent="red" />
            <StatCard label="Avg Confidence" value={`${result.avg_confidence}%`} sublabel="Pattern + rarity score" accent="purple" />
            <StatCard label="Log Risk Score" value={`${result.risk_score}/100`} sublabel={result.severity} accent={result.risk_score >= 70 ? 'red' : 'amber'} />
          </div>

          {result.pattern_distribution.length > 0 && (
            <div className="soc-panel p-5">
              <h3 className="text-sm font-bold text-white mb-3">Detected Anomaly Pattern Distribution</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={result.pattern_distribution}>
                    <XAxis dataKey="name" stroke="#cbd5e1" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip
                      contentStyle={{ background: '#040d21', border: '1px solid rgba(56,189,248,0.4)', borderRadius: 8, fontSize: 12 }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {result.pattern_distribution.map((p, i) => (
                        <Cell key={p.name} fill={['#ef4444', '#f97316', '#eab308', '#06b6d4', '#a855f7'][i % 5]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          <div className="soc-panel p-5">
            <h3 className="text-sm font-bold text-white mb-3">Suspicious Log Events</h3>
            <div className="space-y-3">
              {result.suspicious_events.map((ev) => (
                <div key={ev.line_no} className="rounded-xl bg-navy-900/75 border border-cyan-500/20 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={ev.severity} />
                      <span className="text-xs font-bold text-white">{ev.pattern}</span>
                      <span className="text-[11px] font-mono text-slate-400">Line {ev.line_no}</span>
                    </div>
                    <div className="text-[11px] font-mono text-cyan-300">
                      Confidence: {ev.confidence}% &bull; Source: {ev.source_ip}
                    </div>
                  </div>
                  <p className="font-mono text-[11px] text-slate-200 bg-black/35 rounded-lg p-2 break-all">
                    {ev.message}
                  </p>
                  <p className="text-[11px] text-cyan-200/80 mt-1.5">
                    Reason: {ev.reasons.join(' • ')}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
