import { useEffect, useState } from 'react'
import { AlertCircle, MessageSquareWarning, Send, Sparkles } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader, StatCard } from '../components/AppShell'
import { SeverityBadge } from '../components/SeverityBadge'

export default function PromptInjectionPage() {
  const [prompt, setPrompt] = useState('')
  const [samples, setSamples] = useState([])
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    api
      .get('/api/agents/prompt/samples')
      .then((res) => setSamples(res.data.samples || []))
      .catch(() => {})
  }, [])

  const analyze = async (textOverride) => {
    const text = typeof textOverride === 'string' ? textOverride : prompt
    if (!text.trim()) {
      setError('Enter a prompt to analyze.')
      return
    }
    setLoading(true)
    setError('')
    try {
      const res = await api.post('/api/agents/prompt/analyze', { prompt: text })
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
        icon={MessageSquareWarning}
        title="Prompt Injection Detection Agent"
        subtitle="Inspect LLM prompts for instruction overrides, jailbreaks, delimiter escapes, and exfiltration attempts with LIME-style perturbation attribution."
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Prompt Input */}
        <div className="lg:col-span-2 soc-panel p-5 space-y-4">
          <label className="block text-xs font-bold uppercase tracking-wider text-cyan-300">
            Prompt Text to Inspect
          </label>
          <textarea
            rows={6}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder="Paste an LLM prompt, user query, or RAG chunk to scan for prompt-injection threats..."
            className="tf-input font-mono text-xs leading-relaxed resize-y"
          />

          {error && (
            <div className="flex items-center gap-2 text-xs text-red-200 bg-red-500/15 border border-red-500/40 rounded-lg px-3 py-2">
              <AlertCircle className="h-4 w-4 text-red-400 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex justify-end">
            <button onClick={() => analyze()} disabled={loading} className="tf-btn-primary px-6 py-2.5 text-sm inline-flex items-center gap-2">
              <Send className="h-4 w-4" />
              <span>{loading ? 'Analyzing Prompt...' : 'Analyze Prompt'}</span>
            </button>
          </div>
        </div>

        {/* Curated Test Samples */}
        <div className="soc-panel p-5">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-300 mb-3">
            <Sparkles className="h-3.5 w-3.5" />
            <span>Quick Test Presets</span>
          </div>
          <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1">
            {samples.map((s, idx) => (
              <button
                key={idx}
                onClick={() => {
                  setPrompt(s.prompt)
                  analyze(s.prompt)
                }}
                className="w-full text-left rounded-lg bg-navy-900/70 hover:bg-cyan-500/12 border border-cyan-500/20 hover:border-cyan-400/45 p-2.5 transition"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-xs font-semibold text-white truncate">{s.title}</span>
                  <SeverityBadge severity={s.label} />
                </div>
                <p className="text-[11px] text-slate-400 line-clamp-2">{s.prompt}</p>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Classification Result */}
      {result && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              label="Classification"
              value={result.classification}
              sublabel={result.severity + ' severity'}
              accent={result.classification === 'Malicious' ? 'red' : result.classification === 'Suspicious' ? 'amber' : 'green'}
            />
            <StatCard label="Injection Risk" value={`${result.risk_score}/100`} sublabel={`Probability: ${(result.threat_probability * 100).toFixed(1)}%`} accent="red" />
            <StatCard label="Confidence" value={`${result.confidence}%`} sublabel="Calibrated agent output" accent="cyan" />
            <StatCard label="Signals Triggered" value={result.triggered_signals.length} sublabel="LIME-style explainer" accent="purple" />
          </div>

          <div className="soc-panel p-5 space-y-4">
            <div>
              <h3 className="text-sm font-bold text-white mb-1">Explainability Report</h3>
              <p className="text-sm text-slate-300 leading-relaxed">{result.explanation}</p>
            </div>

            {result.token_explanations.length > 0 && (
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-cyan-300 mb-3">
                  Local Phrase Attribution (Perturbation Impact)
                </h4>
                <div className="space-y-2.5">
                  {result.token_explanations.map((t, i) => (
                    <div key={i} className="rounded-lg bg-navy-900/70 border border-cyan-500/20 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs mb-1.5">
                        <span className="font-semibold text-white">{t.category}</span>
                        <span className="font-mono text-orange-300">+{t.impact_percent}% risk impact</span>
                      </div>
                      <code className="block text-[11px] text-rose-300 bg-rose-950/35 border border-rose-500/25 rounded px-2 py-1">
                        {t.phrase}
                      </code>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
