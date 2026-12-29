import { Link } from 'react-router-dom'
import {
  ArrowRight,
  Cpu,
  Database,
  FileText,
  GitMerge,
  Globe,
  Lock,
  MessageSquareWarning,
  Network,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import AnimatedNetworkCanvas from '../components/AnimatedNetworkCanvas'
import TrustFusionLogo from '../components/TrustFusionLogo'

const FEATURES = [
  {
    icon: Network,
    title: 'Network Detection Agent',
    desc: 'Analyzes CIC-IDS2017-compatible flow CSVs with IsolationForest anomaly detection and SHAP-style feature attribution.',
  },
  {
    icon: FileText,
    title: 'Log Analysis Agent',
    desc: 'Parses HDFS, OpenStack, and Linux security logs to detect brute-force spikes, privilege escalation, and rare templates.',
  },
  {
    icon: MessageSquareWarning,
    title: 'Prompt Injection Agent',
    desc: 'Inspects LLM prompts for instruction overrides, jailbreaks, and exfiltration using LIME-style token explanations.',
  },
  {
    icon: Globe,
    title: 'CTI Intelligence Agent',
    desc: 'Enriches anomalies against MITRE ATT&CK tactics, techniques, and NVD CVSS severity advisories.',
  },
  {
    icon: ShieldCheck,
    title: 'Dynamic Trust Manager',
    desc: 'Continuously scores every agent using accuracy, Brier calibration, consistency, and false-positive behavior.',
  },
  {
    icon: GitMerge,
    title: 'Trust-Weighted Fusion',
    desc: 'Combines conflicting multi-agent evidence via Dempster-Shafer belief fusion with uncertainty quantification.',
  },
]

const STACK = [
  'React.js + Vite',
  'Tailwind CSS',
  'Recharts & Lucide',
  'Python FastAPI',
  'Scikit-learn & Pandas',
  'SQLite Database',
  'Dempster-Shafer Fusion',
  'ReportLab PDF Export',
]

export default function LandingPage() {
  return (
    <div className="min-h-screen relative overflow-hidden bg-[#020612] text-slate-100">
      {/* Animated Network Canvas */}
      <div className="fixed inset-0 z-0 opacity-75">
        <AnimatedNetworkCanvas nodeCount={64} opacity={0.65} />
      </div>
      <div className="fixed inset-0 z-0 bg-[radial-gradient(ellipse_at_top,rgba(0,180,255,0.16),transparent_55%),radial-gradient(ellipse_at_bottom_right,rgba(124,58,237,0.16),transparent_55%)] pointer-events-none" />

      {/* Header */}
      <header className="relative z-10 max-w-7xl mx-auto px-5 h-20 flex items-center justify-between">
        <TrustFusionLogo size="md" showSubtitle={false} />
        <nav className="hidden md:flex items-center gap-7 text-sm text-slate-300">
          <a href="#features" className="hover:text-cyan-300 transition">Features</a>
          <a href="#how-it-works" className="hover:text-cyan-300 transition">How It Works</a>
          <a href="#research" className="hover:text-cyan-300 transition">Research Core</a>
          <a href="#stack" className="hover:text-cyan-300 transition">Tech Stack</a>
        </nav>
        <div className="flex items-center gap-3">
          <Link to="/login" className="tf-btn-ghost px-4 py-2 text-sm font-medium">
            Sign In
          </Link>
          <Link to="/register" className="tf-btn-primary px-4 py-2 text-sm">
            Get Started
          </Link>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative z-10 max-w-7xl mx-auto px-5 pt-14 pb-20 lg:pt-20 lg:pb-24 text-center">
        <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full border border-cyan-400/40 bg-cyan-500/10 text-cyan-200 text-xs font-medium mb-6 shadow-[0_0_20px_rgba(0,229,255,0.18)]">
          <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
          <span>IEEE Final-Year B.Tech CSE Research Platform</span>
        </div>

        <h1 className="max-w-4xl mx-auto text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-[1.08] text-white">
          Intelligent Cybersecurity Through{' '}
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-300 via-blue-400 to-purple-400">
            Trusted AI Agents
          </span>
        </h1>

        <p className="max-w-2xl mx-auto mt-6 text-base sm:text-lg text-slate-300 leading-relaxed">
          TrustFusion unites four specialized detection agents—network traffic, system logs, prompt-injection defense,
          and CTI enrichment—under a <strong className="text-cyan-200">Dynamic Trust Manager</strong> and{' '}
          <strong className="text-cyan-200">Trust-Weighted Evidence Fusion Engine</strong> to deliver explainable,
          reliability-aware risk assessments.
        </p>

        <div className="mt-9 flex flex-wrap items-center justify-center gap-4">
          <Link
            to="/register"
            className="tf-btn-primary inline-flex items-center gap-2 px-7 py-3.5 text-sm sm:text-base"
          >
            <span>Get Started</span>
            <ArrowRight className="h-4 w-4" />
          </Link>
          <Link
            to="/dashboard"
            className="tf-btn-ghost inline-flex items-center gap-2 px-7 py-3.5 text-sm sm:text-base font-semibold"
          >
            <ShieldCheck className="h-4 w-4 text-cyan-300" />
            <span>Explore Dashboard</span>
          </Link>
        </div>

        {/* Highlight Strip */}
        <div className="mt-14 max-w-4xl mx-auto grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            { k: '4 Agents', v: 'Multi-Domain Detection' },
            { k: 'Dynamic Trust', v: 'Brier + Accuracy + FPR' },
            { k: 'Belief Fusion', v: 'Conflict & Uncertainty' },
            { k: 'Explainable', v: 'SHAP / LIME Style' },
          ].map((item) => (
            <div key={item.k} className="soc-panel p-4 text-center">
              <div className="text-lg font-bold text-cyan-300">{item.k}</div>
              <div className="text-[11px] text-slate-400 mt-0.5">{item.v}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Research Contribution Banner */}
      <section id="research" className="relative z-10 max-w-6xl mx-auto px-5 pb-16">
        <div className="soc-panel soc-corner-glow p-7 sm:p-9 bg-gradient-to-r from-cyan-950/50 via-navy-800/80 to-purple-950/40">
          <div className="flex flex-col md:flex-row items-start md:items-center gap-6">
            <div className="h-14 w-14 rounded-2xl bg-cyan-500/20 border border-cyan-400/50 flex items-center justify-center shrink-0 shadow-[0_0_24px_rgba(0,229,255,0.3)]">
              <Lock className="h-7 w-7 text-cyan-300" />
            </div>
            <div>
              <div className="text-xs font-bold uppercase tracking-[0.14em] text-cyan-300">
                Core Research Contribution
              </div>
              <p className="mt-2 text-lg sm:text-xl font-semibold text-white leading-snug">
                &ldquo;Evaluating how much each detection agent can be trusted over time and using that trust to
                improve the reliability and interpretability of the final cybersecurity risk assessment.&rdquo;
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Features */}
      <section id="features" className="relative z-10 max-w-7xl mx-auto px-5 py-14">
        <div className="text-center mb-12">
          <h2 className="text-2xl sm:text-3xl font-bold text-white">Enterprise Multi-Agent Architecture</h2>
          <p className="text-slate-400 mt-2 max-w-xl mx-auto text-sm">
            Every module connects to the live FastAPI backend for dataset validation, anomaly analysis, dynamic trust scoring, and PDF/CSV reporting.
          </p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {FEATURES.map((f) => {
            const Icon = f.icon
            return (
              <div key={f.title} className="soc-panel p-6 transition hover:-translate-y-1">
                <div className="h-11 w-11 rounded-xl bg-cyan-500/15 border border-cyan-400/35 flex items-center justify-center mb-4">
                  <Icon className="h-5 w-5 text-cyan-300" />
                </div>
                <h3 className="text-base font-bold text-white">{f.title}</h3>
                <p className="text-sm text-slate-400 mt-2 leading-relaxed">{f.desc}</p>
              </div>
            )
          })}
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="relative z-10 max-w-6xl mx-auto px-5 py-14">
        <div className="text-center mb-10">
          <h2 className="text-2xl sm:text-3xl font-bold text-white">How TrustFusion Works</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {[
            { step: '01', title: 'Ingest Data', desc: 'Upload CIC-IDS2017 CSVs, Loghub logs, prompts, or run curated samples.' },
            { step: '02', title: 'Multi-Agent Analysis', desc: 'Four specialized agents produce probabilities, confidence, and local explanations.' },
            { step: '03', title: 'Dynamic Trust Scoring', desc: 'Trust Manager weights each agent using live accuracy, calibration, and FPR.' },
            { step: '04', title: 'Evidence Fusion & Report', desc: 'Dempster-Shafer fusion outputs a 0–100 risk score, conflict index, and PDF report.' },
          ].map((s) => (
            <div key={s.step} className="soc-panel p-5">
              <div className="text-xs font-mono font-bold text-cyan-400 tracking-widest">STEP {s.step}</div>
              <h3 className="text-base font-bold text-white mt-2">{s.title}</h3>
              <p className="text-xs text-slate-400 mt-2 leading-relaxed">{s.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Tech Stack */}
      <section id="stack" className="relative z-10 max-w-6xl mx-auto px-5 py-12">
        <div className="soc-panel p-7 text-center">
          <div className="inline-flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-cyan-300 mb-5">
            <Cpu className="h-4 w-4" />
            <span>Technology Stack</span>
          </div>
          <div className="flex flex-wrap justify-center gap-2.5">
            {STACK.map((t) => (
              <span
                key={t}
                className="px-3.5 py-1.5 rounded-full bg-navy-800/90 border border-cyan-500/30 text-xs font-medium text-cyan-100"
              >
                {t}
              </span>
            ))}
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="relative z-10 border-t border-cyan-500/20 mt-10 py-8 px-5">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div className="flex items-center gap-3">
            <Database className="h-4 w-4 text-cyan-400" />
            <span>
              <strong className="text-slate-200">TrustFusion</strong> — Dynamic Trust-Weighted Evidence Fusion for
              Multi-Agent Cybersecurity Risk Assessment
            </span>
          </div>
          <div>B.Tech CSE Final-Year IEEE Research Project &copy; 2026</div>
        </div>
      </footer>
    </div>
  )
}
