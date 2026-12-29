import { useEffect, useState } from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity,
  BarChart3,
  Bell,
  Cloud,
  FileText,
  Gauge,
  GitMerge,
  Globe,
  Laptop,
  LayoutDashboard,
  LogOut,
  Menu,
  MessageSquareWarning,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
} from 'lucide-react'
import TrustFusionLogo from './TrustFusionLogo'
import { useAuth } from '../context/AuthContext'

const TOP_NAV = [
  { label: 'DASHBOARD', path: '/dashboard' },
  { label: 'THREATS', path: '/risk-assessment' },
  { label: 'ENDPOINTS', path: '/endpoints' },
  { label: 'CLOUD', path: '/cloud' },
  { label: 'NETWORK', path: '/network' },
  { label: 'INTELLIGENCE', path: '/intelligence' },
  { label: 'REPORTS', path: '/reports' },
  { label: 'SETTINGS', path: '/settings' },
]

const SIDEBAR_ITEMS = [
  { label: 'Overview Dashboard', path: '/dashboard', icon: LayoutDashboard },
  { label: 'Network Detection', path: '/network', icon: Network },
  { label: 'Log Analysis', path: '/logs', icon: FileText },
  { label: 'Prompt Injection', path: '/prompt-injection', icon: MessageSquareWarning },
  { label: 'CTI Intelligence', path: '/intelligence', icon: Globe },
  { label: 'Dynamic Trust Manager', path: '/trust-manager', icon: ShieldCheck, highlight: true },
  { label: 'Evidence Fusion', path: '/fusion', icon: GitMerge, highlight: true },
  { label: 'Risk Assessment', path: '/risk-assessment', icon: ShieldAlert },
  { label: 'Endpoints', path: '/endpoints', icon: Laptop },
  { label: 'Cloud Systems', path: '/cloud', icon: Cloud },
  { label: 'Reports & Analytics', path: '/reports', icon: BarChart3 },
  { label: 'Settings', path: '/settings', icon: Settings },
]

export default function AppShell({ children }) {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [railExpanded, setRailExpanded] = useState(false)
  const [clock, setClock] = useState(new Date())

  useEffect(() => {
    const id = setInterval(() => setClock(new Date()), 1000)
    return () => clearInterval(id)
  }, [])

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  const utcTime = clock.toISOString().slice(11, 19) + ' UTC'
  const utcDate = clock.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    timeZone: 'UTC',
  })

  return (
    <div className="min-h-screen flex flex-col cyber-grid-bg text-slate-100">
      {/* Top CyberShield-inspired SOC Navigation Bar */}
      <header className="sticky top-0 z-40 h-16 px-3 lg:px-5 flex items-center justify-between gap-3 bg-[#030918]/92 backdrop-blur-xl border-b border-cyan-500/25 shadow-[0_4px_24px_rgba(0,0,0,0.55)]">
        <div className="flex items-center gap-3 shrink-0">
          <button
            onClick={() => setSidebarOpen((v) => !v)}
            className="lg:hidden p-2 rounded-lg text-cyan-200 hover:bg-cyan-500/15"
            aria-label="Toggle Menu"
          >
            <Menu className="h-5 w-5" />
          </button>
          <button
            onClick={() => setRailExpanded((v) => !v)}
            className="hidden lg:flex p-1.5 rounded-lg text-cyan-300/80 hover:text-cyan-200 hover:bg-cyan-500/15 transition"
            title={railExpanded ? 'Collapse Sidebar' : 'Expand All 11 Modules Sidebar'}
          >
            {railExpanded ? <PanelLeftClose className="h-4 w-4" /> : <PanelLeftOpen className="h-4 w-4" />}
          </button>
          <NavLink to="/dashboard">
            <TrustFusionLogo size="sm" showSubtitle={true} />
          </NavLink>
        </div>

        {/* Center horizontal SOC navigation tabs */}
        <nav className="hidden xl:flex items-center h-full bg-[#061228]/70 border-x border-cyan-500/20 px-1">
          {TOP_NAV.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                `h-full px-4 flex items-center text-[11px] font-semibold tracking-[0.1em] transition-all ${
                  isActive
                    ? 'nav-tab-active'
                    : 'text-slate-300/85 hover:text-cyan-200 hover:bg-cyan-500/10 border-b-2 border-transparent'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>

        {/* Right Controls: Live Status, Notifications, User Profile, Clock */}
        <div className="flex items-center gap-3 shrink-0">
          <button
            onClick={() => navigate('/risk-assessment')}
            className="relative p-2 rounded-lg text-slate-300 hover:text-cyan-200 hover:bg-cyan-500/10 transition"
            title="Active Alerts"
          >
            <Bell className="h-4 w-4" />
            <span className="absolute top-1.5 right-1.5 h-2 w-2 rounded-full bg-red-500 shadow-[0_0_8px_#ef4444]" />
          </button>

          <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded-lg bg-navy-800/80 border border-cyan-500/25">
            <User className="h-3.5 w-3.5 text-cyan-300" />
            <span className="text-[11px] font-medium text-slate-200 max-w-[110px] truncate">
              {user ? user.name : 'Guest Analyst'}
            </span>
          </div>

          <div className="hidden md:block text-right leading-tight border-l border-cyan-500/20 pl-3">
            <div className="text-xs font-mono font-semibold text-white tracking-wider">{utcTime}</div>
            <div className="text-[10px] text-cyan-300/75">{utcDate}</div>
          </div>
        </div>
      </header>

      <div className="flex flex-1 min-h-0 relative">
        {/* Desktop Collapsible Research Sidebar (All 11 Modules) */}
        <aside
          className={`hidden lg:flex flex-col shrink-0 border-r border-cyan-500/20 bg-[#030a1b]/88 backdrop-blur-md transition-all duration-200 ${
            railExpanded ? 'w-60' : 'w-14'
          }`}
        >
          <div className="flex-1 py-3 flex flex-col gap-1 px-2 overflow-y-auto">
            {SIDEBAR_ITEMS.map((item) => {
              const Icon = item.icon
              const active = location.pathname === item.path
              return (
                <NavLink
                  key={item.path}
                  to={item.path}
                  title={item.label}
                  className={`flex items-center gap-3 rounded-lg px-2.5 py-2 text-xs font-medium transition-all ${
                    active
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/45 shadow-[0_0_12px_rgba(0,229,255,0.18)]'
                      : item.highlight
                      ? 'text-cyan-300/90 hover:bg-cyan-500/12 border border-transparent hover:border-cyan-500/25'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-white/5 border border-transparent'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  {railExpanded && <span className="truncate">{item.label}</span>}
                </NavLink>
              )
            })}
          </div>
          <div className="p-2 border-t border-cyan-500/20">
            <button
              onClick={handleLogout}
              title="Logout"
              className="w-full flex items-center gap-3 rounded-lg px-2.5 py-2 text-xs font-medium text-rose-300/90 hover:bg-rose-500/15 transition"
            >
              <LogOut className="h-4 w-4 shrink-0" />
              {railExpanded && <span>Logout</span>}
            </button>
          </div>
        </aside>

        {/* Mobile Drawer */}
        {sidebarOpen && (
          <div className="fixed inset-0 z-50 lg:hidden flex">
            <div className="fixed inset-0 bg-black/70 backdrop-blur-sm" onClick={() => setSidebarOpen(false)} />
            <div className="relative z-10 w-72 max-w-[85vw] bg-[#040d21] border-r border-cyan-500/35 flex flex-col p-4">
              <div className="flex items-center justify-between mb-5">
                <TrustFusionLogo size="sm" />
                <button onClick={() => setSidebarOpen(false)} className="text-slate-400 hover:text-white">
                  <X className="h-5 w-5" />
                </button>
              </div>
              <div className="flex-1 flex flex-col gap-1 overflow-y-auto">
                {SIDEBAR_ITEMS.map((item) => {
                  const Icon = item.icon
                  return (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      onClick={() => setSidebarOpen(false)}
                      className={({ isActive }) =>
                        `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium ${
                          isActive
                            ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/40'
                            : 'text-slate-300 hover:bg-white/5'
                        }`
                      }
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span>{item.label}</span>
                    </NavLink>
                  )
                })}
              </div>
              <button
                onClick={() => {
                  setSidebarOpen(false)
                  handleLogout()
                }}
                className="mt-4 flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium text-rose-300 hover:bg-rose-500/15"
              >
                <LogOut className="h-4 w-4" />
                <span>Logout</span>
              </button>
            </div>
          </div>
        )}

        {/* Main Content Viewport */}
        <main className="flex-1 min-w-0 p-3 sm:p-4 lg:p-5 overflow-x-hidden">
          {children}
        </main>
      </div>
    </div>
  )
}

export function PageHeader({ icon: Icon = Activity, title, subtitle, badge, actions }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-5">
      <div className="flex items-start gap-3">
        <div className="h-10 w-10 rounded-xl bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center shrink-0 shadow-[0_0_16px_rgba(0,229,255,0.2)]">
          <Icon className="h-5 w-5 text-cyan-300" />
        </div>
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-lg sm:text-xl font-bold tracking-tight text-white">{title}</h1>
            {badge}
          </div>
          {subtitle && <p className="text-xs sm:text-sm text-slate-400 mt-0.5">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function StatCard({ label, value, sublabel, icon: Icon = Gauge, accent = 'cyan' }) {
  const accentMap = {
    cyan: 'text-cyan-300 border-cyan-400/35 bg-cyan-500/10',
    red: 'text-red-400 border-red-400/35 bg-red-500/10',
    green: 'text-emerald-400 border-emerald-400/35 bg-emerald-500/10',
    amber: 'text-amber-300 border-amber-400/35 bg-amber-500/10',
    purple: 'text-purple-300 border-purple-400/35 bg-purple-500/10',
  }
  return (
    <div className="soc-panel p-4 flex items-center justify-between gap-3 transition">
      <div>
        <div className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">{label}</div>
        <div className="text-2xl font-bold text-white mt-1 tabular-nums">{value}</div>
        {sublabel && <div className="text-[11px] text-slate-400 mt-0.5">{sublabel}</div>}
      </div>
      <div className={`h-10 w-10 rounded-xl border flex items-center justify-center shrink-0 ${accentMap[accent] || accentMap.cyan}`}>
        <Icon className="h-5 w-5" />
      </div>
    </div>
  )
}
