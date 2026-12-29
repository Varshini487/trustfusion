import { useEffect, useState } from 'react'
import { CheckCircle2, Database, Settings, User } from 'lucide-react'
import api, { API_BASE_URL, getErrorMessage } from '../api/client'
import { useAuth } from '../context/AuthContext'
import { PageHeader } from '../components/AppShell'

export default function SettingsPage() {
  const { user, updateProfile } = useAuth()
  const [name, setName] = useState(user?.name || '')
  const [org, setOrg] = useState(user?.organization || '')
  const [settings, setSettings] = useState({})
  const [health, setHealth] = useState(null)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    setName(user?.name || '')
    setOrg(user?.organization || '')
  }, [user])

  useEffect(() => {
    Promise.all([api.get('/api/settings'), api.get('/api/health')])
      .then(([sRes, hRes]) => {
        setSettings(sRes.data)
        setHealth(hRes.data)
      })
      .catch((err) => setError(getErrorMessage(err)))
  }, [])

  const saveProfile = async (e) => {
    e.preventDefault()
    setMsg('')
    setError('')
    try {
      await updateProfile(name, org)
      setMsg('Analyst profile updated successfully.')
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  const saveSettings = async (e) => {
    e.preventDefault()
    setMsg('')
    setError('')
    try {
      await api.put('/api/settings', { values: settings })
      setMsg('SOC platform configuration saved to SQLite.')
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  return (
    <div className="space-y-5 max-w-4xl">
      <PageHeader
        icon={Settings}
        title="Settings & User Profile"
        subtitle="Manage your analyst profile, backend API connectivity, and TrustFusion thresholds."
      />

      {msg && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/40 px-4 py-2.5 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4" />
          <span>{msg}</span>
        </div>
      )}
      {error && <div className="rounded-xl bg-red-500/15 border border-red-500/40 px-4 py-2.5 text-xs text-red-200">{error}</div>}

      {/* Backend Health Card */}
      <div className="soc-panel p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-emerald-500/15 border border-emerald-400/40 flex items-center justify-center">
            <Database className="h-5 w-5 text-emerald-400" />
          </div>
          <div>
            <div className="text-sm font-bold text-white">FastAPI Backend Connection</div>
            <div className="text-xs font-mono text-cyan-300">{API_BASE_URL}</div>
          </div>
        </div>
        <div className="text-xs text-right">
          <div className="text-emerald-300 font-bold uppercase">{health?.status || 'Connecting...'}</div>
          {health && (
            <div className="text-slate-400">
              {health.scans} scans &bull; {health.events} events &bull; {health.database}
            </div>
          )}
        </div>
      </div>

      {/* User Profile */}
      <form onSubmit={saveProfile} className="soc-panel p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-bold text-white">
          <User className="h-4 w-4 text-cyan-300" />
          <span>User Profile</span>
        </div>
        {!user ? (
          <p className="text-xs text-slate-400">Sign in to edit and persist your analyst profile details.</p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Full Name</label>
              <input value={name} onChange={(e) => setName(e.target.value)} className="tf-input" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Organization</label>
              <input value={org} onChange={(e) => setOrg(e.target.value)} className="tf-input" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Email</label>
              <input value={user.email} disabled className="tf-input opacity-60" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Role</label>
              <input value={user.role} disabled className="tf-input opacity-60" />
            </div>
          </div>
        )}
        {user && (
          <div className="flex justify-end">
            <button type="submit" className="tf-btn-primary px-5 py-2 text-xs">Save Profile</button>
          </div>
        )}
      </form>

      {/* Platform Threshold Settings */}
      <form onSubmit={saveSettings} className="soc-panel p-5 space-y-4">
        <h3 className="text-sm font-bold text-white">TrustFusion SOC Thresholds</h3>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Polling Interval (sec)</label>
            <input
              type="number"
              value={settings.polling_interval_sec || '15'}
              onChange={(e) => setSettings({ ...settings, polling_interval_sec: e.target.value })}
              className="tf-input"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Risk Alert Threshold (0–100)</label>
            <input
              type="number"
              value={settings.risk_alert_threshold || '70'}
              onChange={(e) => setSettings({ ...settings, risk_alert_threshold: e.target.value })}
              className="tf-input"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Conflict Warning (K)</label>
            <input
              type="number"
              step="0.05"
              value={settings.conflict_warning_threshold || '0.45'}
              onChange={(e) => setSettings({ ...settings, conflict_warning_threshold: e.target.value })}
              className="tf-input"
            />
          </div>
        </div>
        <div className="flex justify-end">
          <button type="submit" className="tf-btn-primary px-5 py-2 text-xs">Save Configuration</button>
        </div>
      </form>
    </div>
  )
}
