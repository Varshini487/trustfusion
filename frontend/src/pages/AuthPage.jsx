import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  Shield,
  User,
} from 'lucide-react'
import AnimatedNetworkCanvas from '../components/AnimatedNetworkCanvas'
import TrustFusionLogo from '../components/TrustFusionLogo'
import { useAuth } from '../context/AuthContext'
import api, { getErrorMessage } from '../api/client'

export default function AuthPage({ mode = 'login' }) {
  const navigate = useNavigate()
  const { login, register } = useAuth()

  const [name, setName] = useState('')
  const [organization, setOrganization] = useState('TrustFusion Research Lab')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [resetToken, setResetToken] = useState('')
  const [devIssuedToken, setDevIssuedToken] = useState('')
  const [showPw, setShowPw] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const handleLogin = async (e) => {
    e.preventDefault()
    setError('')
    setSubmitting(true)
    try {
      await login(email, password)
      navigate('/dashboard')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const handleRegister = async (e) => {
    e.preventDefault()
    setError('')
    if (password.length < 6) {
      setError('Password must be at least 6 characters.')
      return
    }
    setSubmitting(true)
    try {
      await register(name, email, password, organization)
      navigate('/dashboard')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const handleForgot = async (e) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setSubmitting(true)
    try {
      const res = await api.post('/api/auth/forgot-password', { email })
      setSuccess(res.data.message)
      if (res.data.dev_reset_token) {
        setDevIssuedToken(res.data.dev_reset_token)
        setResetToken(res.data.dev_reset_token)
      }
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const handleReset = async (e) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setSubmitting(true)
    try {
      const res = await api.post('/api/auth/reset-password', {
        email,
        token: resetToken,
        new_password: password,
      })
      setSuccess(res.data.message)
      setDevIssuedToken('')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const fillDemo = () => {
    setEmail('analyst@trustfusion.ai')
    setPassword('TrustFusion@2026')
    setError('')
  }

  return (
    <div className="min-h-screen relative flex items-center justify-center p-4 bg-[#020612] overflow-hidden">
      {/* Animated Cybersecurity Background */}
      <div className="fixed inset-0 z-0">
        <AnimatedNetworkCanvas nodeCount={54} opacity={0.7} />
      </div>
      <div className="fixed inset-0 z-0 bg-[radial-gradient(circle_at_50%_40%,rgba(0,212,255,0.16),transparent_55%),radial-gradient(circle_at_15%_85%,rgba(124,58,237,0.18),transparent_50%)] pointer-events-none" />

      <div className="relative z-10 w-full max-w-md">
        <Link
          to="/"
          className="inline-flex items-center gap-1.5 text-xs text-cyan-300/80 hover:text-cyan-200 mb-4 transition"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back to TrustFusion Home</span>
        </Link>

        {/* Glassmorphism Card */}
        <div className="soc-panel soc-corner-glow p-7 sm:p-8 shadow-[0_0_50px_rgba(0,180,255,0.18)]">
          <div className="flex flex-col items-center text-center mb-6">
            <div className="relative mb-3">
              <div className="h-14 w-14 rounded-2xl bg-gradient-to-br from-cyan-400/25 via-blue-600/35 to-purple-600/25 border border-cyan-400/60 flex items-center justify-center shadow-[0_0_28px_rgba(0,229,255,0.4)]">
                <Shield className="h-7 w-7 text-cyan-300" />
              </div>
              <span className="absolute -bottom-1 -right-1 h-4 w-4 rounded-full bg-emerald-400 border-2 border-[#040c1f]" />
            </div>
            <TrustFusionLogo size="sm" showSubtitle={false} />
            <h1 className="text-xl font-bold text-white mt-3">
              {mode === 'login'
                ? 'SOC Analyst Sign In'
                : mode === 'register'
                ? 'Create Analyst Account'
                : 'Reset Access Password'}
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              {mode === 'login'
                ? 'Authenticate with the TrustFusion FastAPI backend'
                : mode === 'register'
                ? 'Register for multi-agent risk & trust analysis'
                : 'Request a secure local reset code'}
            </p>
          </div>

          {error && (
            <div className="mb-4 flex items-start gap-2 rounded-xl bg-red-500/15 border border-red-500/40 px-3.5 py-2.5 text-xs text-red-200">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-red-400" />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div className="mb-4 flex items-start gap-2 rounded-xl bg-emerald-500/15 border border-emerald-500/40 px-3.5 py-2.5 text-xs text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-emerald-400" />
              <span>{success}</span>
            </div>
          )}

          {/* LOGIN FORM */}
          {mode === 'login' && (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
                <div className="relative">
                  <Mail className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-400/70" />
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@trustfusion.ai"
                    className="tf-input pl-10"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-medium text-slate-300">Password</label>
                  <Link to="/forgot-password" className="text-[11px] text-cyan-300 hover:text-cyan-200">
                    Forgot password?
                  </Link>
                </div>
                <div className="relative">
                  <Lock className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-400/70" />
                  <input
                    type={showPw ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="tf-input pl-10 pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-cyan-200"
                    aria-label={showPw ? 'Hide password' : 'Show password'}
                  >
                    {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <button type="submit" disabled={submitting} className="tf-btn-primary w-full py-2.5 text-sm">
                {submitting ? 'Authenticating...' : 'Sign In to SOC'}
              </button>

              <button
                type="button"
                onClick={fillDemo}
                className="tf-btn-ghost w-full py-2 text-xs font-medium"
              >
                Use Seeded Demo Account Credentials
              </button>
            </form>
          )}

          {/* REGISTER FORM */}
          {mode === 'register' && (
            <form onSubmit={handleRegister} className="space-y-3.5">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
                <div className="relative">
                  <User className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-400/70" />
                  <input
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Dr. A. Sharma"
                    className="tf-input pl-10"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Organization / Lab</label>
                <input
                  type="text"
                  required
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  className="tf-input"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Email Address</label>
                <div className="relative">
                  <Mail className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-400/70" />
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@university.edu"
                    className="tf-input pl-10"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
                <div className="relative">
                  <Lock className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-400/70" />
                  <input
                    type={showPw ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Minimum 6 characters"
                    className="tf-input pl-10 pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-cyan-200"
                  >
                    {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <button type="submit" disabled={submitting} className="tf-btn-primary w-full py-2.5 text-sm mt-2">
                {submitting ? 'Creating Account...' : 'Create Account'}
              </button>
            </form>
          )}

          {/* FORGOT / RESET PASSWORD FORM */}
          {mode === 'forgot' && (
            <div className="space-y-4">
              {!devIssuedToken ? (
                <form onSubmit={handleForgot} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Registered Email</label>
                    <div className="relative">
                      <Mail className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-400/70" />
                      <input
                        type="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="analyst@trustfusion.ai"
                        className="tf-input pl-10"
                      />
                    </div>
                  </div>
                  <button type="submit" disabled={submitting} className="tf-btn-primary w-full py-2.5 text-sm">
                    {submitting ? 'Generating Code...' : 'Request Reset Code'}
                  </button>
                </form>
              ) : (
                <form onSubmit={handleReset} className="space-y-3.5">
                  <div className="rounded-lg bg-cyan-500/10 border border-cyan-400/30 p-3 text-[11px] text-cyan-200">
                    Local Dev Reset Code: <strong className="font-mono text-white">{devIssuedToken}</strong>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">Reset Code</label>
                    <div className="relative">
                      <KeyRound className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-400/70" />
                      <input
                        type="text"
                        required
                        value={resetToken}
                        onChange={(e) => setResetToken(e.target.value)}
                        className="tf-input pl-10 font-mono"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">New Password</label>
                    <input
                      type={showPw ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Minimum 6 characters"
                      className="tf-input"
                    />
                  </div>
                  <button type="submit" disabled={submitting} className="tf-btn-primary w-full py-2.5 text-sm">
                    {submitting ? 'Updating...' : 'Set New Password'}
                  </button>
                </form>
              )}
            </div>
          )}

          {/* Switch Mode Links */}
          <div className="mt-6 pt-4 border-t border-cyan-500/20 text-center text-xs text-slate-400">
            {mode === 'login' ? (
              <>
                Don&apos;t have an account?{' '}
                <Link to="/register" className="text-cyan-300 font-semibold hover:text-cyan-200">
                  Register now
                </Link>
              </>
            ) : (
              <>
                Already have an account?{' '}
                <Link to="/login" className="text-cyan-300 font-semibold hover:text-cyan-200">
                  Sign in
                </Link>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
