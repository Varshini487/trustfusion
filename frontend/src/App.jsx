import { Navigate, Route, Routes } from 'react-router-dom'
import AppShell from './components/AppShell'
import LandingPage from './pages/LandingPage'
import AuthPage from './pages/AuthPage'
import DashboardPage from './pages/DashboardPage'
import NetworkDetectionPage from './pages/NetworkDetectionPage'
import LogAnalysisPage from './pages/LogAnalysisPage'
import PromptInjectionPage from './pages/PromptInjectionPage'
import CTIIntelligencePage from './pages/CTIIntelligencePage'
import DynamicTrustPage from './pages/DynamicTrustPage'
import EvidenceFusionPage from './pages/EvidenceFusionPage'
import RiskAssessmentPage from './pages/RiskAssessmentPage'
import ReportsPage from './pages/ReportsPage'
import AssetsPage from './pages/AssetsPage'
import SettingsPage from './pages/SettingsPage'

function ShellPage({ children }) {
  return <AppShell>{children}</AppShell>
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/login" element={<AuthPage mode="login" />} />
      <Route path="/register" element={<AuthPage mode="register" />} />
      <Route path="/forgot-password" element={<AuthPage mode="forgot" />} />

      <Route path="/dashboard" element={<ShellPage><DashboardPage /></ShellPage>} />
      <Route path="/network" element={<ShellPage><NetworkDetectionPage /></ShellPage>} />
      <Route path="/logs" element={<ShellPage><LogAnalysisPage /></ShellPage>} />
      <Route path="/prompt-injection" element={<ShellPage><PromptInjectionPage /></ShellPage>} />
      <Route path="/intelligence" element={<ShellPage><CTIIntelligencePage /></ShellPage>} />
      <Route path="/trust-manager" element={<ShellPage><DynamicTrustPage /></ShellPage>} />
      <Route path="/fusion" element={<ShellPage><EvidenceFusionPage /></ShellPage>} />
      <Route path="/risk-assessment" element={<ShellPage><RiskAssessmentPage /></ShellPage>} />
      <Route path="/endpoints" element={<ShellPage><AssetsPage assetType="endpoint" /></ShellPage>} />
      <Route path="/cloud" element={<ShellPage><AssetsPage assetType="cloud" /></ShellPage>} />
      <Route path="/reports" element={<ShellPage><ReportsPage /></ShellPage>} />
      <Route path="/settings" element={<ShellPage><SettingsPage /></ShellPage>} />

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
