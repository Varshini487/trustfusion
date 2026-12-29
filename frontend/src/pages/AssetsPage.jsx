import { useEffect, useState } from 'react'
import { Cloud, Laptop, Server } from 'lucide-react'
import api, { getErrorMessage } from '../api/client'
import { PageHeader, StatCard } from '../components/AppShell'
import { DataModeBanner, SeverityBadge } from '../components/SeverityBadge'

export default function AssetsPage({ assetType = 'endpoint' }) {
  const [assets, setAssets] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    setLoading(true)
    api
      .get('/api/assets', { params: { asset_type: assetType } })
      .then((res) => setAssets(res.data.assets || []))
      .catch((err) => setError(getErrorMessage(err)))
      .finally(() => setLoading(false))
  }, [assetType])

  const isCloud = assetType === 'cloud'
  const protectedCount = assets.filter((a) => a.status === 'protected').length
  const atRiskCount = assets.filter((a) => a.status === 'at_risk').length

  return (
    <div className="space-y-5">
      <PageHeader
        icon={isCloud ? Cloud : Laptop}
        title={isCloud ? 'Cloud Systems Security' : 'Endpoint Security Monitoring'}
        subtitle={
          isCloud
            ? 'Container, IAM, API gateway, and database cluster telemetry posture.'
            : 'Workstation, laptop, and analyst host protection status.'
        }
        badge={<DataModeBanner mode="Demonstration Asset Inventory" />}
      />

      {error && <div className="text-xs text-red-300">{error}</div>}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <StatCard label="Total Monitored" value={assets.length} icon={Server} accent="cyan" />
        <StatCard label="Protected" value={protectedCount} sublabel="Healthy baseline" accent="green" />
        <StatCard label="At Risk" value={atRiskCount} sublabel="Needs review" accent={atRiskCount > 0 ? 'red' : 'green'} />
      </div>

      {loading ? (
        <div className="py-12 text-center text-cyan-200/75 text-sm">Loading inventory...</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {assets.map((a) => (
            <div key={a.id} className="soc-panel p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-white text-sm">{a.name}</span>
                <SeverityBadge severity={a.status === 'at_risk' ? 'High' : 'Safe'} />
              </div>
              <div className="text-xs text-slate-300">{a.os_or_service}</div>
              <div className="grid grid-cols-2 gap-2 text-[11px] pt-2 border-t border-cyan-500/15">
                <div>
                  <span className="text-slate-500 block">IP Address</span>
                  <span className="font-mono text-cyan-200">{a.ip_address}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Region</span>
                  <span className="text-slate-200">{a.region}</span>
                </div>
              </div>
              <div>
                <div className="flex justify-between text-[11px] mb-1">
                  <span className="text-slate-400">Risk Index</span>
                  <span className="font-mono text-white">{a.risk_score}/100</span>
                </div>
                <div className="h-1.5 rounded-full bg-navy-950 overflow-hidden">
                  <div
                    className={`h-full rounded-full ${a.risk_score >= 60 ? 'bg-red-500' : 'bg-emerald-400'}`}
                    style={{ width: `${a.risk_score}%` }}
                  />
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
