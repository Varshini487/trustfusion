import { useMemo, useState } from 'react'
import { AlertTriangle, Lock, Shield, ShieldCheck } from 'lucide-react'

// Simplified stylized continent polygons for a glowing dot-matrix SOC world map (equirectangular 1000x380)
const CONTINENT_PATHS = [
  // North America
  'M88,68 L138,52 L195,58 L242,74 L270,104 L250,132 L222,155 L208,188 L194,205 L178,195 L164,174 L145,160 L124,132 L100,115 L84,92 Z',
  // Greenland
  'M282,36 L332,30 L348,54 L318,74 L288,62 Z',
  // South America
  'M214,212 L254,218 L286,246 L296,278 L272,324 L254,358 L236,356 L224,312 L212,268 L206,232 Z',
  // Europe
  'M442,66 L488,54 L538,56 L562,82 L542,108 L512,118 L478,118 L448,108 L438,88 Z',
  // UK
  'M426,76 L438,74 L440,94 L428,96 Z',
  // Africa
  'M444,130 L506,128 L552,152 L566,192 L554,242 L528,288 L496,304 L478,274 L466,226 L442,194 L434,158 Z',
  // Asia
  'M542,58 L628,46 L724,52 L808,68 L852,96 L824,138 L788,162 L752,188 L718,208 L688,192 L666,162 L636,184 L608,168 L566,158 L544,124 Z',
  // Japan
  'M832,124 L848,118 L852,144 L836,152 Z',
  // SE Asia islands
  'M726,216 L768,214 L782,232 L734,234 Z',
  // Australia
  'M766,262 L836,256 L868,284 L860,322 L818,334 L774,314 L758,288 Z',
]

function project(lat, lon) {
  const x = ((lon + 180) / 360) * 1000
  const y = ((90 - lat) / 180) * 380
  return { x: Math.max(40, Math.min(960, x)), y: Math.max(30, Math.min(350, y)) }
}

const HUB = { x: 500, y: 215 } // Central hub over TrustFusion shield nexus

export default function GlobalThreatMap({ points = [], vectorFilter, onVectorFilterChange, overallRisk = 58 }) {
  const [hovered, setHovered] = useState(null)

  const projectedPoints = useMemo(
    () =>
      points.map((p) => {
        const coords = project(p.lat ?? 30, p.lon ?? 0)
        return { ...p, x: coords.x, y: coords.y }
      }),
    [points]
  )

  const colorForSev = (sev) => {
    if (sev === 'Critical') return '#ef4444'
    if (sev === 'High') return '#f97316'
    if (sev === 'Medium') return '#eab308'
    return '#22c55e'
  }

  return (
    <div className="soc-panel soc-corner-glow relative overflow-hidden p-4 flex flex-col justify-between min-h-[370px] lg:min-h-[410px]">
      {/* Header Row */}
      <div className="flex items-center justify-between gap-3 z-10">
        <div>
          <h2 className="text-sm font-bold tracking-[0.1em] uppercase text-white">
            Global Threat Map
          </h2>
          <p className="text-[11px] text-cyan-300/70">Real-time Attack Visualization &bull; TrustFusion Sensor Mesh</p>
        </div>
        <select
          value={vectorFilter}
          onChange={(e) => onVectorFilterChange(e.target.value)}
          className="bg-navy-800/90 border border-cyan-400/35 text-xs text-cyan-100 rounded-lg px-3 py-1.5 outline-none focus:border-cyan-400 cursor-pointer"
        >
          <option value="All">All Threats</option>
          <option value="Malware">Malware</option>
          <option value="Phishing">Phishing</option>
          <option value="Exploits">Exploits</option>
          <option value="Unauthorized Access">Unauthorized Access</option>
          <option value="Other">Other</option>
        </select>
      </div>

      {/* World Map + Circuitry SVG */}
      <div className="relative flex-1 flex items-center justify-center mt-1">
        <svg
          viewBox="0 0 1000 390"
          className="w-full h-full max-h-[310px] select-none"
          preserveAspectRatio="xMidYMid meet"
        >
          <defs>
            <pattern id="dotGrid" x="0" y="0" width="8" height="8" patternUnits="userSpaceOnUse">
              <circle cx="2" cy="2" r="1.25" fill="#1d9bf0" fillOpacity="0.65" />
            </pattern>
            <radialGradient id="redHotspot" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#ff4d4f" stopOpacity="0.95" />
              <stop offset="40%" stopColor="#ef4444" stopOpacity="0.45" />
              <stop offset="100%" stopColor="#ef4444" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="orangeHotspot" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#fb923c" stopOpacity="0.9" />
              <stop offset="50%" stopColor="#f97316" stopOpacity="0.35" />
              <stop offset="100%" stopColor="#f97316" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="shieldAura" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#00e5ff" stopOpacity="0.45" />
              <stop offset="55%" stopColor="#0284c7" stopOpacity="0.16" />
              <stop offset="100%" stopColor="#0284c7" stopOpacity="0" />
            </radialGradient>
            <linearGradient id="beamGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#00e5ff" stopOpacity="0" />
              <stop offset="50%" stopColor="#00e5ff" stopOpacity="0.65" />
              <stop offset="100%" stopColor="#00e5ff" stopOpacity="0" />
            </linearGradient>
          </defs>

          {/* Subtle horizontal latitude lines */}
          {[75, 145, 215, 285].map((y) => (
            <line
              key={y}
              x1="20"
              y1={y}
              x2="980"
              y2={y}
              stroke="#0ea5e9"
              strokeOpacity="0.1"
              strokeDasharray="4 6"
            />
          ))}

          {/* Dot-matrix glowing continents */}
          {CONTINENT_PATHS.map((d, i) => (
            <g key={i}>
              <path d={d} fill="rgba(14, 116, 224, 0.14)" stroke="#0ea5e9" strokeOpacity="0.45" strokeWidth="1" />
              <path d={d} fill="url(#dotGrid)" opacity="0.88" />
            </g>
          ))}

          {/* Circuit board connector traces radiating from center shield */}
          <g stroke="#00e5ff" strokeOpacity="0.32" strokeWidth="1.4" fill="none">
            <path d="M500,268 L500,320 L380,355 L260,355" className="animate-dash-flow" />
            <path d="M500,268 L500,320 L620,355 L740,355" className="animate-dash-flow" />
            <path d="M405,270 L280,270 L220,315 L95,315" />
            <path d="M595,270 L720,270 L780,315 L905,315" />
            <path d="M390,255 L240,255 L170,220 L25,220" />
            <path d="M610,255 L760,255 L830,220 L975,220" />
          </g>

          {/* Horizontal energy beam across shield */}
          <rect x="60" y="254" width="880" height="3" fill="url(#beamGrad)" opacity="0.8" />

          {/* Animated attack arcs connecting threat markers to center */}
          {projectedPoints.slice(0, 10).map((p) => {
            const mx = (p.x + HUB.x) / 2
            const my = Math.min(p.y, HUB.y) - 45
            return (
              <path
                key={`arc-${p.id}`}
                d={`M${p.x},${p.y} Q${mx},${my} ${HUB.x},${HUB.y + 42}`}
                fill="none"
                stroke={colorForSev(p.severity)}
                strokeOpacity="0.55"
                strokeWidth="1.4"
                className="animate-dash-flow"
              />
            )
          })}

          {/* Threat Hotspots */}
          {projectedPoints.map((p) => {
            const col = colorForSev(p.severity)
            const isCrit = p.severity === 'Critical'
            const isHigh = p.severity === 'High'
            return (
              <g
                key={p.id}
                transform={`translate(${p.x}, ${p.y})`}
                className="cursor-pointer"
                onMouseEnter={() => setHovered(p)}
                onMouseLeave={() => setHovered(null)}
              >
                <circle r={isCrit ? 28 : isHigh ? 20 : 12} fill={isCrit ? 'url(#redHotspot)' : 'url(#orangeHotspot)'} />
                <circle r={isCrit ? 5.5 : 4.2} fill={col} stroke="#ffffff" strokeWidth="1" />
                {(isCrit || isHigh) && (
                  <circle r="10" fill="none" stroke={col} strokeWidth="1.2" opacity="0.7">
                    <animate attributeName="r" from="5" to="22" dur="2.1s" repeatCount="indefinite" />
                    <animate attributeName="opacity" from="0.9" to="0" dur="2.1s" repeatCount="indefinite" />
                  </circle>
                )}
              </g>
            )
          })}

          {/* Central Shield Aura */}
          <circle cx="500" cy="256" r="108" fill="url(#shieldAura)" />
        </svg>

        {/* Central Glowing Cybersecurity Shield & Lock */}
        <div className="pointer-events-none absolute bottom-12 left-1/2 -translate-x-1/2 flex flex-col items-center">
          <div className="relative flex items-center justify-center h-32 w-32 sm:h-36 sm:w-36">
            {/* Spinning outer rings */}
            <div className="absolute inset-0 rounded-full border-2 border-cyan-400/50 border-t-transparent animate-spin-slow shadow-[0_0_28px_rgba(0,229,255,0.35)]" />
            <div className="absolute inset-2.5 rounded-full border border-dashed border-blue-400/65 animate-spin-reverse" />
            <div className="absolute inset-5 rounded-full border-2 border-cyan-300/75 shadow-[inset_0_0_24px_rgba(0,229,255,0.45),0_0_26px_rgba(0,229,255,0.45)] bg-navy-900/75 backdrop-blur-sm flex items-center justify-center">
              <div className="relative flex items-center justify-center">
                <Shield
                  className="h-14 w-14 text-cyan-300 fill-cyan-400/20 drop-shadow-[0_0_16px_rgba(0,229,255,0.95)]"
                  strokeWidth={1.6}
                />
                <Lock className="h-6 w-6 text-white absolute mt-0.5 drop-shadow-[0_0_8px_rgba(255,255,255,0.9)]" />
              </div>
            </div>
          </div>

          {/* Floating mini warning triangles left & right */}
          <AlertTriangle className="hidden sm:block absolute -left-24 top-8 h-5 w-5 text-red-400 drop-shadow-[0_0_10px_rgba(239,68,68,0.85)] animate-pulse-slow" />
          <AlertTriangle className="hidden sm:block absolute -right-24 top-8 h-5 w-5 text-red-400 drop-shadow-[0_0_10px_rgba(239,68,68,0.85)] animate-pulse-slow" />
        </div>

        {/* Hover Tooltip */}
        {hovered && (
          <div className="absolute top-2 left-2 z-20 max-w-xs bg-navy-950/95 border border-cyan-400/50 rounded-xl p-3 shadow-2xl pointer-events-none">
            <div className="flex items-center gap-2 mb-1">
              <span
                className="inline-block h-2 w-2 rounded-full"
                style={{ background: colorForSev(hovered.severity) }}
              />
              <span className="text-[11px] font-bold uppercase tracking-wider text-white">
                {hovered.severity} &bull; {hovered.vector}
              </span>
            </div>
            <p className="text-xs font-semibold text-cyan-100">{hovered.title}</p>
            <p className="text-[10px] text-slate-400 mt-1">
              Source: {hovered.source} &bull; {hovered.region} {hovered.mitre_id ? `• ${hovered.mitre_id}` : ''}
            </p>
          </div>
        )}
      </div>

      {/* Bottom Status Pill */}
      <div className="flex justify-center z-10 mt-2">
        <div className="inline-flex items-center gap-2.5 px-5 py-2 rounded-xl bg-emerald-950/65 border border-emerald-400/55 shadow-[0_0_24px_rgba(16,185,129,0.28)]">
          <ShieldCheck className="h-5 w-5 text-emerald-400 shrink-0" />
          <div className="leading-tight text-center">
            <div className="text-xs font-bold tracking-[0.1em] text-emerald-300 uppercase">
              {overallRisk >= 80 ? 'Elevated Alert — Review Active' : 'System Protected'}
            </div>
            <div className="text-[9.5px] tracking-[0.06em] text-emerald-200/80 uppercase">
              Multi-Agent Trust Fusion Active &bull; Risk Score {overallRisk}/100
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
