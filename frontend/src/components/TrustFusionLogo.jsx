import { Shield } from 'lucide-react'

export default function TrustFusionLogo({ size = 'md', showSubtitle = true }) {
  const boxSize = size === 'lg' ? 'h-12 w-12' : size === 'sm' ? 'h-8 w-8' : 'h-10 w-10'
  const iconSize = size === 'lg' ? 'h-6 w-6' : size === 'sm' ? 'h-4 w-4' : 'h-5 w-5'
  const titleSize = size === 'lg' ? 'text-2xl' : size === 'sm' ? 'text-base' : 'text-lg'

  return (
    <div className="flex items-center gap-3 select-none">
      <div
        className={`relative ${boxSize} rounded-xl bg-gradient-to-br from-cyan-400/25 via-blue-600/35 to-indigo-700/30 border border-cyan-400/60 flex items-center justify-center shadow-[0_0_20px_rgba(0,229,255,0.35)]`}
      >
        <Shield className={`${iconSize} text-cyan-300 drop-shadow-[0_0_8px_rgba(0,229,255,0.9)]`} strokeWidth={2} />
        <span className="absolute text-[9px] font-extrabold text-white tracking-tighter mt-[1px]">AI</span>
      </div>
      <div className="leading-tight">
        <div className={`${titleSize} font-bold tracking-tight text-white flex items-center gap-1`}>
          <span>Trust</span>
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-300 to-blue-400">
            Fusion
          </span>
        </div>
        {showSubtitle && (
          <div className="text-[10px] tracking-[0.06em] text-cyan-300/75 font-medium">
            Dynamic Trust-Weighted AI SOC
          </div>
        )}
      </div>
    </div>
  )
}
