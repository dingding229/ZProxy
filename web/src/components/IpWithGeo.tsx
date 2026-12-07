import { formatGeoLocation, formatGeoTooltip, useIpGeo } from '@/lib/ipgeo'
import { cn } from '@/lib/utils'

interface IpWithGeoProps {
  ip?: string | null
  className?: string
  geoClassName?: string
  /** 仅渲染归属地文本（用于已有独立 IP 列时的归属地列） */
  geoOnly?: boolean
}

export function IpWithGeo({ ip, className, geoClassName, geoOnly }: IpWithGeoProps) {
  const { data: geo } = useIpGeo(ip)
  const geoText = geo ? formatGeoLocation(geo) : ''
  const tooltip = geo ? formatGeoTooltip(geo) : undefined

  if (geoOnly) {
    if (!geoText) {
      return <span className={cn('text-muted-foreground', geoClassName)}>—</span>
    }
    return (
      <span
        className={cn('inline-block text-[12px] text-foreground-secondary', geoClassName)}
        title={tooltip}
      >
        {geoText}
      </span>
    )
  }

  if (!ip) {
    return <span className={cn('text-muted-foreground', className)}>—</span>
  }

  return (
    <span className={cn('inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5', className)}>
      <span className="tabular-mono">{ip}</span>
      {geoText && (
        <span
          className={cn(
            'rounded bg-muted px-1.5 py-0 text-[11px] font-normal text-muted-foreground',
            geoClassName,
          )}
          title={tooltip}
        >
          {geoText}
        </span>
      )}
    </span>
  )
}
