import { formatGeoLocation, formatGeoTooltip, isReservedNonPrivateIP, useIpGeo } from '@/lib/ipgeo'
import { TwoLineCell } from '@/components/ui/table'
import { cn } from '@/lib/utils'

interface IpWithGeoProps {
  ip?: string | null
  className?: string
  geoClassName?: string
  /** 仅渲染归属地文本（用于已有独立 IP 列时的归属地列） */
  geoOnly?: boolean
  /** 单行内联模式（用于标题栏、卡片内小字等非表格场景） */
  inline?: boolean
}

export function IpWithGeo({ ip, className, geoClassName, geoOnly, inline }: IpWithGeoProps) {
  const { data: geo } = useIpGeo(ip)
  const reserved = isReservedNonPrivateIP(ip)
  const geoText = reserved ? '保留地址' : geo ? formatGeoLocation(geo, ip) : ''
  const tooltip = reserved ? '保留 / 文档地址段' : geo ? formatGeoTooltip(geo, ip) : undefined

  if (geoOnly) {
    if (!geoText) {
      return <span className={cn('text-muted-foreground', geoClassName)}>—</span>
    }
    return (
      <span
        className={cn('block truncate text-[12px] text-foreground-secondary', geoClassName)}
        title={tooltip}
      >
        {geoText}
      </span>
    )
  }

  if (!ip) {
    return <span className={cn('text-muted-foreground', className)}>—</span>
  }

  if (inline) {
    return (
      <span className={cn('inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5', className)}>
        <span className="tabular-mono break-all">{ip}</span>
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

  return (
    <TwoLineCell
      className={className}
      primary={ip}
      primaryTitle={ip}
      primaryClassName="tabular-mono text-[12.5px] font-medium text-foreground"
      secondary={geoText || undefined}
      secondaryTitle={tooltip}
      secondaryClassName={geoClassName}
    />
  )
}
