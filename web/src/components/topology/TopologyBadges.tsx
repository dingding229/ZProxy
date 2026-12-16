import { AlertCircle, AlertTriangle, CheckCircle2, HelpCircle, PauseCircle } from 'lucide-react'
import type { TopologyLinkStatus } from '@/api/topology'
import { getLinkStatusLabel } from '@/lib/topology/graph'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'

function linkStatusBadgeVariant(
  status: TopologyLinkStatus,
): 'success' | 'warning' | 'destructive' | 'default' {
  if (status === 'ok') return 'success'
  if (status === 'degraded') return 'warning'
  if (status === 'down') return 'destructive'
  return 'default'
}

export function LinkStatusBadge({
  status,
  reason,
  compact = false,
  className,
}: {
  status: TopologyLinkStatus
  reason?: string | null
  compact?: boolean
  className?: string
}) {
  const Icon =
    status === 'ok'
      ? CheckCircle2
      : status === 'degraded'
        ? AlertTriangle
        : status === 'down'
          ? AlertCircle
          : status === 'disabled'
            ? PauseCircle
            : HelpCircle

  return (
    <Badge
      variant={linkStatusBadgeVariant(status)}
      className={cn(compact && 'px-1.5 py-0 text-[11px]', className)}
    >
      <Icon className={compact ? 'size-3 shrink-0' : 'size-3.5 shrink-0'} aria-hidden="true" />
      <span>{getLinkStatusLabel(status, reason)}</span>
    </Badge>
  )
}

export function CountryFlagIcon({ code, className }: { code?: string | null; className?: string }) {
  const cc = (code ?? '').trim().toUpperCase()
  if (!cc || cc === 'UNK' || cc === 'ZZ') return null
  const baseCls = cn(
    'inline-block h-[10px] w-[14px] shrink-0 rounded-[2px] shadow-[0_0_0_1px_rgba(128,128,128,0.25)]',
    className,
  )

  if (cc === 'CN') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="12" fill="#de2910" />
        <circle cx="4.2" cy="3.8" r="1.4" fill="#ffde00" />
      </svg>
    )
  }
  if (cc === 'HK') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="12" fill="#de2910" />
        <circle cx="9" cy="6" r="2.6" fill="#fff" />
        <circle cx="9" cy="6" r="1.2" fill="#de2910" />
      </svg>
    )
  }
  if (cc === 'SG') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="6" fill="#ef3340" />
        <rect y="6" width="18" height="6" fill="#fff" />
        <circle cx="4.5" cy="3" r="1.6" fill="#fff" />
        <circle cx="5.2" cy="3" r="1.3" fill="#ef3340" />
      </svg>
    )
  }
  if (cc === 'JP') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="12" fill="#fff" />
        <circle cx="9" cy="6" r="3.2" fill="#bc002d" />
      </svg>
    )
  }
  if (cc === 'US') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="12" fill="#fff" />
        <rect y="0" width="18" height="2" fill="#b22234" />
        <rect y="4" width="18" height="2" fill="#b22234" />
        <rect y="8" width="18" height="2" fill="#b22234" />
        <rect width="8" height="6" fill="#3c3b6e" />
      </svg>
    )
  }
  if (cc === 'TW') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="12" fill="#fe0000" />
        <rect width="8.5" height="6" fill="#000095" />
        <circle cx="4.2" cy="3" r="1.6" fill="#fff" />
      </svg>
    )
  }
  if (cc === 'DE') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="4" fill="#111" />
        <rect y="4" width="18" height="4" fill="#dd0000" />
        <rect y="8" width="18" height="4" fill="#ffce00" />
      </svg>
    )
  }
  if (cc === 'GB' || cc === 'UK') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="12" fill="#012169" />
        <rect x="7.5" width="3" height="12" fill="#fff" />
        <rect y="4.5" width="18" height="3" fill="#fff" />
        <rect x="8.2" width="1.6" height="12" fill="#c8102e" />
        <rect y="5.2" width="18" height="1.6" fill="#c8102e" />
      </svg>
    )
  }
  if (cc === 'KR') {
    return (
      <svg className={baseCls} viewBox="0 0 18 12" aria-hidden="true">
        <rect width="18" height="12" fill="#fff" />
        <circle cx="9" cy="6" r="2.8" fill="#cd2e3a" />
        <path d="M6.2 6 A2.8 2.8 0 0 0 11.8 6 Z" fill="#0047a0" />
      </svg>
    )
  }

  return (
    <span
      className="tabular-mono inline-flex h-[14px] items-center rounded-[3px] border border-border bg-muted px-1 text-[9.5px] font-semibold leading-none text-muted-foreground"
      aria-hidden="true"
    >
      {cc.slice(0, 2)}
    </span>
  )
}
