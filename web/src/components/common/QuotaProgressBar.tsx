import { cn } from '@/lib/utils'
import { fmtBytes } from '@/lib/format'
import { Progress } from '@/components/ui/progress'
import { fmtDateYMD } from './dateRange'

export interface QuotaProgressBarProps {
  usedBytes: number
  quotaBytes: number
  /** Projected total bytes by end of period (e.g. from 7-day average forecast) */
  projectedBytes?: number
  exceeded?: boolean
  willExceedBeforeReset?: boolean
  estimatedExhaustedAt?: number
  /** Compact mode for table rows / cards */
  compact?: boolean
  className?: string
}

export function QuotaProgressBar({
  usedBytes,
  quotaBytes,
  projectedBytes,
  exceeded = false,
  willExceedBeforeReset = false,
  estimatedExhaustedAt,
  compact = false,
  className,
}: QuotaProgressBarProps) {
  if (!quotaBytes || quotaBytes <= 0) {
    const label = usedBytes > 0 ? `${fmtBytes(usedBytes)} / 不限` : '不限量'
    return (
      <div
        className={cn(
          'tabular-mono text-muted-foreground',
          compact ? 'min-w-0 truncate text-[11px]' : 'text-[12px]',
          className,
        )}
        title={compact ? label : undefined}
      >
        {label}
      </div>
    )
  }

  const usedPct = Math.min(100, Math.max(0, (usedBytes / quotaBytes) * 100))
  const projTotal =
    projectedBytes !== undefined && projectedBytes > usedBytes ? projectedBytes : usedBytes
  const projPct = Math.min(100, Math.max(usedPct, (projTotal / quotaBytes) * 100))

  const isDanger = exceeded || usedPct >= 100 || willExceedBeforeReset || projTotal > quotaBytes
  const isWarn = !isDanger && usedPct >= 80

  return (
    <div className={cn('flex flex-col gap-1', className)}>
      <Progress
        value={usedPct}
        forecastValue={projPct > usedPct ? projPct : undefined}
        danger={isDanger}
        warn={isWarn}
        size={compact ? 'sm' : 'md'}
        className={compact ? 'min-w-[92px]' : undefined}
      />

      <div
        className={cn(
          'tabular-mono flex items-baseline justify-between gap-2',
          compact ? 'text-[11px]' : 'text-[12px]',
        )}
      >
        <span
          className={cn(
            'min-w-0 truncate whitespace-nowrap',
            isDanger ? 'font-semibold text-destructive' : 'text-foreground',
          )}
          title={`${fmtBytes(usedBytes)} / ${fmtBytes(quotaBytes)} (${usedPct.toFixed(1)}%)`}
        >
          {fmtBytes(usedBytes)} / {fmtBytes(quotaBytes)}
        </span>
        <span
          className={cn(
            'shrink-0 whitespace-nowrap font-medium',
            isDanger ? 'font-semibold text-destructive' : 'text-muted-foreground',
          )}
        >
          {usedPct.toFixed(1)}%
        </span>
      </div>
      {exceeded ? (
        <div className={cn('tabular-mono font-semibold text-destructive', compact ? 'text-[10.5px]' : 'text-[11.5px]')}>
          已超额
        </div>
      ) : willExceedBeforeReset ? (
        <div className={cn('tabular-mono font-semibold text-destructive', compact ? 'text-[10.5px]' : 'text-[11.5px]')}>
          预计重置前用完
          {estimatedExhaustedAt && estimatedExhaustedAt > 0
            ? ` (${fmtDateYMD(estimatedExhaustedAt)})`
            : ''}
        </div>
      ) : projectedBytes && projectedBytes > usedBytes && !compact ? (
        <div className="tabular-mono text-[11.5px] text-muted-foreground">
          预测周期末 {fmtBytes(projectedBytes)}
        </div>
      ) : null}
    </div>
  )
}
