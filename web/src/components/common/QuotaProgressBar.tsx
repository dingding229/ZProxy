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
    return (
      <div className={cn('tabular-mono text-[12px] text-muted-foreground', className)}>
        {usedBytes > 0 ? `${fmtBytes(usedBytes)} / 不限` : '不限量'}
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
          'tabular-mono flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5',
          compact ? 'text-[11px]' : 'text-[12px]',
        )}
      >
        <span className={isDanger ? 'font-semibold text-destructive' : 'text-foreground'}>
          {fmtBytes(usedBytes)} / {fmtBytes(quotaBytes)} ({usedPct.toFixed(1)}%)
        </span>
        {exceeded ? (
          <span className="font-semibold text-destructive">已超额</span>
        ) : willExceedBeforeReset ? (
          <span className="font-semibold text-destructive">
            预计重置前用完
            {estimatedExhaustedAt && estimatedExhaustedAt > 0
              ? ` (${fmtDateYMD(estimatedExhaustedAt)})`
              : ''}
          </span>
        ) : projectedBytes && projectedBytes > usedBytes && !compact ? (
          <span className="text-muted-foreground">
            预测周期末 {fmtBytes(projectedBytes)}
          </span>
        ) : null}
      </div>
    </div>
  )
}
