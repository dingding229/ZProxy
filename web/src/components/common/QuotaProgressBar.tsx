import { cn } from '@/lib/utils'
import { fmtBytes } from '@/lib/format'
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

const STRIPE_BG =
  'repeating-linear-gradient(135deg, rgba(255,255,255,0.38) 0px, rgba(255,255,255,0.38) 4px, transparent 4px, transparent 8px)'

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
  const forecastDeltaPct = Math.max(0, projPct - usedPct)

  const isDanger = exceeded || usedPct >= 100 || willExceedBeforeReset || projTotal > quotaBytes
  const isWarn = !isDanger && usedPct >= 80

  const solidColor = isDanger
    ? 'bg-destructive'
    : isWarn
      ? 'bg-warning'
      : 'bg-primary'

  const forecastColor = isDanger
    ? 'bg-destructive/55'
    : isWarn
      ? 'bg-warning/55'
      : 'bg-primary/45'

  return (
    <div className={cn('flex flex-col gap-1', className)}>
      <div
        className={cn(
          'relative w-full overflow-hidden rounded-full bg-accent',
          compact ? 'h-1.5 min-w-[92px]' : 'h-2.5',
        )}
        role="progressbar"
        aria-valuenow={Math.round(usedPct)}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        {/* Solid used segment */}
        <div
          className={cn('absolute inset-y-0 left-0 transition-[width] duration-150', solidColor)}
          style={{ width: `${usedPct.toFixed(1)}%` }}
        />
        {/* Diagonal-striped forecast segment */}
        {forecastDeltaPct > 0.2 && (
          <div
            className={cn('absolute inset-y-0 transition-[width,left] duration-150', forecastColor)}
            style={{
              left: `${usedPct.toFixed(1)}%`,
              width: `${forecastDeltaPct.toFixed(1)}%`,
              backgroundImage: STRIPE_BG,
            }}
          />
        )}
      </div>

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
