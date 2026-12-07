import { cn } from '@/lib/utils'

const FORECAST_STRIPE_BG =
  'repeating-linear-gradient(135deg, rgba(255,255,255,0.38) 0px, rgba(255,255,255,0.38) 4px, transparent 4px, transparent 8px)'

export function Progress({
  value,
  forecastValue,
  warn = false,
  danger = false,
  size = 'sm',
  className,
}: {
  value: number
  /** Optional projected percentage (0-100) rendered as a diagonal-striped extension */
  forecastValue?: number
  warn?: boolean
  danger?: boolean
  size?: 'sm' | 'md'
  className?: string
}) {
  const pct = Math.min(100, Math.max(0, Number.isFinite(value) ? value : 0))
  const projPct =
    forecastValue !== undefined && Number.isFinite(forecastValue)
      ? Math.min(100, Math.max(pct, forecastValue))
      : pct
  const forecastDelta = Math.max(0, projPct - pct)

  const solidColor = danger ? 'bg-destructive' : warn ? 'bg-warning' : 'bg-primary'
  const forecastColor = danger
    ? 'bg-destructive/55'
    : warn
      ? 'bg-warning/55'
      : 'bg-primary/45'

  return (
    <div
      role="progressbar"
      aria-valuenow={Math.round(pct)}
      aria-valuemin={0}
      aria-valuemax={100}
      className={cn(
        'relative w-full min-w-[52px] overflow-hidden rounded-full bg-accent',
        size === 'md' ? 'h-2.5' : 'h-1.5',
        className,
      )}
    >
      <div
        className={cn('absolute inset-y-0 left-0 rounded-full transition-[width] duration-150', solidColor)}
        style={{ width: `${pct.toFixed(1)}%` }}
      />
      {forecastDelta > 0.2 && (
        <div
          className={cn('absolute inset-y-0 transition-[width,left] duration-150', forecastColor)}
          style={{
            left: `${pct.toFixed(1)}%`,
            width: `${forecastDelta.toFixed(1)}%`,
            backgroundImage: FORECAST_STRIPE_BG,
          }}
        />
      )}
    </div>
  )
}
