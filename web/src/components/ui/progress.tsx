import { cn } from '@/lib/utils'

export function Progress({
  value,
  warn = false,
  className,
}: {
  value: number
  warn?: boolean
  className?: string
}) {
  const pct = Math.min(100, Math.max(0, Number.isFinite(value) ? value : 0))
  return (
    <div className={cn('h-1.5 w-full min-w-[52px] overflow-hidden rounded-full bg-accent', className)}>
      <div
        className={cn(
          'h-full rounded-full transition-[width] duration-150',
          warn ? 'bg-warning' : 'bg-primary',
        )}
        style={{ width: `${pct.toFixed(1)}%` }}
      />
    </div>
  )
}
