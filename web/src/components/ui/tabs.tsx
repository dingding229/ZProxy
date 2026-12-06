import { cn } from '@/lib/utils'

export interface TabItem<T extends string = string> {
  value: T
  label: string
  badge?: string | number
}

export function Tabs<T extends string>({
  value,
  onChange,
  items,
  className,
}: {
  value: T
  onChange: (value: T) => void
  items: TabItem<T>[]
  className?: string
}) {
  return (
    <div
      role="tablist"
      className={cn('flex items-center gap-1 overflow-x-auto border-b border-border', className)}
    >
      {items.map((item) => {
        const active = item.value === value
        return (
          <button
            key={item.value}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(item.value)}
            className={cn(
              'inline-flex items-center gap-1.5 whitespace-nowrap border-b-2 px-3.5 py-2.5 text-[13px] transition-colors cursor-pointer',
              active
                ? 'border-primary font-semibold text-primary-ink'
                : 'border-transparent font-medium text-muted-foreground hover:text-foreground',
            )}
          >
            <span>{item.label}</span>
            {item.badge !== undefined && (
              <span className="tabular-mono rounded-full border border-border bg-muted px-1.5 py-0.5 text-[11px] leading-none text-muted-foreground">
                {item.badge}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}

export function SegmentedControl<T extends string>({
  value,
  onChange,
  items,
  className,
}: {
  value: T
  onChange: (value: T) => void
  items: TabItem<T>[]
  className?: string
}) {
  return (
    <div
      className={cn(
        'inline-flex items-center rounded-[6px] border border-border bg-muted p-0.5',
        className,
      )}
    >
      {items.map((item) => {
        const active = item.value === value
        return (
          <button
            key={item.value}
            type="button"
            onClick={() => onChange(item.value)}
            className={cn(
              'whitespace-nowrap rounded-[4px] px-2.5 py-1 text-[12px] font-medium transition-colors cursor-pointer',
              active
                ? 'bg-card text-foreground shadow-[var(--shadow-card)]'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            {item.label}
          </button>
        )
      })}
    </div>
  )
}
