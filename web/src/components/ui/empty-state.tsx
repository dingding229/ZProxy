import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export function EmptyState({
  icon,
  title,
  description,
  action,
  compact = false,
  className,
}: {
  icon?: ReactNode
  title: string
  description?: string
  action?: ReactNode
  compact?: boolean
  className?: string
}) {
  return (
    <div
      className={cn(
        'flex flex-col items-center justify-center text-center',
        compact ? 'gap-1.5 px-4 py-6' : 'gap-2.5 px-6 py-12',
        className,
      )}
    >
      {icon && (
        <div
          className={cn(
            'flex items-center justify-center rounded-[12px] bg-primary-soft text-primary',
            compact ? 'size-9 [&_svg]:size-[18px]' : 'size-12 [&_svg]:size-[22px]',
          )}
        >
          {icon}
        </div>
      )}
      <div className={cn(compact ? 'text-[13px] font-medium text-muted-foreground' : 'text-[15px] font-bold text-foreground')}>
        {title}
      </div>
      {description && (
        <p className={cn('m-0 max-w-[440px] text-muted-foreground', compact ? 'text-[12px]' : 'text-[13px]')}>
          {description}
        </p>
      )}
      {action && <div className="mt-1.5 flex items-center gap-2">{action}</div>}
    </div>
  )
}
