import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export function Tooltip({
  content,
  children,
  side = 'top',
  className,
}: {
  content: string
  children: ReactNode
  side?: 'top' | 'right' | 'bottom'
  className?: string
}) {
  const pos =
    side === 'right'
      ? 'left-full top-1/2 ml-2 -translate-y-1/2'
      : side === 'bottom'
        ? 'left-1/2 top-full mt-1.5 -translate-x-1/2'
        : 'bottom-full left-1/2 mb-1.5 -translate-x-1/2'

  return (
    <span className={cn('group/tip relative inline-flex', className)}>
      {children}
      <span
        role="tooltip"
        className={cn(
          'pointer-events-none invisible absolute z-50 whitespace-nowrap rounded-[6px] bg-foreground px-2.5 py-1 text-[12px] font-medium text-card opacity-0 shadow-[var(--shadow-popover)] transition-opacity duration-150 group-hover/tip:visible group-hover/tip:opacity-100',
          pos,
        )}
      >
        {content}
      </span>
    </span>
  )
}
