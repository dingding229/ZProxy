import type { HTMLAttributes, ReactNode } from 'react'
import { cn } from '@/lib/utils'

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        'min-w-0 rounded-[10px] border border-border bg-card text-card-foreground shadow-[var(--shadow-card)]',
        className,
      )}
      {...props}
    />
  )
}

export function CardHeader({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        'flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3 md:px-5 md:py-3.5',
        className,
      )}
      {...props}
    />
  )
}

export function CardTitle({ className, ...props }: HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h2
      className={cn('m-0 text-[15px] font-semibold tracking-[-0.01em] text-foreground', className)}
      {...props}
    />
  )
}

export function CardDescription({ className, ...props }: HTMLAttributes<HTMLParagraphElement>) {
  return <p className={cn('mt-0.5 text-[12px] text-muted-foreground', className)} {...props} />
}

export function CardContent({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('p-4 md:p-5', className)} {...props} />
}

export function CardFooter({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('flex items-center justify-between gap-3 border-t border-border px-4 py-3 md:px-5', className)}
      {...props}
    />
  )
}

export function KpiCard({
  label,
  badge,
  value,
  meta,
  className,
}: {
  label: string
  badge?: ReactNode
  value: ReactNode
  meta?: ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        'flex min-w-0 flex-col gap-1.5 rounded-[10px] border border-border bg-card px-3.5 py-3 shadow-[var(--shadow-card)] md:px-5 md:py-4',
        className,
      )}
    >
      <div className="flex items-center justify-between gap-2 text-[12px] font-medium text-muted-foreground">
        <span className="whitespace-nowrap">{label}</span>
        {badge}
      </div>
      <div className="tabular-mono whitespace-nowrap text-[19px] font-semibold leading-snug tracking-[-0.025em] text-foreground md:text-[22px]">
        {value}
      </div>
      {meta && (
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[12px] text-muted-foreground">
          {meta}
        </div>
      )}
    </div>
  )
}
