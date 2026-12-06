import type { HTMLAttributes } from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'
import { getProtocolMeta } from '@/lib/protocols'

const badgeVariants = cva(
  'inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-[12px] font-medium leading-tight',
  {
    variants: {
      variant: {
        default: 'bg-muted border-border text-foreground-secondary',
        success: 'bg-success-soft border-success-border text-success',
        warning: 'bg-warning-soft border-warning-border text-warning',
        destructive: 'bg-destructive-soft border-destructive-border text-destructive',
        info: 'bg-info-soft border-info-border text-info',
        teal: 'bg-primary-soft border-primary-border text-primary-ink',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  },
)

export interface BadgeProps
  extends HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />
}

export function StatusDot({ variant = 'success' }: { variant?: 'success' | 'warning' | 'destructive' | 'muted' }) {
  const color =
    variant === 'success'
      ? 'bg-success shadow-[0_0_0_3px_var(--success-soft)]'
      : variant === 'warning'
        ? 'bg-warning'
        : variant === 'destructive'
          ? 'bg-destructive'
          : 'bg-muted-subtle'
  return <span className={cn('inline-block size-[7px] shrink-0 rounded-full', color)} />
}

export function ProtocolBadge({ protocol, className }: { protocol: string; className?: string }) {
  const meta = getProtocolMeta(protocol)
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap rounded-[6px] border border-border bg-muted px-2 py-0.5 text-[12px] font-medium text-foreground',
        className,
      )}
    >
      <span className="size-[7px] shrink-0 rounded-full" style={{ backgroundColor: meta.color }} />
      {meta.label}
    </span>
  )
}
