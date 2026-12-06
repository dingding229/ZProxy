import type { ReactNode } from 'react'
import { Clock } from 'lucide-react'
import { cn } from '@/lib/utils'
import { Card, CardContent } from './card'

export function EmptyState({
  icon,
  title,
  description,
  action,
  className,
}: {
  icon?: ReactNode
  title: string
  description?: string
  action?: ReactNode
  className?: string
}) {
  return (
    <div className={cn('flex flex-col items-center justify-center gap-2.5 px-6 py-12 text-center', className)}>
      {icon && (
        <div className="flex size-12 items-center justify-center rounded-[12px] bg-primary-soft text-primary [&_svg]:size-[22px]">
          {icon}
        </div>
      )}
      <div className="text-[15px] font-bold text-foreground">{title}</div>
      {description && (
        <p className="max-w-[440px] text-[13px] text-muted-foreground">{description}</p>
      )}
      {action && <div className="mt-1.5 flex items-center gap-2">{action}</div>}
    </div>
  )
}

export function UpcomingCard({
  title,
  description = '将在后续版本提供',
  icon,
}: {
  title: string
  description?: string
  icon?: ReactNode
}) {
  return (
    <Card>
      <CardContent className="p-0">
        <EmptyState
          icon={icon ?? <Clock />}
          title={title}
          description={description}
        />
      </CardContent>
    </Card>
  )
}
