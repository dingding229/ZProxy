import { UpcomingCard } from '@/components/ui/empty-state'

export function PlaceholderPage({
  title,
  subtitle,
  description = '将在下一阶段或后续版本提供',
}: {
  title: string
  subtitle: string
  description?: string
}) {
  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">{title}</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">{subtitle}</p>
      </div>
      <UpcomingCard title={`${title}尚未开放`} description={description} />
    </div>
  )
}
