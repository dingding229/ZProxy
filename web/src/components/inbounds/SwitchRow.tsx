import { Switch } from '@/components/ui/switch'

export function SwitchRow({
  title,
  description,
  checked,
  onChange,
}: {
  title: string
  description?: string
  checked: boolean
  onChange: (next: boolean) => void
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-[6px] border border-border bg-muted px-3 py-2.5">
      <div>
        <div className="text-[13px] font-semibold text-foreground">{title}</div>
        {description && <div className="text-[12px] text-muted-foreground">{description}</div>}
      </div>
      <Switch checked={checked} onChange={onChange} ariaLabel={title} />
    </div>
  )
}
