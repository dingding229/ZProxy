import { SegmentedControl } from '@/components/ui/tabs'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'

export type DateRangePreset = 'this_month' | 'last_30d' | 'last_month' | 'custom'

export interface DateRangeValue {
  preset: DateRangePreset
  /** YYYY-MM-DD */
  fromDate: string
  /** YYYY-MM-DD */
  toDate: string
}

export function DateRangePicker({
  value,
  onChange,
  className,
}: {
  value: DateRangeValue
  onChange: (next: DateRangeValue) => void
  className?: string
}) {
  return (
    <div className={cn('flex flex-wrap items-center gap-2', className)}>
      <SegmentedControl<DateRangePreset>
        value={value.preset}
        onChange={(preset) => onChange({ ...value, preset })}
        items={[
          { value: 'this_month', label: '本月' },
          { value: 'last_30d', label: '近 30 天' },
          { value: 'last_month', label: '上月' },
          { value: 'custom', label: '自定义' },
        ]}
      />
      {value.preset === 'custom' && (
        <div className="flex flex-wrap items-center gap-1.5">
          <Input
            type="date"
            aria-label="开始日期"
            value={value.fromDate}
            onChange={(e) => onChange({ ...value, fromDate: e.target.value })}
            className="tabular-mono h-8 w-[142px] text-[12px]"
          />
          <span className="text-[12px] text-muted-foreground">至</span>
          <Input
            type="date"
            aria-label="结束日期"
            value={value.toDate}
            onChange={(e) => onChange({ ...value, toDate: e.target.value })}
            className="tabular-mono h-8 w-[142px] text-[12px]"
          />
        </div>
      )}
    </div>
  )
}
