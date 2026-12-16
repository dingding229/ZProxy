import type { NodeQuotaAction, NodeQuotaMode } from '@/api/nodes'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import type { NodeQuotaFormState } from './nodeQuotaForm'

export function NodeQuotaFields({
  value,
  onChange,
}: {
  value: NodeQuotaFormState
  onChange: (next: NodeQuotaFormState) => void
}) {
  return (
    <div className="flex flex-col gap-3 rounded-[8px] border border-border bg-muted/30 p-3.5">
      <div className="text-[12.5px] font-semibold text-foreground">
        服务器流量额度与续费（可选）
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="nq-quota">月流量上限 (GiB)</Label>
          <Input
            id="nq-quota"
            type="number"
            step="any"
            min={0}
            className="tabular-mono"
            placeholder="0 或留空 = 不限"
            value={value.quotaGiB}
            onChange={(e) => onChange({ ...value, quotaGiB: e.target.value })}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="nq-reset-day">每月重置日 (1–31)</Label>
          <Input
            id="nq-reset-day"
            type="number"
            min={1}
            max={31}
            className="tabular-mono"
            value={value.resetDay}
            onChange={(e) => onChange({ ...value, resetDay: e.target.value })}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label>计量方式</Label>
          <Select
            value={value.mode}
            onChange={(v) => onChange({ ...value, mode: v as NodeQuotaMode })}
            options={[
              { value: 'both', label: '双向合计 (rx + tx)' },
              { value: 'max', label: '取较大方向 (max)' },
              { value: 'up', label: '仅计上行 (tx)' },
              { value: 'down', label: '仅计下行 (rx)' },
            ]}
          />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="nq-calib">本周期校准值 (GiB，可正可负)</Label>
          <Input
            id="nq-calib"
            type="number"
            step="any"
            className="tabular-mono"
            placeholder="例如：120 或 -50（对齐服务商面板）"
            value={value.calibGiB}
            onChange={(e) => onChange({ ...value, calibGiB: e.target.value })}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label>超额动作</Label>
          <Select
            value={value.action}
            onChange={(v) => onChange({ ...value, action: v as NodeQuotaAction })}
            options={[
              { value: 'none', label: '仅记录告警事件' },
              { value: 'disable_inbounds', label: '暂停该服务器全部入站' },
            ]}
          />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="nq-price">续费价格（展示文本）</Label>
          <Input
            id="nq-price"
            maxLength={64}
            placeholder="例如：$5/月 或 ¥35/季"
            value={value.renewPrice}
            onChange={(e) => onChange({ ...value, renewPrice: e.target.value })}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="nq-renew-date">下次续费日期</Label>
          <Input
            id="nq-renew-date"
            type="date"
            className="tabular-mono"
            value={value.renewDate}
            onChange={(e) => onChange({ ...value, renewDate: e.target.value })}
          />
        </div>
      </div>
    </div>
  )
}
