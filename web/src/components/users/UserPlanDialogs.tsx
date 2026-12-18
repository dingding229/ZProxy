import { localDay, planExpiryDate } from '@/lib/planExpiry'
import { Checkbox } from '@/components/ui/checkbox'
import type { FormEvent } from 'react'
import { useUserPlanPeriods, type Plan, type UserPlan } from '@/api/plans'
import { fmtBytes } from '@/lib/format'
import { formatPlanPeriod, formatPlanQuota, formatShortDate } from '@/lib/plans'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

export function PeriodsHistoryDialog({
  userPlan,
  onClose,
}: {
  userPlan: UserPlan | null
  onClose: () => void
}) {
  const periodsQ = useUserPlanPeriods(userPlan?.id ?? 0, { enabled: Boolean(userPlan) })
  const periods = periodsQ.data ?? []

  return (
    <Dialog
      open={Boolean(userPlan)}
      onOpenChange={(v) => {
        if (!v) onClose()
      }}
      wide
      title={userPlan ? `往期用量 · ${userPlan.plan_name || `套餐 #${userPlan.plan_id}`}` : '往期用量'}
      footer={
        <Button variant="outline" onClick={onClose}>
          关闭
        </Button>
      }
    >
      {periodsQ.isLoading ? (
        <div className="flex flex-col gap-2">
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
        </div>
      ) : periodsQ.isError ? (
        <ErrorState
          title="加载往期用量失败"
          message={periodsQ.error instanceof Error ? periodsQ.error.message : '请稍后重试'}
          onRetry={() => void periodsQ.refetch()}
        />
      ) : periods.length === 0 ? (
        <div className="py-8 text-center text-[13px] text-muted-foreground">暂无往期周期记录</div>
      ) : (
        <div className="overflow-hidden rounded-[8px] border border-border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>周期起止</TableHead>
                <TableHead className="text-right">已用流量</TableHead>
                <TableHead className="text-right">临时追加</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {periods.map((p, idx) => (
                <TableRow key={`${p.period_start}-${idx}`}>
                  <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                    {formatShortDate(p.period_start)} – {p.period_end > 0 ? formatShortDate(p.period_end) : '永久'}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap text-right font-medium">
                    {fmtBytes(p.used_bytes)}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap text-right text-muted-foreground">
                    {p.extra_bytes > 0 ? `+${fmtBytes(p.extra_bytes)}` : '—'}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </Dialog>
  )
}

function ExpiryField({ id, value, onChange, current = 0 }: {
  id: string
  value: string
  onChange: (value: string) => void
  current?: number
}) {
  const forever = value === 'permanent'
  return (
    <div className="flex flex-col gap-2">
      <Label htmlFor={id}>{id === 'renew-expiry' ? '新的到期日期' : '到期日期'}</Label>
      <div className="flex items-center gap-3">
        <Input id={id} type="date" className="min-w-0 flex-1 tabular-mono"
          required={!forever} disabled={forever} min={localDay(new Date())} max="2100-12-31"
          value={forever ? '' : value} onChange={(e) => onChange(e.target.value)} />
        <label className="inline-flex cursor-pointer items-center gap-1.5 text-[13px]">
          <Checkbox checked={forever} onChange={(checked) => onChange(checked ? 'permanent' : '')} />永久
        </label>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {([7, 30, 90, 'year'] as const).map((step) => (
          <Button key={step} size="xs" variant="outline" onClick={() => onChange(planExpiryDate(step, current))}>
            {step === 'year' ? '+1 年' : `+${step} 天`}
          </Button>
        ))}
      </div>
      <p className="m-0 text-xs text-muted-foreground">
        {current > 0 && `当前到期日：${localDay(new Date(current * 1000))}。`}
        按浏览器所在时区，当日 23:59:59 到期。
      </p>
    </div>
  )
}

export function GrantUserPlanDialog({
  open,
  onOpenChange,
  templates,
  grantPlanId,
  onGrantPlanIdChange,
  grantExpiry,
  onGrantExpiryChange,
  grantPriority,
  onGrantPriorityChange,
  grantNote,
  onGrantNoteChange,
  pending,
  onSubmit,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  templates: Plan[]
  grantPlanId: string
  onGrantPlanIdChange: (v: string) => void
  grantExpiry: string
  onGrantExpiryChange: (v: string) => void
  grantPriority: string
  onGrantPriorityChange: (v: string) => void
  grantNote: string
  onGrantNoteChange: (v: string) => void
  pending: boolean
  onSubmit: (e: FormEvent) => void
}) {
  const { dirty } = useModalDirty(open, {
    grantPlanId,
    grantExpiry,
    grantPriority,
    grantNote,
  })
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={dirty}
      closeable={!pending}
      title="为用户开通套餐"
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={pending}>
            取消
          </Button>
          <Button
            variant="default"
            type="submit"
            form="grant-user-plan-form"
            disabled={pending || templates.length === 0}
          >
            {pending ? '开通中…' : '确认开通'}
          </Button>
        </>
      )}
    >
      <form
        id="grant-user-plan-form"
        onSubmit={onSubmit}
        className="flex flex-col gap-3.5"
      >
        {templates.length === 0 ? (
          <p className="m-0 text-[13px] text-muted-foreground">
            暂无可用的套餐模板，请先前往「套餐」页面创建模板。
          </p>
        ) : (
          <>
            <div className="flex flex-col gap-1.5">
              <Label>选择套餐模板</Label>
              <Select
                value={grantPlanId}
                onChange={(v) => {
                  onGrantPlanIdChange(v)
                  const found = templates.find((t) => String(t.id) === v)
                  if (found) onGrantExpiryChange(planExpiryDate(found.duration_days))
                }}
                options={templates.map((t) => ({
                  value: String(t.id),
                  label: `${t.name}（${formatPlanQuota(t.quota_bytes)} · ${formatPlanPeriod(t.period_kind, t.reset_day, t.period_days)}）`,
                }))}
                className="w-full"
              />
            </div>
            <ExpiryField id="grant-expiry" value={grantExpiry} onChange={onGrantExpiryChange} />
            <div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="up-prio">扣费优先级（越小越先扣）</Label>
                <Input
                  id="up-prio"
                  type="number"
                  className="tabular-mono"
                  value={grantPriority}
                  onChange={(e) => onGrantPriorityChange(e.target.value)}
                />
              </div>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="up-note">备注（可选）</Label>
              <Input
                id="up-note"
                value={grantNote}
                onChange={(e) => onGrantNoteChange(e.target.value)}
                placeholder="例如：首购月卡"
              />
            </div>
          </>
        )}
      </form>
    </Dialog>
  )
}

export function RenewUserPlanDialog({
  target,
  onClose,
  renewExpiry,
  onRenewExpiryChange,
  pending,
  onSubmit,
}: {
  target: UserPlan | null
  onClose: () => void
  renewExpiry: string
  onRenewExpiryChange: (v: string) => void
  pending: boolean
  onSubmit: (e: FormEvent) => void
}) {
  const { dirty } = useModalDirty(Boolean(target), { renewExpiry })
  return (
    <Dialog
      open={Boolean(target)}
      onOpenChange={(v) => {
        if (!v) onClose()
      }}
      dirty={dirty}
      closeable={!pending}
      title={target ? `续期 · ${target.plan_name}` : '续期'}
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={pending}>
            取消
          </Button>
          <Button variant="default" type="submit" form="renew-plan-form" disabled={pending}>
            {pending ? '续期中…' : '确认续期'}
          </Button>
        </>
      )}
    >
      <form id="renew-plan-form" onSubmit={onSubmit} className="flex flex-col gap-3">
        <ExpiryField id="renew-expiry" value={renewExpiry} onChange={onRenewExpiryChange} current={target?.expires_at} />
        <p className="m-0 text-[12px] text-muted-foreground">
          若该套餐当前为「已到期」状态，续期后将自动恢复生效并推送服务器配置。
        </p>
      </form>
    </Dialog>
  )
}

export function AddTrafficUserPlanDialog({
  target,
  onClose,
  trafficGib,
  onTrafficGibChange,
  pending,
  onSubmit,
}: {
  target: UserPlan | null
  onClose: () => void
  trafficGib: string
  onTrafficGibChange: (v: string) => void
  pending: boolean
  onSubmit: (e: FormEvent) => void
}) {
  return (
    <Dialog
      open={Boolean(target)}
      onOpenChange={(v) => {
        if (!v) onClose()
      }}
      dirty={Boolean(trafficGib.trim() && trafficGib !== '10')}
      closeable={!pending}
      title={target ? `本周期加流量 · ${target.plan_name}` : '加流量'}
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={pending}>
            取消
          </Button>
          <Button variant="default" type="submit" form="add-traffic-form" disabled={pending}>
            {pending ? '提交中…' : '确认追加'}
          </Button>
        </>
      )}
    >
      <form id="add-traffic-form" onSubmit={onSubmit} className="flex flex-col gap-3">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="add-traffic-gib">追加流量（GiB）</Label>
          <Input
            id="add-traffic-gib"
            type="number"
            step="any"
            min={0.1}
            className="tabular-mono"
            value={trafficGib}
            onChange={(e) => onTrafficGibChange(e.target.value)}
          />
        </div>
        <p className="m-0 text-[12px] text-muted-foreground">
          仅对当前周期临时增加额度（累加至 extra_bytes）；若当前为「已用尽」状态且追加后未超额，将自动恢复生效。
        </p>
      </form>
    </Dialog>
  )
}
