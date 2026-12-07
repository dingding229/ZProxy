import { useMemo, useState, type FormEvent } from 'react'
import {
  ArrowDown,
  ArrowUp,
  CalendarPlus,
  History,
  Package,
  Plus,
  PlusCircle,
  Power,
  RotateCcw,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useAddUserPlanTraffic,
  useCreateUserPlan,
  useDeleteUserPlan,
  usePlans,
  useRenewUserPlan,
  useResetUserPlanUsage,
  useToggleUserPlanStatus,
  useUpdateUserPlan,
  useUserPlanPeriods,
  useUserPlans,
  type UserPlan,
} from '@/api/plans'
import { ApiError } from '@/api/http'
import { fmtBytes } from '@/lib/format'
import {
  formatCountRule,
  formatExpiryRemaining,
  formatPlanPeriod,
  formatPlanQuota,
  formatShortDate,
  GIB,
  USER_PLAN_STATUS_META,
} from '@/lib/plans'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Progress } from '@/components/ui/progress'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

function PeriodsHistoryDialog({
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

export function UserPlansCard({ userId }: { userId: number }) {
  const userPlansQ = useUserPlans(userId)
  const plansQ = usePlans()

  const createMut = useCreateUserPlan(userId)
  const updateMut = useUpdateUserPlan(userId)
  const deleteMut = useDeleteUserPlan(userId)
  const renewMut = useRenewUserPlan(userId)
  const addTrafficMut = useAddUserPlanTraffic(userId)
  const resetUsageMut = useResetUserPlanUsage(userId)
  const toggleMut = useToggleUserPlanStatus(userId)

  // Grant plan dialog
  const [grantOpen, setGrantOpen] = useState(false)
  const [grantPlanId, setGrantPlanId] = useState('')
  const [grantDurationDays, setGrantDurationDays] = useState('')
  const [grantPriority, setGrantPriority] = useState('0')
  const [grantNote, setGrantNote] = useState('')

  // Renew dialog
  const [renewTarget, setRenewTarget] = useState<UserPlan | null>(null)
  const [renewDays, setRenewDays] = useState('')

  // Add traffic dialog
  const [trafficTarget, setTrafficTarget] = useState<UserPlan | null>(null)
  const [trafficGib, setTrafficGib] = useState('10')

  // Reset usage / delete / periods
  const [resetTarget, setResetTarget] = useState<UserPlan | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<UserPlan | null>(null)
  const [periodsTarget, setPeriodsTarget] = useState<UserPlan | null>(null)

  const userPlans = useMemo(() => userPlansQ.data ?? [], [userPlansQ.data])
  const templates = useMemo(() => plansQ.data ?? [], [plansQ.data])

  const openGrantDialog = () => {
    const first = templates[0]
    setGrantPlanId(first ? String(first.id) : '')
    setGrantDurationDays(first ? String(first.duration_days) : '30')
    setGrantPriority(String(userPlans.length))
    setGrantNote('')
    setGrantOpen(true)
  }

  const handleGrantSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const pid = Number(grantPlanId)
    if (!Number.isInteger(pid) || pid <= 0) {
      toast.error('请选择要开通的套餐模板')
      return
    }
    const dur = grantDurationDays.trim() === '' ? 0 : Number(grantDurationDays)
    if (!Number.isInteger(dur) || dur < 0) {
      toast.error('有效天数须为非负整数（0 表示永久）')
      return
    }
    const prio = Number(grantPriority || 0)
    if (!Number.isInteger(prio)) {
      toast.error('优先级须为整数')
      return
    }
    try {
      await createMut.mutateAsync({
        plan_id: pid,
        ...(dur === 0 ? { expires_at: 0 } : { duration_days: dur }),
        priority: prio,
        note: grantNote.trim(),
      })
      toast.success('已为用户开通套餐并同步节点配置')
      setGrantOpen(false)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '开通套餐失败')
    }
  }

  const handleMovePriority = async (idx: number, delta: -1 | 1) => {
    const targetIdx = idx + delta
    if (targetIdx < 0 || targetIdx >= userPlans.length) return
    const cur = userPlans[idx]
    const other = userPlans[targetIdx]
    const curPrio = cur.priority
    const otherPrio = other.priority === cur.priority ? other.priority + delta : other.priority
    try {
      await updateMut.mutateAsync({ id: cur.id, req: { priority: otherPrio } })
      await updateMut.mutateAsync({ id: other.id, req: { priority: curPrio } })
      toast.success('已调整套餐扣费优先级')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '调整优先级失败')
    }
  }

  const handleConfirmRenew = async (e: FormEvent) => {
    e.preventDefault()
    if (!renewTarget) return
    const daysNum = renewDays.trim() === '' ? 0 : Number(renewDays)
    if (!Number.isInteger(daysNum) || daysNum < 0) {
      toast.error('续期天数须为非负整数（留空或 0 表示按模板默认时长续期）')
      return
    }
    try {
      await renewMut.mutateAsync({ id: renewTarget.id, days: daysNum })
      toast.success(`已为「${renewTarget.plan_name}」续期`)
      setRenewTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '续期失败')
    }
  }

  const handleConfirmAddTraffic = async (e: FormEvent) => {
    e.preventDefault()
    if (!trafficTarget) return
    const gibNum = Number(trafficGib)
    if (!Number.isFinite(gibNum) || gibNum <= 0) {
      toast.error('追加流量须为大于 0 的数字（GiB）')
      return
    }
    try {
      await addTrafficMut.mutateAsync({
        id: trafficTarget.id,
        bytes: Math.round(gibNum * GIB),
      })
      toast.success(`已为「${trafficTarget.plan_name}」本周期追加 ${gibNum} GiB`)
      setTrafficTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '加流量失败')
    }
  }

  const handleConfirmResetUsage = async () => {
    if (!resetTarget) return
    try {
      await resetUsageMut.mutateAsync(resetTarget.id)
      toast.success(`已重置「${resetTarget.plan_name}」本周期用量`)
      setResetTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '重置用量失败')
    }
  }

  const handleToggleStatus = async (up: UserPlan) => {
    const enable = up.status === 'disabled'
    try {
      await toggleMut.mutateAsync({ id: up.id, enable })
      toast.success(enable ? `已启用套餐「${up.plan_name}」` : `已停用套餐「${up.plan_name}」`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '切换套餐状态失败')
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    try {
      await deleteMut.mutateAsync(deleteTarget.id)
      toast.success(`已删除用户套餐「${deleteTarget.plan_name}」`)
      setDeleteTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除用户套餐失败')
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>套餐实例（{userPlans.length}）</CardTitle>
            <CardDescription>
              持有任意套餐后，用户可访问入站由生效中套餐并集决定；多份套餐覆盖同一入站时按优先级升序扣费
            </CardDescription>
          </div>
          <Button variant="default" size="xs" onClick={openGrantDialog}>
            <Plus />
            开通套餐
          </Button>
        </CardHeader>

        <CardContent className="flex flex-col gap-3">
          {userPlansQ.isLoading ? (
            <div className="flex flex-col gap-2.5">
              <Skeleton className="h-24 w-full" />
            </div>
          ) : userPlansQ.isError ? (
            <ErrorState
              title="加载用户套餐失败"
              message={userPlansQ.error instanceof Error ? userPlansQ.error.message : '请稍后重试'}
              onRetry={() => void userPlansQ.refetch()}
            />
          ) : userPlans.length === 0 ? (
            <div className="rounded-[8px] border border-dashed border-border bg-muted/30">
              <EmptyState
                className="py-7"
                icon={<Package />}
                title="当前未开通任何套餐（沿用不限量模式）"
                description="未开通套餐的用户继续按入站授权（全部用户/指定用户）无限制访问；点击右上角「开通套餐」即可纳入额度与到期管理。"
              />
            </div>
          ) : (
            userPlans.map((up, idx) => {
              const statusMeta = USER_PLAN_STATUS_META[up.status] ?? USER_PLAN_STATUS_META.active
              const totalQuota = up.quota_bytes > 0 ? up.quota_bytes + Math.max(0, up.extra_bytes) : 0
              const pct =
                totalQuota > 0 ? Math.min(100, Math.round((up.used_bytes / totalQuota) * 100)) : 0
              const exp = formatExpiryRemaining(up.expires_at)

              return (
                <div
                  key={up.id}
                  className={cn(
                    'flex flex-col gap-3 rounded-[10px] border p-3.5',
                    up.status === 'active'
                      ? 'border-border bg-card'
                      : 'border-border/70 bg-muted/35',
                  )}
                >
                  {/* Top Row: Name, Status, Priority Arrows */}
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[14px] font-semibold text-foreground">
                          {up.plan_name || `套餐 #${up.plan_id}`}
                        </span>
                        <Badge variant={statusMeta.variant} className="text-[11px]">
                          {statusMeta.label}
                        </Badge>
                        <Badge className="tabular-mono text-[10px]">优先级 {up.priority}</Badge>
                        {up.extra_bytes > 0 && (
                          <Badge variant="info" className="tabular-mono text-[10px]">
                            含加流量 +{fmtBytes(up.extra_bytes)}
                          </Badge>
                        )}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[12px] text-muted-foreground">
                        <span>{formatPlanPeriod(up.period_kind, up.reset_day, up.period_days)}</span>
                        <span>计量：{formatCountRule(up.count_mode, up.multiplier)}</span>
                        {up.rate_mbps > 0 && <span className="tabular-mono">限速 {up.rate_mbps} Mbps</span>}
                        {up.max_conns > 0 && <span className="tabular-mono">并发 ≤ {up.max_conns}</span>}
                        {up.note && <span>备注：{up.note}</span>}
                      </div>
                    </div>

                    <div className="flex items-center gap-1">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title="提高扣费优先级（上移）"
                        disabled={idx === 0 || updateMut.isPending}
                        onClick={() => void handleMovePriority(idx, -1)}
                      >
                        <ArrowUp className="size-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title="降低扣费优先级（下移）"
                        disabled={idx === userPlans.length - 1 || updateMut.isPending}
                        onClick={() => void handleMovePriority(idx, 1)}
                      >
                        <ArrowDown className="size-3.5" />
                      </Button>
                    </div>
                  </div>

                  {/* Progress Bar & Expiry */}
                  <div className="flex flex-col gap-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                      <span className="tabular-mono font-medium text-foreground">
                        {totalQuota > 0
                          ? `本周期已用 ${fmtBytes(up.used_bytes)} / ${fmtBytes(totalQuota)}（${pct}%）`
                          : `本周期已用 ${fmtBytes(up.used_bytes)} · 不限量`}
                      </span>
                      <span
                        className={cn(
                          'tabular-mono text-[12px]',
                          exp.expired
                            ? 'font-semibold text-destructive'
                            : exp.warn
                              ? 'font-semibold text-warning'
                              : 'text-muted-foreground',
                        )}
                      >
                        {up.expires_at > 0
                          ? `到期：${formatShortDate(up.expires_at)}（${exp.label}）`
                          : '有效期：永久'}
                      </span>
                    </div>
                    {totalQuota > 0 && (
                      <Progress
                        value={pct}
                        className={cn(
                          pct >= 100 && '[&>div]:bg-destructive',
                          pct >= 80 && pct < 100 && '[&>div]:bg-warning',
                        )}
                      />
                    )}
                    {up.period_start > 0 && (
                      <div className="tabular-mono text-[11px] text-muted-foreground">
                        当前周期：{formatShortDate(up.period_start)} –{' '}
                        {up.period_end > 0 ? formatShortDate(up.period_end) : '不重置'}
                      </div>
                    )}
                  </div>

                  {/* Actions */}
                  <div className="flex flex-wrap items-center gap-1.5 border-t border-border pt-2.5">
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() => {
                        setRenewTarget(up)
                        setRenewDays('')
                      }}
                    >
                      <CalendarPlus className="size-3" />
                      续期
                    </Button>
                    {up.quota_bytes > 0 && (
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => {
                          setTrafficTarget(up)
                          setTrafficGib('10')
                        }}
                      >
                        <PlusCircle className="size-3" />
                        加流量
                      </Button>
                    )}
                    <Button variant="outline" size="xs" onClick={() => setResetTarget(up)}>
                      <RotateCcw className="size-3" />
                      重置用量
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={toggleMut.isPending}
                      onClick={() => void handleToggleStatus(up)}
                    >
                      <Power className="size-3" />
                      {up.status === 'disabled' ? '启用' : '停用'}
                    </Button>
                    <Button variant="outline" size="xs" onClick={() => setPeriodsTarget(up)}>
                      <History className="size-3" />
                      往期用量
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      className="ml-auto text-destructive hover:bg-destructive-soft hover:text-destructive"
                      onClick={() => setDeleteTarget(up)}
                    >
                      <Trash2 className="size-3" />
                      删除
                    </Button>
                  </div>
                </div>
              )
            })
          )}
        </CardContent>
      </Card>

      {/* Grant Plan Dialog */}
      <Dialog
        open={grantOpen}
        onOpenChange={setGrantOpen}
        title="为用户开通套餐"
        footer={
          <>
            <Button variant="outline" onClick={() => setGrantOpen(false)} disabled={createMut.isPending}>
              取消
            </Button>
            <Button
              type="submit"
              form="grant-user-plan-form"
              disabled={createMut.isPending || templates.length === 0}
            >
              {createMut.isPending ? '开通中...' : '确认开通'}
            </Button>
          </>
        }
      >
        <form
          id="grant-user-plan-form"
          onSubmit={(e) => void handleGrantSubmit(e)}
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
                    setGrantPlanId(v)
                    const found = templates.find((t) => String(t.id) === v)
                    if (found) setGrantDurationDays(String(found.duration_days))
                  }}
                  options={templates.map((t) => ({
                    value: String(t.id),
                    label: `${t.name}（${formatPlanQuota(t.quota_bytes)} · ${formatPlanPeriod(t.period_kind, t.reset_day, t.period_days)}）`,
                  }))}
                  className="w-full"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="up-dur">有效天数（0 = 永久）</Label>
                  <Input
                    id="up-dur"
                    type="number"
                    min={0}
                    className="tabular-mono"
                    value={grantDurationDays}
                    onChange={(e) => setGrantDurationDays(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="up-prio">扣费优先级（越小越先扣）</Label>
                  <Input
                    id="up-prio"
                    type="number"
                    className="tabular-mono"
                    value={grantPriority}
                    onChange={(e) => setGrantPriority(e.target.value)}
                  />
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="up-note">备注（可选）</Label>
                <Input
                  id="up-note"
                  value={grantNote}
                  onChange={(e) => setGrantNote(e.target.value)}
                  placeholder="例如：首购月卡"
                />
              </div>
            </>
          )}
        </form>
      </Dialog>

      {/* Renew Dialog */}
      <Dialog
        open={Boolean(renewTarget)}
        onOpenChange={(v) => {
          if (!v) setRenewTarget(null)
        }}
        title={renewTarget ? `续期 · ${renewTarget.plan_name}` : '续期'}
        footer={
          <>
            <Button variant="outline" onClick={() => setRenewTarget(null)} disabled={renewMut.isPending}>
              取消
            </Button>
            <Button type="submit" form="renew-plan-form" disabled={renewMut.isPending}>
              {renewMut.isPending ? '续期中...' : '确认续期'}
            </Button>
          </>
        }
      >
        <form id="renew-plan-form" onSubmit={(e) => void handleConfirmRenew(e)} className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="renew-days">续期天数（留空或填 0 按模板默认时长续期）</Label>
            <Input
              id="renew-days"
              type="number"
              min={0}
              className="tabular-mono"
              value={renewDays}
              onChange={(e) => setRenewDays(e.target.value)}
              placeholder="默认按模板时长续期，例如 30"
            />
          </div>
          <p className="m-0 text-[12px] text-muted-foreground">
            若该套餐当前为「已到期」状态，续期后将自动恢复生效并推送节点配置。
          </p>
        </form>
      </Dialog>

      {/* Add Traffic Dialog */}
      <Dialog
        open={Boolean(trafficTarget)}
        onOpenChange={(v) => {
          if (!v) setTrafficTarget(null)
        }}
        title={trafficTarget ? `本周期加流量 · ${trafficTarget.plan_name}` : '加流量'}
        footer={
          <>
            <Button
              variant="outline"
              onClick={() => setTrafficTarget(null)}
              disabled={addTrafficMut.isPending}
            >
              取消
            </Button>
            <Button type="submit" form="add-traffic-form" disabled={addTrafficMut.isPending}>
              {addTrafficMut.isPending ? '提交中...' : '确认追加'}
            </Button>
          </>
        }
      >
        <form
          id="add-traffic-form"
          onSubmit={(e) => void handleConfirmAddTraffic(e)}
          className="flex flex-col gap-3"
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="add-traffic-gib">追加流量（GiB）</Label>
            <Input
              id="add-traffic-gib"
              type="number"
              step="any"
              min={0.1}
              className="tabular-mono"
              value={trafficGib}
              onChange={(e) => setTrafficGib(e.target.value)}
            />
          </div>
          <p className="m-0 text-[12px] text-muted-foreground">
            仅对当前周期临时增加额度（累加至 extra_bytes）；若当前为「已用尽」状态且追加后未超额，将自动恢复生效。
          </p>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(resetTarget)}
        onOpenChange={(v) => {
          if (!v) setResetTarget(null)
        }}
        title="重置本周期用量"
        description={
          resetTarget
            ? `确定将「${resetTarget.plan_name}」本周期已用流量清零吗？若当前已用尽，将自动恢复生效。`
            : ''
        }
        confirmLabel="确认重置"
        loading={resetUsageMut.isPending}
        onConfirm={() => void handleConfirmResetUsage()}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="删除用户套餐"
        description={
          deleteTarget
            ? `确定移除用户持有的「${deleteTarget.plan_name}」套餐吗？移除后将立即重新计算该用户可用入站并下发节点。`
            : ''
        }
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={() => void handleConfirmDelete()}
      />

      <PeriodsHistoryDialog userPlan={periodsTarget} onClose={() => setPeriodsTarget(null)} />
    </>
  )
}
