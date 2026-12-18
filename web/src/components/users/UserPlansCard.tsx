import { localDay, planExpiryDate, planExpirySeconds } from '@/lib/planExpiry'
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
  useUserPlans,
  type UserPlan,
} from '@/api/plans'
import { ApiError } from '@/api/http'
import { fmtBytes } from '@/lib/format'
import {
  formatCountRule,
  formatExpiryRemaining,
  formatPlanPeriod,
  formatShortDate,
  GIB,
  USER_PLAN_STATUS_META,
} from '@/lib/plans'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { QuotaProgressBar } from '@/components/common/QuotaProgressBar'
import {
  AddTrafficUserPlanDialog,
  GrantUserPlanDialog,
  PeriodsHistoryDialog,
  RenewUserPlanDialog,
} from './UserPlanDialogs'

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
  const [grantExpiry, setGrantExpiry] = useState('')
  const [grantPriority, setGrantPriority] = useState('0')
  const [grantNote, setGrantNote] = useState('')

  // Renew dialog
  const [renewTarget, setRenewTarget] = useState<UserPlan | null>(null)
  const [renewExpiry, setRenewExpiry] = useState('')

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
    setGrantExpiry(planExpiryDate(first?.duration_days ?? 30))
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
    const expires_at = planExpirySeconds(grantExpiry)
    if (expires_at === null) {
      toast.error('请选择有效的到期日期或勾选永久')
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
        expires_at,
        priority: prio,
        note: grantNote.trim(),
      })
      toast.success('已为用户开通套餐并同步服务器配置')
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
    const expires_at = planExpirySeconds(renewExpiry)
    if (expires_at === null) {
      toast.error('请选择有效的到期日期或勾选永久')
      return
    }
    try {
      await renewMut.mutateAsync({ id: renewTarget.id, expires_at })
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
    if (!Number.isFinite(gibNum) || gibNum <= 0 || gibNum > 1048576) {
      toast.error('追加流量须为 0–1048576 GiB（1 PiB）之间的正数')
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
          <Button variant="default" size="xs" disabled={plansQ.isLoading} onClick={openGrantDialog}>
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
                      <span className="text-muted-foreground">
                        {up.period_start > 0
                          ? `当前周期：${formatShortDate(up.period_start)} – ${up.period_end > 0 ? formatShortDate(up.period_end) : '不重置'}`
                          : '本周期流量用量'}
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
                          ? `到期：${localDay(new Date(up.expires_at * 1000))}（${exp.label}）`
                          : '有效期：永久'}
                      </span>
                    </div>
                    <QuotaProgressBar
                      usedBytes={up.used_bytes}
                      quotaBytes={totalQuota}
                      exceeded={up.status === 'exhausted'}
                    />
                  </div>

                  {/* Actions */}
                  <div className="flex flex-wrap items-center gap-1.5 border-t border-border pt-2.5">
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={plansQ.isLoading}
                      onClick={() => {
                        setRenewTarget(up)
                        const template = templates.find((t) => t.id === up.plan_id)
                        setRenewExpiry(template ? planExpiryDate(template.duration_days, up.expires_at) : '')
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

      <GrantUserPlanDialog
        open={grantOpen}
        onOpenChange={setGrantOpen}
        templates={templates}
        grantPlanId={grantPlanId}
        onGrantPlanIdChange={setGrantPlanId}
        grantExpiry={grantExpiry}
        onGrantExpiryChange={setGrantExpiry}
        grantPriority={grantPriority}
        onGrantPriorityChange={setGrantPriority}
        grantNote={grantNote}
        onGrantNoteChange={setGrantNote}
        pending={createMut.isPending}
        onSubmit={(e) => void handleGrantSubmit(e)}
      />

      <RenewUserPlanDialog
        target={renewTarget}
        onClose={() => setRenewTarget(null)}
        renewExpiry={renewExpiry}
        onRenewExpiryChange={setRenewExpiry}
        pending={renewMut.isPending}
        onSubmit={(e) => void handleConfirmRenew(e)}
      />

      <AddTrafficUserPlanDialog
        target={trafficTarget}
        onClose={() => setTrafficTarget(null)}
        trafficGib={trafficGib}
        onTrafficGibChange={setTrafficGib}
        pending={addTrafficMut.isPending}
        onSubmit={(e) => void handleConfirmAddTraffic(e)}
      />

      <ConfirmDialog
        open={Boolean(resetTarget)}
        onOpenChange={(v) => {
          if (!v) setResetTarget(null)
        }}
        title="重置本周期用量"
        description={
          resetTarget
            ? `确定将「${resetTarget.plan_name}」本周期已入账流量清零吗？若当前已用尽，将自动恢复生效。注：仅清零当前已入账余额，同 UTC 小时内尚未送达的在途或迟报流量仍按原规则扣费。`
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
            ? `确定移除用户持有的「${deleteTarget.plan_name}」套餐吗？移除后将立即重新计算该用户可用入站并下发服务器。`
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
