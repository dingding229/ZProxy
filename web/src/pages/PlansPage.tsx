import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  Gauge,
  Package,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
  Users,
} from 'lucide-react'
import { toast } from 'sonner'
import { useDeletePlan, usePlans, useSyncPlan, type Plan } from '@/api/plans'
import { useSubNodes } from '@/api/subNodes'
import { ApiError } from '@/api/http'
import { formatCountRule, formatPlanPeriod, formatPlanQuota } from '@/lib/plans'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { PlanFormDialog } from '@/components/plans/PlanFormDialog'

export function PlansPage() {
  const plansQ = usePlans()
  const subNodesQ = useSubNodes()
  const deleteMut = useDeletePlan()
  const syncMut = useSyncPlan()

  const [formOpen, setFormOpen] = useState(false)
  const [editingPlan, setEditingPlan] = useState<Plan | null>(null)
  const [syncTarget, setSyncTarget] = useState<Plan | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<Plan | null>(null)
  const [migrateToId, setMigrateToId] = useState('')

  const plans = useMemo(() => plansQ.data ?? [], [plansQ.data])
  const subNodeLabelMap = useMemo(() => {
    const m = new Map<number, { label: string; hidden: boolean }>()
    for (const sn of subNodesQ.data ?? []) {
      const inbName = sn.inbound_name || sn.inbound_tag || `#${sn.inbound_id}`
      const label =
        sn.kind === 'direct'
          ? `[直连] ${inbName}`
          : sn.kind === 'external'
            ? `[外部] ${sn.ext_entry_name || `#${sn.ext_entry_id ?? ''}`} → ${inbName}`
            : `[中转] ${sn.relay_node_name || `#${sn.relay_node_id}`} → ${inbName}`
      m.set(sn.id, { label, hidden: !sn.visible })
    }
    return m
  }, [subNodesQ.data])

  const openCreate = () => {
    setEditingPlan(null)
    setFormOpen(true)
  }

  const openEdit = (p: Plan) => {
    setEditingPlan(p)
    setFormOpen(true)
  }

  const openDelete = (p: Plan) => {
    setDeleteTarget(p)
    setMigrateToId('')
  }

  const handleConfirmSync = async () => {
    if (!syncTarget) return
    try {
      const res = await syncMut.mutateAsync(syncTarget.id)
      toast.success(`已同步套餐「${syncTarget.name}」参数至 ${res.synced_count} 份用户套餐`)
      setSyncTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '同步套餐失败')
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    const migrateNum = migrateToId ? Number(migrateToId) : undefined
    try {
      await deleteMut.mutateAsync({ id: deleteTarget.id, migrateTo: migrateNum })
      toast.success(
        migrateNum
          ? `已将占用用户迁移并删除套餐「${deleteTarget.name}」`
          : `已删除套餐「${deleteTarget.name}」`,
      )
      setDeleteTarget(null)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'plan_in_use') {
        toast.error('该套餐仍有用户持有，请选择迁移目标套餐或先解除用户套餐后再删除')
      } else {
        toast.error(err instanceof ApiError ? err.message : '删除套餐失败')
      }
    }
  }

  const migrationOptions = useMemo(() => {
    if (!deleteTarget) return []
    return plans
      .filter((p) => p.id !== deleteTarget.id)
      .map((p) => ({ value: String(p.id), label: `${p.name}（${formatPlanQuota(p.quota_bytes)}）` }))
  }, [plans, deleteTarget])

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">套餐管理</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            管理流量额度、计量周期、限速与订阅节点组合模板；用户必须绑定有效套餐才能获得节点
          </p>
        </div>
        <Button variant="default" onClick={openCreate}>
          <Plus />
          新建套餐
        </Button>
      </div>

      {plansQ.isLoading && plans.length === 0 ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {[0, 1, 2].map((i) => (
            <Card key={i}>
              <CardContent className="flex flex-col gap-3">
                <Skeleton className="h-6 w-40" />
                <Skeleton className="h-16 w-full" />
                <Skeleton className="h-8 w-full" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : plansQ.isError ? (
        <ErrorState
          title="加载套餐列表失败"
          message={plansQ.error instanceof Error ? plansQ.error.message : '请稍后重试'}
          onRetry={() => void plansQ.refetch()}
        />
      ) : plans.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Package />}
              title="还没有任何套餐模板"
              description="创建套餐并勾选订阅节点后，在用户详情中为用户开通套餐；未绑定有效套餐的用户订阅为空。"
              action={
                <Button variant="default" onClick={openCreate}>
                  <Plus />
                  新建第一个套餐
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {plans.map((p) => (
            <Card key={p.id} className="flex flex-col">
              <CardHeader className="pb-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle className="truncate">{p.name}</CardTitle>
                    <Badge variant="teal" className="tabular-mono text-[11px]">
                      {formatPlanQuota(p.quota_bytes)}
                    </Badge>
                  </div>
                  <CardDescription className="mt-1">
                    {formatPlanPeriod(p.period_kind, p.reset_day, p.period_days)} ·{' '}
                    {formatCountRule(p.count_mode, p.multiplier)}
                  </CardDescription>
                </div>
                <Badge className="tabular-mono shrink-0 text-[11px]">
                  <Users className="mr-1 size-3" />
                  {p.user_count} 实例
                </Badge>
              </CardHeader>

              <CardContent className="flex flex-1 flex-col gap-3.5">
                <div className="grid grid-cols-2 gap-2 rounded-[8px] border border-border bg-muted/40 p-2.5 text-[12px] sm:grid-cols-4">
                  <div>
                    <div className="text-[11px] text-muted-foreground">单入站限速</div>
                    <div className="tabular-mono font-semibold text-foreground">
                      {p.rate_mbps > 0 ? `${p.rate_mbps} Mbps` : '不限'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-muted-foreground">并发上限</div>
                    <div className="tabular-mono font-semibold text-foreground">
                      {p.max_conns > 0 ? `${p.max_conns}` : '不限'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-muted-foreground">在线 IP 上限</div>
                    <div className="tabular-mono font-semibold text-foreground">
                      {p.max_online_ips > 0
                        ? `${p.max_online_ips}（${p.online_ip_action === 'reject' ? '拒绝' : '告警'}）`
                        : '不限'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-muted-foreground">默认时长</div>
                    <div className="tabular-mono font-semibold text-foreground">
                      {p.duration_days > 0 ? `${p.duration_days} 天` : '永久'}
                    </div>
                  </div>
                </div>

                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between text-[12px] text-muted-foreground">
                    <span>包含订阅节点（{p.sub_node_ids.length}）</span>
                    {p.rate_mbps > 0 && (
                      <span className="inline-flex items-center gap-1 text-[11px]">
                        <Gauge className="size-3" />
                        按入站生效
                      </span>
                    )}
                  </div>
                  {p.sub_node_ids.length === 0 ? (
                    <span className="text-[12px] text-muted-foreground">暂未绑定订阅节点</span>
                  ) : (
                    <div className="flex flex-wrap gap-1">
                      {p.sub_node_ids.slice(0, 6).map((id) => {
                        const info = subNodeLabelMap.get(id)
                        return (
                          <Badge
                            key={id}
                            variant={info?.hidden ? 'warning' : 'default'}
                            className="max-w-full truncate text-[10px]"
                          >
                            {info ? info.label : `#${id}`}
                            {info?.hidden ? '（隐）' : ''}
                          </Badge>
                        )
                      })}
                      {p.sub_node_ids.length > 6 && (
                        <Badge className="text-[10px]">+{p.sub_node_ids.length - 6}</Badge>
                      )}
                    </div>
                  )}
                </div>

                {p.note && (
                  <p className="m-0 truncate text-[12px] text-muted-foreground" title={p.note}>
                    备注：{p.note}
                  </p>
                )}

                <div className="mt-auto flex flex-wrap items-center justify-end gap-1.5 border-t border-border pt-3">
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={p.user_count === 0}
                    title={p.user_count === 0 ? '暂无已开通实例' : '将模板额度/限速同步到全部实例'}
                    onClick={() => setSyncTarget(p)}
                  >
                    <RefreshCw className="size-3" />
                    同步到全部实例
                  </Button>
                  <Button variant="outline" size="xs" onClick={() => openEdit(p)}>
                    <Pencil className="size-3" />
                    编辑
                  </Button>
                  <Button
                    variant="destructive-outline"
                    size="xs"
                    onClick={() => openDelete(p)}
                  >
                    <Trash2 className="size-3" />
                    删除
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <PlanFormDialog open={formOpen} onOpenChange={setFormOpen} existing={editingPlan} />

      <ConfirmDialog
        open={Boolean(syncTarget)}
        onOpenChange={(v) => {
          if (!v) setSyncTarget(null)
        }}
        title="同步模板到全部实例"
        description={
          syncTarget
            ? `确定将套餐「${syncTarget.name}」的额度、周期、计量方式、限速与并发上限覆写到当前 ${syncTarget.user_count} 份用户套餐实例吗？系统将立即重新评估状态并下发服务器配置。`
            : ''
        }
        confirmLabel="确认同步"
        loading={syncMut.isPending}
        onConfirm={() => void handleConfirmSync()}
      />

      <Dialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="删除套餐模板"
        footer={
          <>
            <Button
              variant="outline"
              onClick={() => setDeleteTarget(null)}
              disabled={deleteMut.isPending}
            >
              取消
            </Button>
            <Button
              variant="destructive"
              disabled={
                deleteMut.isPending ||
                Boolean(deleteTarget && deleteTarget.user_count > 0 && !migrateToId)
              }
              onClick={() => void handleConfirmDelete()}
            >
              {deleteMut.isPending
                ? '删除中…'
                : deleteTarget && deleteTarget.user_count > 0
                  ? '迁移并删除'
                  : '确认删除'}
            </Button>
          </>
        }
      >
        {deleteTarget && (
          <div className="flex flex-col gap-3 text-[13px]">
            {deleteTarget.user_count > 0 ? (
              <>
                <div className="flex items-start gap-2.5 rounded-[8px] border border-warning/40 bg-warning-soft px-3 py-2.5 text-[12px]">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
                  <div>
                    套餐「<strong>{deleteTarget.name}</strong>」当前被{' '}
                    <strong className="tabular-mono">{deleteTarget.user_count}</strong>{' '}
                    份用户套餐占用，不能直接删除。请选择一个目标模板迁移这些实例，或先在用户详情页手动解除。
                  </div>
                </div>
                {migrationOptions.length === 0 ? (
                  <p className="m-0 text-[12px] text-destructive">
                    暂无其他套餐模板可供迁移，请先创建一个新套餐或手动解除所有用户套餐。
                  </p>
                ) : (
                  <div className="flex flex-col gap-1.5">
                    <Label>迁移到目标套餐</Label>
                    <Select
                      value={migrateToId}
                      onChange={setMigrateToId}
                      placeholder="请选择迁移目标套餐..."
                      options={migrationOptions}
                      className="w-full"
                    />
                  </div>
                )}
              </>
            ) : (
              <p className="m-0 text-foreground-secondary">
                确定删除套餐模板「<strong>{deleteTarget.name}</strong>」吗？此操作不可撤销。
              </p>
            )}
          </div>
        )}
      </Dialog>
    </div>
  )
}
