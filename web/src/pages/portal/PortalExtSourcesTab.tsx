import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Eye,
  FileCode2,
  GripVertical,
  Info,
  Layers,
  Link2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useDeletePortalExtSource,
  usePortalExtSettings,
  usePortalExtSources,
  useRefreshPortalExtSource,
  useReorderPortalExtSources,
  useUpdatePortalExtSettings,
  useUpdatePortalExtSource,
  type ExtMergePosition,
  type ExtSourceItem,
} from '@/api/extSources'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import { ExtSourceFormDialog } from './ExtSourceFormDialog'
import { ExtSourceNodesDialog } from './ExtSourceNodesDialog'

function formatRefreshInterval(min: number): string {
  if (min >= 60 && min % 60 === 0) return `每 ${min / 60} 小时`
  return `每 ${min} 分钟`
}

function statusBadge(src: ExtSourceItem) {
  if (src.syncing) {
    return <Badge variant="default">同步中…</Badge>
  }
  if (src.last_status === 'ok') {
    return <Badge variant="success">同步正常</Badge>
  }
  if (src.last_status === 'error') {
    return <Badge variant="destructive">拉取失败</Badge>
  }
  return <Badge variant="default">待拉取</Badge>
}

export function PortalExtSourcesTab() {
  const settingsQ = usePortalExtSettings(true)
  const settings = settingsQ.data
  const featureForbidden =
    settingsQ.error instanceof ApiError && settingsQ.error.status === 403
  // CS05: 后端 allowed 已统一计算全局开关与用户覆写（allow 可覆盖全局关闭）
  const canUse = Boolean(settings?.allowed)

  const sourcesQ = usePortalExtSources(canUse)
  const updateSettingsMut = useUpdatePortalExtSettings()
  const updateSourceMut = useUpdatePortalExtSource()
  const deleteSourceMut = useDeletePortalExtSource()
  const reorderMut = useReorderPortalExtSources()
  const refreshMut = useRefreshPortalExtSource()

  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<number | null>(null)
  const [nodesTarget, setNodesTarget] = useState<ExtSourceItem | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<ExtSourceItem | null>(null)
  const [refreshingId, setRefreshingId] = useState<number | null>(null)
  const [draggingId, setDraggingId] = useState<number | null>(null)
  const [dragOverId, setDragOverId] = useState<number | null>(null)

  const sources = useMemo(() => sourcesQ.data ?? [], [sourcesQ.data])

  const totalEnabledNodes = useMemo(
    () => sources.reduce((sum, s) => sum + (s.enabled ? s.node_count : 0), 0),
    [sources],
  )

  const limits = settings?.limits ?? {
    max_sources: 10,
    max_nodes: 500,
    max_bytes: 2 * 1024 * 1024,
    min_refresh_min: 30,
    default_refresh_min: 360,
  }
  const atSourceLimit = sources.length >= limits.max_sources

  const handleToggleMerge = async (checked: boolean) => {
    try {
      await updateSettingsMut.mutateAsync({ merge_enabled: checked })
      toast.success(checked ? '已开启合并到个人订阅' : '已关闭外部订阅合并')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新合并开关失败')
    }
  }

  const handlePositionChange = async (pos: ExtMergePosition) => {
    if (settings?.merge_position === pos) return
    try {
      await updateSettingsMut.mutateAsync({ merge_position: pos })
      toast.success(pos === 'before' ? '外部节点将排在 ZProxy 节点之前' : '外部节点将排在 ZProxy 节点之后')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新排序位置失败')
    }
  }

  const handleToggleSource = async (src: ExtSourceItem, checked: boolean) => {
    try {
      await updateSourceMut.mutateAsync({ id: src.id, body: { enabled: checked } })
      toast.success(checked ? `已启用「${src.name}」` : `已停用「${src.name}」`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '切换启用状态失败')
    }
  }

  const handleRefresh = async (src: ExtSourceItem) => {
    setRefreshingId(src.id)
    try {
      const updated = await refreshMut.mutateAsync(src.id)
      // C18: 根据刷新后真实状态提示成功节点数或失败原因与旧缓存保留状态
      if (updated.last_status === 'error') {
        const kept = updated.node_count > 0 ? `（已保留原有 ${updated.node_count} 个缓存节点）` : ''
        toast.error(`「${src.name}」刷新失败：${updated.last_error || '上游拉取失败'}${kept}`)
      } else {
        toast.success(`「${src.name}」刷新完成，共 ${updated.node_count} 个可用节点`)
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        toast.error(err.message || '刷新过于频繁，每个来源每 5 分钟最多手动刷新 1 次')
      } else {
        toast.error(err instanceof Error ? err.message : '刷新失败')
      }
    } finally {
      setRefreshingId(null)
    }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      await deleteSourceMut.mutateAsync(deleteTarget.id)
      toast.success(`已删除外部来源「${deleteTarget.name}」`)
      setDeleteTarget(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除失败')
    }
  }

  const commitOrder = async (nextList: ExtSourceItem[]) => {
    try {
      await reorderMut.mutateAsync(nextList.map((s) => s.id))
      toast.success('排序已保存')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存排序失败')
    }
  }

  const handleMove = (index: number, delta: -1 | 1) => {
    const target = index + delta
    if (target < 0 || target >= sources.length) return
    const next = [...sources]
    const [moved] = next.splice(index, 1)
    next.splice(target, 0, moved)
    void commitOrder(next)
  }

  const handleDropOn = (targetId: number) => {
    setDragOverId(null)
    if (draggingId === null || draggingId === targetId) {
      setDraggingId(null)
      return
    }
    const fromIdx = sources.findIndex((s) => s.id === draggingId)
    const toIdx = sources.findIndex((s) => s.id === targetId)
    setDraggingId(null)
    if (fromIdx < 0 || toIdx < 0) return
    const next = [...sources]
    const [moved] = next.splice(fromIdx, 1)
    next.splice(toIdx, 0, moved)
    void commitOrder(next)
  }

  if (settingsQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">外部订阅</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">正在加载外部订阅配置…</p>
        </div>
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-32 w-full" />
          </CardContent>
        </Card>
      </div>
    )
  }

  if (settingsQ.isError && !featureForbidden) {
    return (
      <div className="flex flex-col gap-5">
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">外部订阅</h1>
        <ErrorState
          title="暂时无法加载外部订阅设置"
          message={settingsQ.error instanceof Error ? settingsQ.error.message : '请稍后重试'}
          onRetry={() => void settingsQ.refetch()}
        />
      </div>
    )
  }

  // 功能未开启或当前账号无权限
  if (featureForbidden || !canUse) {
    const isGlobalDisabled = featureForbidden || !settings?.feature_enabled
    return (
      <div className="flex flex-col gap-5">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">外部订阅</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            将你自己的第三方订阅链接或手动节点合并到 ZProxy 个人订阅中统一输出
          </p>
        </div>
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Lock />}
              title={isGlobalDisabled ? '外部订阅合并功能未开启' : '当前账号未开通外部订阅权限'}
              description={
                isGlobalDisabled
                  ? '管理员尚未全局开启「外部订阅合并」功能。如需将个人外部代理节点合并进订阅，请联系管理员在系统设置的「订阅」页开启。'
                  : '管理员已限制当前账号使用外部订阅合并功能。如有需要，请联系管理员调整你的账号权限。'
              }
            />
          </CardContent>
        </Card>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">外部订阅</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            添加你自己的第三方订阅链接或手动节点，开启合并后将随原有 ZProxy 订阅链接一同输出
          </p>
        </div>
        <Button
          variant="default"
          size="sm"
          disabled={atSourceLimit}
          onClick={() => {
            setEditingId(null)
            setFormOpen(true)
          }}
        >
          <Plus className="size-4" />
          添加外部来源
        </Button>
      </div>

      {/* 顶部控制卡：合并开关、位置、限额用量与说明 */}
      <Card>
        <CardHeader className="pb-3">
          <div className="min-w-0">
            <CardTitle className="flex flex-wrap items-center gap-2">
              <span>合并到我的订阅</span>
              <Badge variant={settings?.merge_enabled ? 'success' : 'default'}>
                {settings?.merge_enabled ? '已开启合并' : '未开启合并'}
              </Badge>
            </CardTitle>
            <CardDescription>
              开启后，原有订阅链接将自动融合已启用的外部节点，并按目标客户端能力自动过滤
            </CardDescription>
          </div>
          <Switch
            checked={Boolean(settings?.merge_enabled)}
            disabled={updateSettingsMut.isPending}
            onChange={(v) => void handleToggleMerge(v)}
            ariaLabel="合并到我的订阅"
          />
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/25 p-3">
              <div className="text-[12px] font-medium text-muted-foreground">外部节点输出位置</div>
              <SegmentedControl
                value={settings?.merge_position ?? 'after'}
                onChange={(v) => void handlePositionChange(v)}
                items={[
                  { value: 'after', label: 'ZProxy 节点之后' },
                  { value: 'before', label: 'ZProxy 节点之前' },
                ]}
              />
              <div className="text-[11px] leading-relaxed text-muted-subtle">
                自定义节点排序后以排序为准，新节点按此位置追加。
              </div>
            </div>

            <div className="flex flex-col justify-between gap-2 rounded-[8px] border border-border bg-muted/25 p-3">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-medium text-muted-foreground">来源数量限额</span>
                <span className="tabular-mono font-semibold text-foreground">
                  {sources.length} / {limits.max_sources}
                </span>
              </div>
              <Progress
                value={limits.max_sources > 0 ? Math.min(100, (sources.length / limits.max_sources) * 100) : 0}
              />
            </div>

            <div className="flex flex-col justify-between gap-2 rounded-[8px] border border-border bg-muted/25 p-3">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-medium text-muted-foreground">已启用外部节点</span>
                <span className="tabular-mono font-semibold text-foreground">
                  {totalEnabledNodes} / {limits.max_nodes}
                </span>
              </div>
              <Progress
                value={limits.max_nodes > 0 ? Math.min(100, (totalEnabledNodes / limits.max_nodes) * 100) : 0}
              />
            </div>
          </div>

          <div className="flex items-start gap-2 rounded-[8px] border border-border bg-muted/30 px-3.5 py-2.5 text-[12px] leading-relaxed text-muted-foreground">
            <Info className="mt-0.5 size-4 shrink-0 text-primary" />
            <span>
              个人外部来源的节点不经过 ZProxy 服务器，因此 ZProxy 的访问控制规则、审计与流量统计均不适用于外部节点；订阅响应头中的流量用量仍仅反映你的 ZProxy 套餐。
            </span>
          </div>
        </CardContent>
      </Card>

      {/* 来源列表 */}
      {sourcesQ.isLoading ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-20 w-full" />
            <Skeleton className="h-20 w-full" />
          </CardContent>
        </Card>
      ) : sourcesQ.isError ? (
        <ErrorState
          title="加载外部来源列表失败"
          message={sourcesQ.error instanceof Error ? sourcesQ.error.message : '请稍后重试'}
          onRetry={() => void sourcesQ.refetch()}
        />
      ) : sources.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Layers />}
              title="还没有外部订阅来源"
              description="你可以添加第三方机场订阅链接，或直接粘贴多个代理节点 URI / Clash 配置片段。"
              action={
                <Button
                  variant="default"
                  size="sm"
                  onClick={() => {
                    setEditingId(null)
                    setFormOpen(true)
                  }}
                >
                  <Plus className="size-4" />
                  添加第一个外部来源
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <div className="flex flex-col gap-3">
          {sources.map((src, idx) => {
            const isDragging = draggingId === src.id
            const isDragOver = dragOverId === src.id && draggingId !== src.id
            return (
              <Card
                key={src.id}
                draggable={sources.length > 1}
                onDragStart={() => setDraggingId(src.id)}
                onDragOver={(e) => {
                  e.preventDefault()
                  if (dragOverId !== src.id) setDragOverId(src.id)
                }}
                onDragLeave={() => {
                  if (dragOverId === src.id) setDragOverId(null)
                }}
                onDrop={(e) => {
                  e.preventDefault()
                  handleDropOn(src.id)
                }}
                onDragEnd={() => {
                  setDraggingId(null)
                  setDragOverId(null)
                }}
                className={cn(
                  'transition-all',
                  !src.enabled && 'opacity-75',
                  isDragging && 'opacity-50',
                  isDragOver && 'ring-2 ring-primary',
                )}
              >
                <CardContent className="flex flex-col gap-3 p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="flex min-w-0 flex-1 items-start gap-2.5">
                      {sources.length > 1 && (
                        <div
                          className="mt-0.5 hidden cursor-grab text-muted-subtle hover:text-foreground sm:block"
                          title="拖拽调整排序"
                        >
                          <GripVertical className="size-4" />
                        </div>
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-[14.5px] font-semibold text-foreground">
                            {src.name}
                          </span>
                          <Badge variant="default">
                            {src.kind === 'url' ? (
                              <>
                                <Link2 className="size-3" />
                                订阅链接
                              </>
                            ) : (
                              <>
                                <FileCode2 className="size-3" />
                                手动节点
                              </>
                            )}
                          </Badge>
                          {statusBadge(src)}
                          {!src.enabled && <Badge variant="default">已停用</Badge>}
                        </div>

                        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
                          {src.kind === 'url' && src.url_host && (
                            <span className="tabular-mono truncate max-w-[240px]" title={src.url_host}>
                              主机：{src.url_host}
                            </span>
                          )}
                          <span className="tabular-mono">
                            有效节点 <strong className="text-foreground">{src.node_count}</strong>
                          </span>
                          {src.skipped_count > 0 && (
                            <span className="tabular-mono text-warning">
                              跳过 {src.skipped_count}
                            </span>
                          )}
                          {src.kind === 'url' && (
                            <span>{formatRefreshInterval(src.refresh_interval_min)}</span>
                          )}
                          <span>
                            更新：{src.last_fetch_at > 0 ? fmtTime(src.last_fetch_at) : '尚未同步'}
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      <Switch
                        checked={src.enabled}
                        disabled={updateSourceMut.isPending}
                        onChange={(v) => void handleToggleSource(src, v)}
                        ariaLabel={`启用来源 ${src.name}`}
                      />
                      {sources.length > 1 && (
                        <div className="inline-flex items-center gap-0.5 sm:hidden">
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            disabled={idx === 0 || reorderMut.isPending}
                            onClick={() => handleMove(idx, -1)}
                            aria-label="上移"
                          >
                            <ArrowUp className="size-3.5" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            disabled={idx === sources.length - 1 || reorderMut.isPending}
                            onClick={() => handleMove(idx, 1)}
                            aria-label="下移"
                          >
                            <ArrowDown className="size-3.5" />
                          </Button>
                        </div>
                      )}
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => setNodesTarget(src)}
                      >
                        <Eye className="size-3.5" />
                        节点
                      </Button>
                      {src.kind === 'url' && (
                        <Button
                          variant="outline"
                          size="xs"
                          disabled={refreshingId === src.id}
                          onClick={() => void handleRefresh(src)}
                        >
                          <RefreshCw className={cn('size-3.5', refreshingId === src.id && 'animate-spin')} />
                          刷新
                        </Button>
                      )}
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => {
                          setEditingId(src.id)
                          setFormOpen(true)
                        }}
                      >
                        <Pencil className="size-3.5" />
                        编辑
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`删除来源 ${src.name}`}
                        onClick={() => setDeleteTarget(src)}
                        className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                      >
                        <Trash2 className="size-3.5" />
                      </Button>
                    </div>
                  </div>

                  {src.last_error && (
                    <div className="flex items-start gap-2 rounded-[6px] border border-destructive/30 bg-destructive/10 px-3 py-2 text-[12px] text-destructive">
                      <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                      <span className="min-w-0 break-all">{src.last_error}</span>
                    </div>
                  )}
                </CardContent>
              </Card>
            )
          })}
        </div>
      )}

      <ExtSourceFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        editingId={editingId}
        limits={limits}
      />

      <ExtSourceNodesDialog
        key={nodesTarget?.id ?? 0}
        source={nodesTarget}
        onClose={() => setNodesTarget(null)}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title={deleteTarget ? `删除外部来源「${deleteTarget.name}」` : '删除外部来源'}
        description="删除后该来源的缓存节点将立即从你的个人订阅中移除，此操作不可撤销。"
        confirmLabel="确认删除"
        destructive
        loading={deleteSourceMut.isPending}
        onConfirm={() => void handleDelete()}
      />
    </div>
  )
}
