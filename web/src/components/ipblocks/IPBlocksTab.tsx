import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldBan,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useBatchDeleteIPBlocks,
  useDeleteIPBlock,
  useIPBlockCandidates,
  useIPBlockSettings,
  useIPBlocks,
  useUpdateIPBlock,
  type IPBlockItem,
} from '@/api/ipBlocks'
import { useIPLists, useKickedIPs } from '@/api/ipLists'
import { useNodes } from '@/api/nodes'
import { useSubIPBans } from '@/api/subSecurity'
import { IpWithGeo } from '@/components/IpWithGeo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tooltip } from '@/components/ui/tooltip'
import { fmtTime } from '@/lib/format'
import { useUrlIntParam, useUrlParam } from '@/lib/useUrlParams'
import { formatDisplayPrefix, formatRemainingTime, stripCIDRMask } from '@/lib/ipBlockUtils'
import { IPBlockAddDialog } from './IPBlockAddDialog'
import { IPBlockAutoSettingsCard } from './IPBlockAutoSettingsCard'
import { IPBlockCandidatesCard } from './IPBlockCandidatesCard'
import { IPBlockEditDialog } from './IPBlockEditDialog'
import { IPBlockLookupCard } from './IPBlockLookupCard'
import { IPListsSubTab } from './IPListsSubTab'
import { KickedIPsSubTab } from './KickedIPsSubTab'
import { SubBansSubTab } from './SubBansSubTab'

export type IPBlockSubTab =
  | 'node-blocks'
  | 'lists'
  | 'sub-bans'
  | 'kicked'
  | 'candidates'
  | 'settings'

const PAGE_SIZE = 20

function formatScopeLabel(item: IPBlockItem, nodeNameMap: Map<number, string>): string {
  if (item.all_nodes) return '全部节点'
  if (item.node_ids.length === 0) return '节点已删（已停用）'
  const names = item.node_ids.map((id) => nodeNameMap.get(id) ?? `#${id}`)
  if (names.length <= 2) return names.join('、')
  return `${names.slice(0, 2).join('、')} 等 ${names.length} 个`
}

export function IPBlocksTab({
  subTab = 'node-blocks',
  onSubTabChange,
}: {
  subTab?: IPBlockSubTab
  onSubTabChange?: (next: IPBlockSubTab) => void
}) {
  const [localSubTab, setLocalSubTab] = useState<IPBlockSubTab>(subTab)
  const activeSubTab = onSubTabChange ? subTab : localSubTab
  const setSubTab = onSubTabChange ?? setLocalSubTab

  const [q, setQ] = useUrlParam('q', '')
  const [searchInput, setSearchInput] = useState(q)
  const [sourceFilter, setSourceFilter] = useUrlParam<'all' | 'manual' | 'auto'>(
    'source',
    'all',
    ['all', 'manual', 'auto'] as const,
  )
  const [statusFilter, setStatusFilter] = useUrlParam<'all' | 'active' | 'expired' | 'disabled'>(
    'status',
    'all',
    ['all', 'active', 'expired', 'disabled'] as const,
  )
  const [page, setPage] = useUrlIntParam('page', 1, 1)
  const [selectedIds, setSelectedIds] = useState<number[]>([])

  useEffect(() => {
    setSearchInput(q)
  }, [q])

  const [addOpen, setAddOpen] = useState(false)
  const [editingItem, setEditingItem] = useState<IPBlockItem | null>(null)
  const [deletingItem, setDeletingItem] = useState<IPBlockItem | null>(null)
  const [batchDeleteOpen, setBatchDeleteOpen] = useState(false)
  const [expandedHitId, setExpandedHitId] = useState<number | null>(null)

  const listQ = useIPBlocks({
    q: q || undefined,
    source: sourceFilter !== 'all' ? sourceFilter : undefined,
    status: statusFilter !== 'all' ? statusFilter : undefined,
    page,
    page_size: PAGE_SIZE,
  })
  const settingsQ = useIPBlockSettings()
  const listsQ = useIPLists()
  const subBansQ = useSubIPBans()
  const kickedQ = useKickedIPs()
  const candidatesQ = useIPBlockCandidates({ page: 1, page_size: 1 })
  const nodesQ = useNodes()

  const updateM = useUpdateIPBlock()
  const deleteM = useDeleteIPBlock()
  const batchDeleteM = useBatchDeleteIPBlocks()

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodesQ.data ?? []) m.set(n.id, n.name)
    return m
  }, [nodesQ.data])

  const items = useMemo(() => listQ.data?.items ?? [], [listQ.data?.items])
  const total = listQ.data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))

  useEffect(() => {
    if (listQ.data && page > totalPages) {
      setPage(totalPages)
    }
  }, [listQ.data, page, totalPages, setPage])

  useEffect(() => {
    setSelectedIds([])
  }, [q, sourceFilter, statusFilter])
  const unsupportedNodes = settingsQ.data?.unsupported_nodes ?? []
  const nowSec = Math.floor(Date.now() / 1000)

  const visibleIdSet = useMemo(() => new Set(items.map((it) => it.id)), [items])
  const selectedOnPage = useMemo(
    () => selectedIds.filter((id) => visibleIdSet.has(id)),
    [selectedIds, visibleIdSet],
  )
  const allOnPageSelected = items.length > 0 && selectedOnPage.length === items.length

  const toggleSelectAll = () => {
    if (allOnPageSelected) {
      setSelectedIds((prev) => prev.filter((id) => !visibleIdSet.has(id)))
    } else {
      const merged = new Set([...selectedIds, ...items.map((it) => it.id)])
      setSelectedIds(Array.from(merged))
    }
  }

  const toggleSelectOne = (id: number) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    )
  }

  const handleToggleEnabled = async (item: IPBlockItem, nextEnabled: boolean) => {
    const label = formatDisplayPrefix(item.prefix)
    try {
      await updateM.mutateAsync({ id: item.id, data: { enabled: nextEnabled } })
      toast.success(nextEnabled ? `已启用 ${label}` : `已停用 ${label}`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '操作失败')
    }
  }

  const handleDelete = async () => {
    if (!deletingItem) return
    const label = formatDisplayPrefix(deletingItem.prefix)
    try {
      await deleteM.mutateAsync(deletingItem.id)
      toast.success(`已删除屏蔽规则 ${label}`)
      setSelectedIds((prev) => prev.filter((id) => id !== deletingItem.id))
      setDeletingItem(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除失败')
    }
  }

  const handleBatchDelete = async () => {
    if (selectedIds.length === 0) return
    try {
      await batchDeleteM.mutateAsync(selectedIds)
      toast.success(`已批量删除 ${selectedIds.length} 条屏蔽规则`)
      setSelectedIds([])
      setBatchDeleteOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '批量删除失败')
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <IPBlockLookupCard />

      <div data-allow-h-scroll className="-mx-1 overflow-x-auto px-1 [scrollbar-width:none]">
        <SegmentedControl
          value={activeSubTab}
          onChange={setSubTab}
          asTabs
          className="flex-nowrap"
          items={[
            { value: 'node-blocks', label: '节点屏蔽', badge: total },
            { value: 'lists', label: '名单', badge: listsQ.data?.length ?? 0 },
            { value: 'sub-bans', label: '订阅封禁', badge: subBansQ.data?.length ?? 0 },
            { value: 'kicked', label: '踢出的 IP', badge: kickedQ.data?.length ?? 0 },
            { value: 'candidates', label: '待确认', badge: candidatesQ.data?.total ?? 0 },
            { value: 'settings', label: '设置' },
          ]}
        />
      </div>

      {activeSubTab === 'lists' && <IPListsSubTab />}
      {activeSubTab === 'sub-bans' && <SubBansSubTab />}
      {activeSubTab === 'kicked' && <KickedIPsSubTab />}
      {activeSubTab === 'candidates' && <IPBlockCandidatesCard alwaysShow />}
      {activeSubTab === 'settings' && <IPBlockAutoSettingsCard />}

      {activeSubTab === 'node-blocks' && (
        <>
          {unsupportedNodes.length > 0 && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-3 text-[12px] leading-relaxed text-warning"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>
                以下节点需升级 Agent 才能生效：
                <strong className="font-semibold">
                  {unsupportedNodes.map((n) => n.name).join('、')}
                </strong>
              </span>
            </div>
          )}

          <Card>
            <CardHeader className="flex-wrap gap-3">
              <div>
                <CardTitle>节点屏蔽列表</CardTitle>
                <CardDescription>
                  拦截的是「连节点」：按来源 IP / CIDR 在节点入口处拦截连接，支持手动添加与自动检测封禁。
                </CardDescription>
              </div>
          <div className="flex flex-wrap items-center gap-2">
            {selectedIds.length > 0 && (
              <Button
                size="sm"
                variant="destructive"
                onClick={() => setBatchDeleteOpen(true)}
                disabled={batchDeleteM.isPending}
              >
                <Trash2 className="size-3.5" />
                批量删除 ({selectedIds.length})
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              onClick={() => void listQ.refetch()}
              disabled={listQ.isFetching}
            >
              <RefreshCw className={`size-3.5 ${listQ.isFetching ? 'animate-spin' : ''}`} />
              刷新
            </Button>
            <Button variant="default" size="sm" onClick={() => setAddOpen(true)}>
              <Plus className="size-3.5" />
              添加屏蔽
            </Button>
          </div>
        </CardHeader>

        {/* 搜索与筛选栏 */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <form
              className="flex items-center gap-1.5"
              onSubmit={(e) => {
                e.preventDefault()
                setQ(searchInput)
                setPage(1)
              }}
            >
              <div className="relative w-full sm:w-[220px]">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={searchInput}
                  onChange={(e) => {
                    setSearchInput(e.target.value)
                    if (e.target.value === '') {
                      setQ('')
                      setPage(1)
                    }
                  }}
                  placeholder="搜索 IP、网段或备注…"
                  className="h-[34px] pl-8 text-[13px]"
                />
              </div>
              <Button type="submit" variant="outline" size="sm">
                搜索
              </Button>
            </form>

            <Select
              value={sourceFilter}
              onChange={(v) => {
                setSourceFilter(v as 'all' | 'manual' | 'auto')
                setPage(1)
              }}
              options={[
                { value: 'all', label: '全部来源' },
                { value: 'manual', label: '手动添加' },
                { value: 'auto', label: '自动封禁' },
              ]}
              ariaLabel="按来源筛选"
            />

            <Select
              value={statusFilter}
              onChange={(v) => {
                setStatusFilter(v as 'all' | 'active' | 'expired' | 'disabled')
                setPage(1)
              }}
              options={[
                { value: 'all', label: '全部状态' },
                { value: 'active', label: '生效中' },
                { value: 'expired', label: '已过期' },
                { value: 'disabled', label: '已停用' },
              ]}
              ariaLabel="按状态筛选"
            />
          </div>

          <span className="tabular-mono text-[12px] text-muted-foreground">
            共 {total} 条
          </span>
        </div>

        <CardContent className="p-0">
          {listQ.isLoading ? (
            <div className="flex flex-col gap-2.5 p-4">
              {[0, 1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : listQ.isError ? (
            <div className="p-4">
              <ErrorState
                title="加载 IP 屏蔽列表失败"
                message={listQ.error instanceof Error ? listQ.error.message : '请稍后重试'}
                onRetry={() => void listQ.refetch()}
              />
            </div>
          ) : items.length === 0 ? (
            <EmptyState
              icon={<ShieldBan />}
              title="暂无 IP 屏蔽记录"
              description="点击右上角「添加屏蔽」手动封禁恶意来源 IP，或在「设置」标签开启自动屏蔽。"
              action={
                <Button variant="outline" size="sm" onClick={() => setAddOpen(true)}>
                  <Plus className="size-3.5" />
                  添加屏蔽
                </Button>
              }
            />
          ) : (
            <>
              {/* 桌面端表格 */}
              <div className="hidden overflow-x-auto md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-10">
                        <input
                          type="checkbox"
                          checked={allOnPageSelected}
                          onChange={toggleSelectAll}
                          aria-label="全选当前页"
                          className="size-3.5 cursor-pointer accent-primary"
                        />
                      </TableHead>
                      <TableHead>IP / CIDR</TableHead>
                      <TableHead>归属地</TableHead>
                      <TableHead>来源</TableHead>
                      <TableHead>原因 / 备注</TableHead>
                      <TableHead>生效范围</TableHead>
                      <TableHead className="text-right">拦截</TableHead>
                      <TableHead>剩余时长</TableHead>
                      <TableHead>启用</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {items.map((item) => {
                      const rem = formatRemainingTime(item.expires_at, nowSec)
                      const displayPrefix = formatDisplayPrefix(item.prefix)
                      const ipForGeo = stripCIDRMask(item.prefix)
                      const scopeLabel = formatScopeLabel(item, nodeNameMap)
                      const checked = selectedIds.includes(item.id)
                      const hitTooltip = `丢弃数据包：${item.hit_packets} · 连接次数为近似值，客户端重试会重复计数`
                      return (
                        <TableRow key={item.id}>
                          <TableCell>
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleSelectOne(item.id)}
                              aria-label={`选择 ${displayPrefix}`}
                              className="size-3.5 cursor-pointer accent-primary"
                            />
                          </TableCell>
                          <TableCell className="font-mono text-[12px] font-medium text-foreground">
                            {displayPrefix}
                          </TableCell>
                          <TableCell className="text-[12px] text-muted-foreground">
                            <IpWithGeo ip={ipForGeo} geoOnly />
                          </TableCell>
                          <TableCell>
                            <Badge variant={item.source === 'auto' ? 'warning' : 'info'}>
                              {item.source === 'auto' ? '自动' : '手动'}
                            </Badge>
                          </TableCell>
                          <TableCell className="max-w-[220px] text-[12px]">
                            {item.reason && (
                              <div className="truncate text-foreground" title={item.reason}>
                                {item.reason}
                              </div>
                            )}
                            {item.remark && (
                              <div
                                className="truncate text-muted-foreground"
                                title={item.remark}
                              >
                                {item.remark}
                              </div>
                            )}
                            {!item.reason && !item.remark && (
                              <span className="text-muted-foreground">—</span>
                            )}
                          </TableCell>
                          <TableCell className="text-[12px] text-foreground-secondary">
                            {scopeLabel}
                          </TableCell>
                          <TableCell className="tabular-mono text-right text-[12px]">
                            <Tooltip content={hitTooltip} side="top">
                              <button
                                type="button"
                                className="cursor-help border-b border-dashed border-muted-foreground/50 font-medium text-foreground"
                                aria-label={`拦截 ${item.hit_count} 次连接，${hitTooltip}`}
                              >
                                {item.hit_count} 次连接
                              </button>
                            </Tooltip>
                            {item.last_hit_at > 0 && (
                              <div
                                className="text-[11px] text-muted-foreground"
                                title={fmtTime(item.last_hit_at, 'full')}
                              >
                                {fmtTime(item.last_hit_at, 'relative')}
                              </div>
                            )}
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-[12px]">
                            <Badge
                              variant={
                                rem.expired
                                  ? 'default'
                                  : rem.permanent
                                    ? 'destructive'
                                    : 'warning'
                              }
                            >
                              {rem.label}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Switch
                              checked={item.enabled}
                              disabled={updateM.isPending}
                              onChange={(v) => void handleToggleEnabled(item, v)}
                              ariaLabel={`切换 ${displayPrefix} 启用状态`}
                            />
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                size="xs"
                                variant="ghost"
                                onClick={() => setEditingItem(item)}
                                aria-label={`编辑 ${displayPrefix}`}
                              >
                                <Pencil className="size-3.5" />
                              </Button>
                              <Button
                                size="xs"
                                variant="ghost"
                                className="text-destructive hover:text-destructive"
                                onClick={() => setDeletingItem(item)}
                                aria-label={`删除 ${displayPrefix}`}
                              >
                                <Trash2 className="size-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>

              {/* 移动端卡片列表（390px 无横向溢出） */}
              <div className="flex flex-col gap-2.5 p-3 md:hidden">
                {items.map((item) => {
                  const rem = formatRemainingTime(item.expires_at, nowSec)
                  const displayPrefix = formatDisplayPrefix(item.prefix)
                  const ipForGeo = stripCIDRMask(item.prefix)
                  const scopeLabel = formatScopeLabel(item, nodeNameMap)
                  const checked = selectedIds.includes(item.id)
                  const hitExpanded = expandedHitId === item.id
                  return (
                    <div
                      key={item.id}
                      className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/25 p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex min-w-0 items-start gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleSelectOne(item.id)}
                            aria-label={`选择 ${displayPrefix}`}
                            className="mt-1 size-3.5 shrink-0 cursor-pointer accent-primary"
                          />
                          <div className="min-w-0">
                            <div className="break-all font-mono text-[13px] font-semibold text-foreground">
                              {displayPrefix}
                            </div>
                            <div className="mt-0.5 text-[11px] text-muted-foreground">
                              <IpWithGeo ip={ipForGeo} geoOnly />
                            </div>
                          </div>
                        </div>
                        <Switch
                          checked={item.enabled}
                          disabled={updateM.isPending}
                          onChange={(v) => void handleToggleEnabled(item, v)}
                          ariaLabel={`切换 ${displayPrefix} 启用状态`}
                        />
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant={item.source === 'auto' ? 'warning' : 'info'}>
                          {item.source === 'auto' ? '自动' : '手动'}
                        </Badge>
                        <Badge
                          variant={
                            rem.expired
                              ? 'default'
                              : rem.permanent
                                ? 'destructive'
                                : 'warning'
                          }
                        >
                          {rem.label}
                        </Badge>
                        <span className="text-[11px] text-muted-foreground">
                          范围：{scopeLabel}
                        </span>
                      </div>

                      {(item.reason || item.remark) && (
                        <div className="break-words text-[12px] text-foreground-secondary">
                          {[item.reason, item.remark].filter(Boolean).join(' · ')}
                        </div>
                      )}

                      <div className="flex items-center justify-between gap-2 border-t border-border pt-2 text-[11px] text-muted-foreground">
                        <button
                          type="button"
                          onClick={() => setExpandedHitId(hitExpanded ? null : item.id)}
                          className="tabular-mono cursor-pointer border-b border-dashed border-muted-foreground/50 text-left text-foreground-secondary"
                        >
                          拦截 {item.hit_count} 次连接
                          {item.last_hit_at > 0 ? ` · ${fmtTime(item.last_hit_at, 'relative')}` : ''}
                        </button>
                        <div className="flex items-center gap-1">
                          <Button
                            size="xs"
                            variant="outline"
                            onClick={() => setEditingItem(item)}
                          >
                            编辑
                          </Button>
                          <Button
                            size="xs"
                            variant="outline"
                            className="text-destructive hover:text-destructive"
                            onClick={() => setDeletingItem(item)}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                      {hitExpanded && (
                        <div className="rounded-[6px] bg-muted/60 px-2.5 py-1.5 text-[11px] text-muted-foreground">
                          丢弃数据包：{item.hit_packets} 个。连接次数为近似值，客户端重试会重复计数。
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>

              {/* 分页 */}
              {total > PAGE_SIZE && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 text-[12px] text-muted-foreground">
                  <span className="tabular-mono">
                    第 {page} / {totalPages} 页（共 {total} 条）
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      上一页
                    </Button>
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={page >= totalPages}
                      onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    >
                      下一页
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      <IPBlockAddDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        defaultDurationMin={1440}
      />

      <IPBlockEditDialog
        item={editingItem}
        onClose={() => setEditingItem(null)}
      />

      <ConfirmDialog
        open={Boolean(deletingItem)}
        onOpenChange={(open) => {
          if (!open) setDeletingItem(null)
        }}
        title="删除 IP 屏蔽规则"
        description={
          deletingItem
            ? `确定删除对「${formatDisplayPrefix(deletingItem.prefix)}」的屏蔽吗？删除后将立即同步至节点解除拦截。`
            : ''
        }
        confirmLabel="删除"
        loading={deleteM.isPending}
        onConfirm={() => void handleDelete()}
      />

      <ConfirmDialog
        open={batchDeleteOpen}
        onOpenChange={setBatchDeleteOpen}
        title="批量删除 IP 屏蔽规则"
        description={`确定删除已选中的 ${selectedIds.length} 条 IP 屏蔽规则吗？删除后将立即同步至节点解除拦截。`}
        confirmLabel="批量删除"
        loading={batchDeleteM.isPending}
        onConfirm={() => void handleBatchDelete()}
      />
        </>
      )}
    </div>
  )
}
