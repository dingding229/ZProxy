import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowLeftRight, ChevronDown, Plus, Search } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useDeleteForward, useForwards, useSetForwardEnabled } from '@/api/forwards'
import { ApiError } from '@/api/http'
import type { Forward } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import {
  formatForwardBalance,
  formatForwardDeleteError,
  formatForwardListen,
  formatForwardNetwork,
  formatForwardTargetChain,
  getForwardHopCount,
  parseForwardInUseDownstream,
  type DownstreamForwardRef,
} from '@/lib/relays'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import {
  ForwardListenCell,
  ForwardStatusBadge,
  ForwardTargetsCell,
  RelayTargetLink,
} from '@/components/forwards/ForwardShared'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { AddRelayDialog } from '@/components/forwards/AddRelayDialog'

type StatusFilter = 'all' | 'ok' | 'error' | 'offline' | 'disabled'
type ChainFilter = 'all' | 'single' | 'multi'

export function ForwardsPage() {
  const [search, setSearch] = useState('')
  const [filterNode, setFilterNode] = useState('all')
  const [filterChain, setFilterChain] = useState<ChainFilter>('all')
  const [filterStatus, setFilterStatus] = useState<StatusFilter>('all')
  const [createOpen, setCreateOpen] = useState(false)
  const [editTarget, setEditTarget] = useState<Forward | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<Forward | null>(null)
  const [deleteBlocked, setDeleteBlocked] = useState<{
    name: string
    message: string
    downstream: DownstreamForwardRef[]
  } | null>(null)

  const nodesQ = useNodes()
  const forwardsQ = useForwards()
  const setEnabledMut = useSetForwardEnabled()
  const deleteMut = useDeleteForward()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const nodeMap = useMemo(() => {
    const m = new Map<number, (typeof nodes)[number]>()
    for (const n of nodes) m.set(n.id, n)
    return m
  }, [nodes])

  const allForwards = useMemo(() => forwardsQ.data?.forwards ?? [], [forwardsQ.data?.forwards])
  const relayList = useMemo(
    () => allForwards.filter((f) => f.kind === 'relay'),
    [allForwards],
  )
  const genericList = useMemo(
    () => allForwards.filter((f) => f.kind !== 'relay'),
    [allForwards],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return relayList.filter((f) => {
      if (filterNode !== 'all' && String(f.node_id) !== filterNode) return false
      const hops = getForwardHopCount(f)
      if (filterChain === 'single' && hops > 1) return false
      if (filterChain === 'multi' && hops < 2) return false
      if (filterStatus === 'disabled' && f.enabled) return false
      if (filterStatus === 'ok' && (!f.enabled || f.status !== 'ok')) return false
      if (filterStatus === 'error' && (!f.enabled || f.status !== 'error')) return false
      if (filterStatus === 'offline' && (!f.enabled || f.status !== 'offline')) return false
      if (q) {
        const hay = [
          f.name,
          f.tag,
          f.node_name,
          String(f.port),
          f.port_end ? String(f.port_end) : '',
          formatForwardNetwork(f.network),
          formatForwardTargetChain(f, { includePorts: true }),
          f.remark,
          f.relay_inbound?.node_name ?? '',
          f.relay_inbound?.name ?? '',
          f.relay_inbound?.tag ?? '',
          f.relay_inbound?.protocol ?? '',
        ]
          .join(' ')
          .toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [relayList, filterNode, filterChain, filterStatus, search])

  const activeCount = useMemo(
    () => relayList.filter((f) => f.enabled && f.status === 'ok').length,
    [relayList],
  )
  const errorCount = useMemo(
    () => relayList.filter((f) => f.enabled && f.status === 'error').length,
    [relayList],
  )

  const nodeOptions = useMemo(
    () => [
      { value: 'all', label: '全部节点' },
      ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
    ],
    [nodes],
  )

  const handleToggleEnabled = async (fwd: Forward) => {
    try {
      await setEnabledMut.mutateAsync({ id: fwd.id, enabled: !fwd.enabled })
      toast.success(fwd.enabled ? `已停用「${fwd.name}」` : `已启用「${fwd.name}」`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '操作失败')
    }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      await deleteMut.mutateAsync({
        id: deleteTarget.id,
        nodeId: deleteTarget.node_id,
        relayInboundId: deleteTarget.relay_inbound_id,
      })
      toast.success(`已删除「${deleteTarget.name}」`)
      setDeleteTarget(null)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'forward_in_use') {
        const downstream = parseForwardInUseDownstream(err)
        const targetName = deleteTarget.name
        setDeleteTarget(null)
        setDeleteBlocked({
          name: targetName,
          message: formatForwardDeleteError(err),
          downstream,
        })
      } else {
        toast.error(formatForwardDeleteError(err))
      }
    }
  }

  const hasFilter =
    search.trim() !== '' || filterNode !== 'all' || filterChain !== 'all' || filterStatus !== 'all'

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">端口转发</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            {relayList.length} 条转发 · {activeCount} 条运行中
            {errorCount ? ` · ${errorCount} 条错误` : ''}
            ，目标跟随入站自动同步
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button onClick={() => setCreateOpen(true)}>
            <Plus />
            新建转发
          </Button>
        </div>
      </div>

      {forwardsQ.isError ? (
        <ErrorState
          title="无法加载转发列表"
          message={forwardsQ.error instanceof Error ? forwardsQ.error.message : '请检查主控服务状态'}
          onRetry={() => void forwardsQ.refetch()}
        />
      ) : (
        <>
          <Card>
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <div className="relative w-full sm:w-[220px]">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="搜索名称、端口或转发链路…"
                    className="h-[34px] pl-8 text-[13px]"
                  />
                </div>
                <Select
                  value={filterNode}
                  onChange={setFilterNode}
                  options={nodeOptions}
                  ariaLabel="按节点筛选"
                />
                <Select
                  value={filterChain}
                  onChange={(v) => setFilterChain(v as ChainFilter)}
                  options={[
                    { value: 'all', label: '全部链路' },
                    { value: 'single', label: '单跳直连' },
                    { value: 'multi', label: '多层转发' },
                  ]}
                  ariaLabel="按链路筛选"
                />
                <SegmentedControl
                  value={filterStatus}
                  onChange={(v) => setFilterStatus(v as StatusFilter)}
                  items={[
                    { value: 'all', label: '全部' },
                    { value: 'ok', label: '正常' },
                    { value: 'error', label: '错误' },
                    { value: 'offline', label: '离线' },
                    { value: 'disabled', label: '已停用' },
                  ]}
                />
              </div>
              <span className="tabular-mono text-[12px] text-muted-foreground">
                显示 {filtered.length} / {relayList.length} 条
              </span>
            </div>

            {forwardsQ.isLoading ? (
              <CardContent className="flex flex-col gap-3">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-12 w-full" />
                ))}
              </CardContent>
            ) : filtered.length === 0 ? (
              <CardContent className="p-0">
                <EmptyState
                  icon={<ArrowLeftRight />}
                  title={hasFilter ? '没有匹配的转发规则' : '还没有端口转发'}
                  description={
                    hasFilter
                      ? '可调整筛选条件或重置筛选。'
                      : '点击右上角「新建转发」选择转发节点与目标入站即可创建。'
                  }
                  action={
                    hasFilter ? (
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => {
                          setSearch('')
                          setFilterNode('all')
                          setFilterChain('all')
                          setFilterStatus('all')
                        }}
                      >
                        重置筛选
                      </Button>
                    ) : (
                      <Button size="sm" onClick={() => setCreateOpen(true)}>
                        <Plus />
                        新建转发
                      </Button>
                    )
                  }
                />
              </CardContent>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-[13%]">名称</TableHead>
                        <TableHead className="w-[10%]">转发节点</TableHead>
                        <TableHead className="w-[11%]">监听</TableHead>
                        <TableHead className="w-[8%] whitespace-nowrap">协议</TableHead>
                        <TableHead className="w-[21%]">目标</TableHead>
                        <TableHead className="w-[10%] whitespace-nowrap text-right">今日流量</TableHead>
                        <TableHead className="w-[10%] whitespace-nowrap">状态</TableHead>
                        <TableHead className="w-[17%] whitespace-nowrap text-right">操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filtered.map((f) => {
                        const netLabel = formatForwardNetwork(f.network)
                        return (
                          <TableRow key={f.id}>
                            <TableCell>
                              <Link
                                to="/forwards/$forwardId"
                                params={{ forwardId: String(f.id) }}
                                className="block truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                                title={f.name}
                              >
                                {f.name}
                              </Link>
                              {f.remark && (
                                <div
                                  className="truncate text-[11px] text-muted-foreground"
                                  title={f.remark}
                                >
                                  {f.remark}
                                </div>
                              )}
                            </TableCell>
                            <TableCell>
                              <Link
                                to="/nodes/$nodeId"
                                params={{ nodeId: String(f.node_id) }}
                                className="block truncate text-primary-ink hover:underline"
                                title={f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                              >
                                {f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                              </Link>
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardListenCell
                                listen={f.listen}
                                port={f.port}
                                portEnd={f.port_end}
                                network={f.network}
                                hideNetwork
                              />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <Badge
                                variant={netLabel === 'TCP+UDP' ? 'info' : 'default'}
                                className="tabular-mono px-1.5 py-0 text-[11px]"
                              >
                                {netLabel}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <RelayTargetLink forward={f} />
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px] leading-snug">
                              <div className="text-[var(--chart-up)]">↑ {fmtBytes(f.today_up)}</div>
                              <div className="text-[var(--chart-down)]">↓ {fmtBytes(f.today_down)}</div>
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardStatusBadge forward={f} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-right">
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  disabled={setEnabledMut.isPending}
                                  onClick={() => void handleToggleEnabled(f)}
                                >
                                  {f.enabled ? '停用' : '启用'}
                                </Button>
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => setEditTarget(f)}
                                >
                                  编辑
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                                  onClick={() => setDeleteTarget(f)}
                                >
                                  删除
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        )
                      })}
                    </TableBody>
                  </Table>
                </div>

                <div className="flex flex-col gap-2.5 p-3 md:hidden">
                  {filtered.map((f) => {
                    const targetText = `→ ${formatForwardTargetChain(f)}`
                    return (
                      <div
                        key={f.id}
                        className="flex flex-col gap-2 rounded-[10px] border border-border bg-card p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <Link
                            to="/forwards/$forwardId"
                            params={{ forwardId: String(f.id) }}
                            className="min-w-0 truncate text-[14px] font-semibold text-foreground hover:text-primary-ink"
                          >
                            {f.name}
                          </Link>
                          <ForwardStatusBadge forward={f} />
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[12px] text-muted-foreground">
                          <span>{f.node_name}</span>
                          <span className="tabular-mono">
                            {formatForwardListen(f.listen, f.port, f.port_end)} ({formatForwardNetwork(f.network)})
                          </span>
                        </div>
                        <div className="tabular-mono flex items-center justify-between gap-2 text-[12px]">
                          <span className="truncate">{targetText}</span>
                          <span className="shrink-0 text-muted-foreground">
                            ↑ {fmtBytes(f.today_up)} · ↓ {fmtBytes(f.today_down)}
                          </span>
                        </div>
                        <div className="flex items-center justify-between border-t border-border pt-2">
                          <Link
                            to="/forwards/$forwardId"
                            params={{ forwardId: String(f.id) }}
                            className="text-[12px] text-primary-ink hover:underline"
                          >
                            查看详情 →
                          </Link>
                          <div className="flex items-center gap-1.5">
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => void handleToggleEnabled(f)}
                            >
                              {f.enabled ? '停用' : '启用'}
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => setEditTarget(f)}
                            >
                              编辑
                            </Button>
                          </div>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </>
            )}
          </Card>

          {/* 存量旧版通用转发折叠区：仅允许停用/删除，不提供新建和编辑 */}
          {genericList.length > 0 && (
            <Card>
              <details className="group">
                <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-[13px] font-semibold text-foreground-secondary hover:text-foreground">
                  <span className="inline-flex items-center gap-2">
                    <ChevronDown className="size-4 transition-transform group-open:rotate-180" />
                    <span>旧版通用转发（{genericList.length}）</span>
                  </span>
                  <span className="text-[12px] font-normal text-muted-foreground">
                    仅保留存量停用与删除，不再支持新建或编辑
                  </span>
                </summary>
                <div className="border-t border-border">
                  <div className="hidden md:block">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead className="w-[18%]">名称</TableHead>
                          <TableHead className="w-[13%]">节点</TableHead>
                          <TableHead className="w-[15%]">监听</TableHead>
                          <TableHead className="w-[24%]">目标 / 均衡</TableHead>
                          <TableHead className="w-[10%] whitespace-nowrap">状态</TableHead>
                          <TableHead className="w-[20%] whitespace-nowrap text-right">操作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {genericList.map((f) => (
                          <TableRow key={f.id}>
                            <TableCell>
                              <Link
                                to="/forwards/$forwardId"
                                params={{ forwardId: String(f.id) }}
                                className="block truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                                title={f.name}
                              >
                                {f.name}
                              </Link>
                            </TableCell>
                            <TableCell>
                              <Link
                                to="/nodes/$nodeId"
                                params={{ nodeId: String(f.node_id) }}
                                className="block truncate text-primary-ink hover:underline"
                              >
                                {f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                              </Link>
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardListenCell
                                listen={f.listen}
                                port={f.port}
                                portEnd={f.port_end}
                                network={f.network}
                              />
                            </TableCell>
                            <TableCell>
                              <ForwardTargetsCell forward={f} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardStatusBadge forward={f} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-right">
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  variant="outline"
                                  size="sm"
                                  disabled={setEnabledMut.isPending}
                                  onClick={() => void handleToggleEnabled(f)}
                                >
                                  {f.enabled ? '停用' : '启用'}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                                  onClick={() => setDeleteTarget(f)}
                                >
                                  删除
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  <div className="flex flex-col gap-2 p-3 md:hidden">
                    {genericList.map((f) => (
                      <div
                        key={f.id}
                        className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/40 p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-[13px] font-semibold">{f.name}</span>
                          <ForwardStatusBadge forward={f} />
                        </div>
                        <div className="flex items-center justify-between text-[12px] text-muted-foreground">
                          <span>
                            {f.node_name} · {formatForwardBalance(f.balance, f.targets.length)}
                          </span>
                          <span className="tabular-mono">
                            {formatForwardListen(f.listen, f.port, f.port_end)} ({formatForwardNetwork(f.network)})
                          </span>
                        </div>
                        <div className="flex items-center justify-end gap-1.5 pt-1">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => void handleToggleEnabled(f)}
                          >
                            {f.enabled ? '停用' : '启用'}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                            onClick={() => setDeleteTarget(f)}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </details>
            </Card>
          )}
        </>
      )}

      <AddRelayDialog open={createOpen} onOpenChange={setCreateOpen} />

      <ForwardFormDialog
        open={Boolean(editTarget)}
        onOpenChange={(v) => {
          if (!v) setEditTarget(null)
        }}
        existing={editTarget}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="删除转发"
        description={
          deleteTarget
            ? `确定删除「${deleteTarget.name}」（${formatForwardListen(deleteTarget.listen, deleteTarget.port, deleteTarget.port_end)}）吗？关联流量统计与连接日志将一并级联删除。`
            : ''
        }
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={() => void handleDelete()}
      />

      <Dialog
        open={Boolean(deleteBlocked)}
        onOpenChange={(v) => {
          if (!v) setDeleteBlocked(null)
        }}
        title={`无法删除转发「${deleteBlocked?.name ?? ''}」`}
        footer={
          <Button variant="outline" onClick={() => setDeleteBlocked(null)}>
            知道了
          </Button>
        }
      >
        <div className="flex flex-col gap-3 text-[13px]">
          <p className="m-0 text-destructive">
            该转发正被以下下游转发引用，请先删除下游转发或将其目标切换至其它入口后再删除。
          </p>
          {deleteBlocked && deleteBlocked.downstream.length > 0 ? (
            <ul className="m-0 flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted p-3 list-none">
              {deleteBlocked.downstream.map((d) => (
                <li
                  key={`${d.id}-${d.name}`}
                  className="flex items-center justify-between gap-2 text-[12px]"
                >
                  <span className="font-medium text-foreground">
                    {d.id > 0 ? (
                      <Link
                        to="/forwards/$forwardId"
                        params={{ forwardId: String(d.id) }}
                        onClick={() => setDeleteBlocked(null)}
                        className="text-primary-ink hover:underline"
                      >
                        {d.name}
                      </Link>
                    ) : (
                      d.name
                    )}
                    {d.node_name ? (
                      <span className="ml-1.5 text-muted-foreground">({d.node_name})</span>
                    ) : null}
                  </span>
                  {d.id > 0 && (
                    <span className="tabular-mono text-muted-foreground">#{d.id}</span>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <p className="m-0 text-[12px] text-muted-foreground">{deleteBlocked?.message}</p>
          )}
        </div>
      </Dialog>
    </div>
  )
}
