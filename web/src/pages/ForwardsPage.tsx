import { useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowLeftRight, Plus, Search } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useDeleteForward, useForwards, usePatchForward, useSetForwardEnabled } from '@/api/forwards'
import { ApiError } from '@/api/http'
import type { Forward } from '@/api/types'
import {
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
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ExtEntryFormDialog } from '@/components/extEntries/ExtEntryFormDialog'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { AddRelayDialog } from '@/components/forwards/AddRelayDialog'
import { ForwardsRelayList } from './forwards/ForwardsListSections'
import { useUrlParam, useUrlSearchParam } from '@/lib/useUrlParams'

type StatusFilter = 'all' | 'ok' | 'error' | 'offline' | 'disabled'
type ChainFilter = 'all' | 'single' | 'multi'

export function ForwardsPage() {
  const [search, setSearch, searchIme] = useUrlSearchParam('q')
  const [filterNode, setFilterNode] = useUrlParam('node', 'all')
  const [filterChain, setFilterChain] = useUrlParam<ChainFilter>('chain', 'all', [
    'all',
    'single',
    'multi',
  ] as const)
  const [filterStatus, setFilterStatus] = useUrlParam<StatusFilter>('status', 'all', [
    'all',
    'ok',
    'error',
    'offline',
    'disabled',
  ] as const)
  const [createOpen, setCreateOpen] = useState(false)
  const [editTarget, setEditTarget] = useState<Forward | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<Forward | null>(null)
  const [extEntryForward, setExtEntryForward] = useState<Forward | null>(null)
  const [enableHealthTarget, setEnableHealthTarget] = useState<Forward | null>(null)
  const [deleteBlocked, setDeleteBlocked] = useState<{
    name: string
    message: string
    downstream: DownstreamForwardRef[]
  } | null>(null)

  const nodesQ = useNodes()
  const forwardsQ = useForwards()
  const setEnabledMut = useSetForwardEnabled()
  const patchMut = usePatchForward()
  const deleteMut = useDeleteForward()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  useEffect(() => {
    if (filterNode === 'all' || !nodesQ.data) return
    const nid = Number(filterNode)
    if (!Number.isInteger(nid) || !nodes.some((n) => n.id === nid)) {
      setFilterNode('all')
    }
  }, [filterNode, nodes, nodesQ.data, setFilterNode])
  const nodeMap = useMemo(() => {
    const m = new Map<number, (typeof nodes)[number]>()
    for (const n of nodes) m.set(n.id, n)
    return m
  }, [nodes])

  const relayList = useMemo(() => forwardsQ.data?.forwards ?? [], [forwardsQ.data?.forwards])
  const forwardMap = useMemo(() => {
    const m = new Map<number, Forward>()
    for (const f of relayList) m.set(f.id, f)
    return m
  }, [relayList])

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
      { value: 'all', label: '全部服务器' },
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

  const handleConfirmEnableHealth = async () => {
    if (!enableHealthTarget) return
    try {
      await patchMut.mutateAsync({
        id: enableHealthTarget.id,
        req: { health_check: true },
      })
      toast.success(`已为「${enableHealthTarget.name}」开启健康检查`)
      setEnableHealthTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '开启健康检查失败')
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
          <Button variant="default" onClick={() => setCreateOpen(true)}>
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
                    {...searchIme}
                    placeholder="搜索名称、端口或转发链路…"
                    className="h-[34px] pl-8 text-[13px]"
                  />
                </div>
                <Select
                  value={filterNode}
                  onChange={setFilterNode}
                  options={nodeOptions}
                  ariaLabel="按服务器筛选"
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
                <SlowLoadHint loading={forwardsQ.isLoading} onRetry={() => void forwardsQ.refetch()} />
              </CardContent>
            ) : filtered.length === 0 ? (
              <CardContent className="p-0">
                <EmptyState
                  icon={<ArrowLeftRight />}
                  title={hasFilter ? '没有匹配的转发规则' : '还没有端口转发'}
                  description={
                    hasFilter
                      ? '可调整筛选条件或重置筛选。'
                      : '点击右上角「新建转发」选择转发服务器与目标入站即可创建。'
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
                      <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
                        <Plus />
                        新建转发
                      </Button>
                    )
                  }
                />
              </CardContent>
            ) : (
              <ForwardsRelayList
                filtered={filtered}
                nodeMap={nodeMap}
                forwardMap={forwardMap}
                isTogglePending={setEnabledMut.isPending}
                onToggleEnabled={(f) => void handleToggleEnabled(f)}
                onEnableHealthCheck={setEnableHealthTarget}
                onEdit={setEditTarget}
                onDelete={setDeleteTarget}
                onAddExtEntry={setExtEntryForward}
              />
            )}
          </Card>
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
        open={Boolean(enableHealthTarget)}
        onOpenChange={(v) => {
          if (!v) setEnableHealthTarget(null)
        }}
        title="开启健康检查"
        description={
          enableHealthTarget
            ? `确定为「${enableHealthTarget.name}」开启健康检查吗？开启后 Agent 将每 10 秒探测一次目标延迟与可用性。`
            : ''
        }
        confirmLabel="确认开启"
        loading={patchMut.isPending}
        onConfirm={() => void handleConfirmEnableHealth()}
      />

      {extEntryForward && (
        <ExtEntryFormDialog
          open={Boolean(extEntryForward)}
          onOpenChange={(open) => {
            if (!open) setExtEntryForward(null)
          }}
          target={{
            kind: 'forward',
            id: extEntryForward.id,
            targetNodeName: extEntryForward.node_name,
            targetNodeAddress: nodeMap.get(extEntryForward.node_id)?.address ?? '',
            targetNodeRelayAddress: nodeMap.get(extEntryForward.node_id)?.relay_address ?? '',
            targetNodeReportedIPv4: nodeMap.get(extEntryForward.node_id)?.reported_ipv4 ?? '',
            targetNodeReportedIPv6: nodeMap.get(extEntryForward.node_id)?.reported_ipv6 ?? '',
            targetListenPort: extEntryForward.port,
            targetPublicPort: extEntryForward.public_port,
            targetNetwork: extEntryForward.network,
            portSpan:
              extEntryForward.port_end && extEntryForward.port_end > extEntryForward.port
                ? extEntryForward.port_end - extEntryForward.port + 1
                : 1,
            landingNodeName:
              extEntryForward.relay_inbound?.node_name ??
              extEntryForward.chain?.inbound?.node_name ??
              '',
            landingInboundPort:
              extEntryForward.relay_inbound?.port ?? extEntryForward.chain?.inbound?.port ?? 0,
            landingInboundPortEnd:
              extEntryForward.relay_inbound?.port_end ?? extEntryForward.chain?.inbound?.port_end,
            chain: extEntryForward.chain?.hops ?? [],
          }}
        />
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="删除转发"
        description={
          deleteTarget
            ? `确定删除「${deleteTarget.name}」（${formatForwardListen(deleteTarget.listen, deleteTarget.port, deleteTarget.port_end)}）吗？关联流量统计与连接日志将一并级联删除${
                (deleteTarget.ext_entry_count ?? 0) > 0
                  ? `，同时会一并删除 ${deleteTarget.ext_entry_count} 个关联外部入口`
                  : ''
              }。`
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
