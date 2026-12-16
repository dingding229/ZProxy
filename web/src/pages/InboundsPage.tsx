import { Suspense, lazy, useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowUpDown, Inbox, Plus } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { formatInboundDeleteError, useAllInbounds, useDeleteInbound } from '@/api/inbounds'
import {
  cycleInboundSort,
  parseInboundSortParams,
  pickDefaultReorderNodeId,
  sortInboundsForTable,
  type InboundSortDir,
  type InboundTableSortKey,
} from '@/lib/inboundOrder'
import { getInboundDisplayName, PROTOCOL_LIST } from '@/lib/protocols'
import { formatPortRange } from '@/lib/relays'
import { useUrlParam } from '@/lib/useUrlParams'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ExtEntryFormDialog } from '@/components/extEntries/ExtEntryFormDialog'
import { InboundsTable, type AggregatedInbound } from './inbounds/InboundsTable'

const InboundFormDialog = lazy(() =>
  import('@/components/inbounds/InboundFormDialog').then((m) => ({
    default: m.InboundFormDialog,
  })),
)

const ReorderInboundsDialog = lazy(() =>
  import('@/components/inbounds/ReorderInboundsDialog').then((m) => ({
    default: m.ReorderInboundsDialog,
  })),
)

export function InboundsPage() {
  const [filterNode, setFilterNode] = useUrlParam('node', 'all')
  const [filterProto, setFilterProto] = useUrlParam('proto', 'all')
  const [viewMode, setViewMode] = useUrlParam<'flat' | 'grouped'>('view', 'flat', [
    'flat',
    'grouped',
  ] as const)
  const [rawSortBy, setRawSortBy] = useUrlParam('sort', '')
  const [rawSortDir, setRawSortDir] = useUrlParam('dir', '')
  const { sortBy, sortDir } = useMemo(
    () => parseInboundSortParams(rawSortBy, rawSortDir),
    [rawSortBy, rawSortDir],
  )
  const [formOpen, setFormOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [defaultNodeId, setDefaultNodeId] = useState<number | undefined>(undefined)
  const [reorderOpen, setReorderOpen] = useState(false)
  const [reorderNodeId, setReorderNodeId] = useState<number>(0)
  const [deleteTarget, setDeleteTarget] = useState<AggregatedInbound | null>(null)
  const [extEntryInbound, setExtEntryInbound] = useState<AggregatedInbound | null>(null)

  const nodesQ = useNodes()
  const usersQ = useUsers()
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  useEffect(() => {
    if (filterNode === 'all' || !nodesQ.data) return
    const nid = Number(filterNode)
    if (!Number.isInteger(nid) || !nodes.some((n) => n.id === nid)) {
      setFilterNode('all')
    }
  }, [filterNode, nodes, nodesQ.data, setFilterNode])
  const userNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const u of usersQ.data?.users ?? []) m.set(u.id, u.name)
    return m
  }, [usersQ.data?.users])
  const deleteMut = useDeleteInbound()

  const queryParams = useMemo(
    () => ({
      node_id: filterNode !== 'all' ? Number(filterNode) : undefined,
      protocol: filterProto !== 'all' ? filterProto : undefined,
    }),
    [filterNode, filterProto],
  )
  const inboundsQ = useAllInbounds(queryParams)

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const isLoading = nodesQ.isLoading || inboundsQ.isLoading
  const hasFilter = filterNode !== 'all' || filterProto !== 'all'

  const filtered = useMemo<AggregatedInbound[]>(() => {
    const list = inboundsQ.data?.inbounds ?? []
    return list.map((ib) => ({
      ...ib,
      nodeName: ib.node_name || nodeNameMap.get(ib.node_id) || `服务器 #${ib.node_id}`,
    }))
  }, [inboundsQ.data?.inbounds, nodeNameMap])

  const sortedFlat = useMemo(
    () => sortInboundsForTable(filtered, sortBy, sortDir),
    [filtered, sortBy, sortDir],
  )

  const groupedByNode = useMemo(() => {
    const map = new Map<number, { nodeId: number; nodeName: string; items: AggregatedInbound[] }>()
    for (const ib of filtered) {
      const g = map.get(ib.node_id) ?? { nodeId: ib.node_id, nodeName: ib.nodeName, items: [] }
      g.items.push(ib)
      map.set(ib.node_id, g)
    }
    return Array.from(map.values()).map((g) => ({
      ...g,
      items: sortInboundsForTable(g.items, sortBy, sortDir),
    }))
  }, [filtered, sortBy, sortDir])

  const openCreate = (nodeId?: number) => {
    setEditId(null)
    setDefaultNodeId(nodeId)
    setFormOpen(true)
  }

  const openEdit = (id: number) => {
    setEditId(id)
    setDefaultNodeId(undefined)
    setFormOpen(true)
  }

  const openReorder = (nodeId?: number) => {
    const initial =
      nodeId && nodeId > 0
        ? nodeId
        : pickDefaultReorderNodeId(nodes, filtered, filterNode)
    setReorderNodeId(initial)
    setReorderOpen(true)
  }

  const handleToggleSort = (key: InboundTableSortKey) => {
    const next = cycleInboundSort(sortBy, sortDir, key)
    setRawSortBy(next.sortBy)
    setRawSortDir(next.sortDir)
  }

  const handleSelectSort = (nextKey: InboundTableSortKey | '', nextDir: InboundSortDir | '') => {
    setRawSortBy(nextKey)
    setRawSortDir(nextDir)
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      const res = await deleteMut.mutateAsync({ id: deleteTarget.id, nodeId: deleteTarget.node_id })
      const delCount = res.deleted_relays?.length ?? 0
      toast.success(
        delCount > 0
          ? `已删除入站「${getInboundDisplayName(deleteTarget)}」，并一并删除 ${delCount} 条关联转发`
          : `已删除入站「${getInboundDisplayName(deleteTarget)}」`,
      )
      setDeleteTarget(null)
    } catch (err) {
      toast.error(formatInboundDeleteError(err))
    }
  }

  const renderTable = (items: AggregatedInbound[], hideNodeCol = false) => (
    <InboundsTable
      items={items}
      hideNodeCol={hideNodeCol}
      userNameMap={userNameMap}
      sortBy={sortBy}
      sortDir={sortDir}
      onToggleSort={handleToggleSort}
      onSelectSort={handleSelectSort}
      onEdit={openEdit}
      onDelete={setDeleteTarget}
      onAddExtEntry={setExtEntryInbound}
    />
  )

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">入站配置</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            管理各服务器协议监听、用户授权与访问日志
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            disabled={nodes.length === 0}
            onClick={() => openReorder()}
          >
            <ArrowUpDown />
            调整顺序
          </Button>
          <Button variant="default" disabled={nodes.length === 0} onClick={() => openCreate()}>
            <Plus />
            新建入站
          </Button>
        </div>
      </div>

      {isLoading ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-8 w-64" />
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-11 w-full" />
            ))}
            <SlowLoadHint
              loading={isLoading}
              onRetry={() => {
                void nodesQ.refetch()
                void inboundsQ.refetch()
              }}
            />
          </CardContent>
        </Card>
      ) : nodesQ.isError || inboundsQ.isError ? (
        <ErrorState
          title="加载入站配置失败"
          message={
            (inboundsQ.error instanceof Error && inboundsQ.error.message) ||
            (nodesQ.error instanceof Error && nodesQ.error.message) ||
            '请稍后重试'
          }
          onRetry={() => {
            void nodesQ.refetch()
            void inboundsQ.refetch()
          }}
        />
      ) : nodes.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Inbox />}
              title="还没有接入任何服务器"
              description="请先在服务器管理页面创建服务器，再为其配置入站监听。"
              action={
                <Link
                  to="/nodes"
                  className="inline-flex h-[34px] items-center rounded-[6px] bg-primary px-3.5 text-[13px] font-medium text-primary-foreground no-underline hover:bg-primary-hover"
                >
                  前往服务器管理
                </Link>
              }
            />
          </CardContent>
        </Card>
      ) : !hasFilter && filtered.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Inbox />}
              title="还没有配置任何入站"
              description="支持 VLESS、Shadowsocks-2022、Trojan、VMess、Hysteria2、AnyTLS、Snell、SOCKS5 等协议，创建后自动下发至对应服务器。"
              action={
                <Button variant="default" onClick={() => openCreate()}>
                  <Plus />
                  新建第一个入站
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <>
          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3 md:px-5">
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  value={filterNode}
                  onChange={setFilterNode}
                  options={[
                    { value: 'all', label: '全部服务器' },
                    ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
                  ]}
                  ariaLabel="按服务器筛选"
                />
                <Select
                  value={filterProto}
                  onChange={setFilterProto}
                  options={[
                    { value: 'all', label: '全部协议' },
                    ...PROTOCOL_LIST.map((p) => ({
                      value: p.id,
                      label: p.label,
                      dot: p.color,
                    })),
                  ]}
                  ariaLabel="按协议筛选"
                />
                <SegmentedControl
                  value={viewMode}
                  onChange={setViewMode}
                  items={[
                    { value: 'flat', label: '列表' },
                    { value: 'grouped', label: '按服务器分组' },
                  ]}
                />
              </div>
              <span className="tabular-mono text-[12px] text-muted-foreground">
                共 {filtered.length} 个入站
              </span>
            </div>

            {viewMode === 'flat' && renderTable(sortedFlat)}
          </Card>

          {viewMode === 'grouped' && (
            <div className="flex flex-col gap-4">
              {groupedByNode.length === 0 ? (
                <Card>
                  <CardContent className="py-10 text-center text-[13px] text-muted-foreground">
                    没有匹配的入站配置
                  </CardContent>
                </Card>
              ) : (
                groupedByNode.map((g) => (
                  <Card key={g.nodeId}>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <CardTitle>{g.nodeName}</CardTitle>
                        <Badge>{g.items.length} 个入站</Badge>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Button variant="outline" size="xs" onClick={() => openReorder(g.nodeId)}>
                          <ArrowUpDown />
                          调整顺序
                        </Button>
                        <Button variant="outline" size="xs" onClick={() => openCreate(g.nodeId)}>
                          <Plus />
                          添加入站
                        </Button>
                      </div>
                    </CardHeader>
                    {renderTable(g.items, true)}
                  </Card>
                ))
              )}
            </div>
          )}
        </>
      )}

      {formOpen && (
        <Suspense fallback={null}>
          <InboundFormDialog
            open={formOpen}
            onOpenChange={setFormOpen}
            editId={editId}
            defaultNodeId={defaultNodeId}
          />
        </Suspense>
      )}

      {reorderOpen && (
        <Suspense fallback={null}>
          <ReorderInboundsDialog
            open={reorderOpen}
            onOpenChange={setReorderOpen}
            nodes={nodes}
            initialNodeId={reorderNodeId}
          />
        </Suspense>
      )}

      {extEntryInbound && (
        <ExtEntryFormDialog
          open={Boolean(extEntryInbound)}
          onOpenChange={(open) => {
            if (!open) setExtEntryInbound(null)
          }}
          target={{
            kind: 'inbound',
            id: extEntryInbound.id,
            targetNodeName: extEntryInbound.nodeName,
            targetNodeAddress: nodes.find((n) => n.id === extEntryInbound.node_id)?.address ?? '',
            targetNodeRelayAddress:
              nodes.find((n) => n.id === extEntryInbound.node_id)?.relay_address ?? '',
            targetNodeReportedIPv4:
              nodes.find((n) => n.id === extEntryInbound.node_id)?.reported_ipv4 ?? '',
            targetNodeReportedIPv6:
              nodes.find((n) => n.id === extEntryInbound.node_id)?.reported_ipv6 ?? '',
            targetListenPort:
              typeof extEntryInbound.settings.port_range_start === 'number' &&
              extEntryInbound.settings.port_range_start > 0
                ? extEntryInbound.settings.port_range_start
                : extEntryInbound.port,
            targetPublicPort: extEntryInbound.public_port,
            targetNetwork:
              extEntryInbound.protocol === 'hysteria2'
                ? 'udp'
                : extEntryInbound.protocol === 'snell' ||
                    extEntryInbound.protocol === 'ss2022' ||
                    extEntryInbound.protocol === 'socks5'
                  ? 'tcp+udp'
                  : 'tcp',
            portSpan:
              typeof extEntryInbound.settings.port_range_start === 'number' &&
              typeof extEntryInbound.settings.port_range_end === 'number' &&
              extEntryInbound.settings.port_range_end >= extEntryInbound.settings.port_range_start
                ? extEntryInbound.settings.port_range_end -
                  extEntryInbound.settings.port_range_start +
                  1
                : 1,
            landingNodeName: extEntryInbound.nodeName,
            landingInboundPort:
              typeof extEntryInbound.settings.port_range_start === 'number' &&
              extEntryInbound.settings.port_range_start > 0
                ? extEntryInbound.settings.port_range_start
                : extEntryInbound.port,
            landingInboundPortEnd:
              typeof extEntryInbound.settings.port_range_end === 'number'
                ? extEntryInbound.settings.port_range_end
                : undefined,
          }}
        />
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title="删除入站"
        description={(() => {
          if (!deleteTarget) return ''
          const extras: string[] = []
          if ((deleteTarget.relays?.length ?? 0) > 0) {
            extras.push(
              `以下 ${deleteTarget.relays.length} 个关联转发将一并删除：${deleteTarget.relays.map((r) => `${r.node_name} :${formatPortRange(r.port, r.port_end)}`).join('、')}`,
            )
          }
          if ((deleteTarget.ext_entry_count ?? 0) > 0) {
            extras.push(`同时会一并删除 ${deleteTarget.ext_entry_count} 个关联外部入口`)
          }
          return extras.length > 0
            ? `确定删除服务器「${deleteTarget.nodeName}」上的入站「${getInboundDisplayName(deleteTarget)}」吗？${extras.join('；')}。`
            : `确定删除服务器「${deleteTarget.nodeName}」上的入站「${getInboundDisplayName(deleteTarget)}」吗？保存后服务器将停止该端口监听。`
        })()}
        confirmLabel="确认删除"
        loading={deleteMut.isPending}
        onConfirm={() => void handleDelete()}
      />
    </div>
  )
}
