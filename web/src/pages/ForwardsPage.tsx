import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowLeftRight, Plus, Search } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useAllInbounds } from '@/api/inbounds'
import { useDeleteForward, useForwards, useSetForwardEnabled } from '@/api/forwards'
import { ApiError } from '@/api/http'
import type { Forward, Inbound } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import { formatInboundListen } from '@/lib/protocols'
import {
  formatForwardBalance,
  formatForwardListen,
  formatRelayInboundLabel,
  isDevRelaysEnabled,
} from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import {
  ForwardListenCell,
  ForwardStatusBadge,
  ForwardTargetsCell,
} from '@/components/forwards/ForwardShared'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { AddRelayDialog } from '@/components/forwards/AddRelayDialog'
import { cn } from '@/lib/utils'

type StatusFilter = 'all' | 'ok' | 'error' | 'offline' | 'disabled'

export function ForwardsPage() {
  const relaysEnabled = isDevRelaysEnabled()
  const [tab, setTab] = useState<'relay' | 'generic'>(relaysEnabled ? 'relay' : 'generic')
  const [search, setSearch] = useState('')
  const [filterNode, setFilterNode] = useState('all')
  const [filterStatus, setFilterStatus] = useState<StatusFilter>('all')

  const [formOpen, setFormOpen] = useState(false)
  const [editTarget, setEditTarget] = useState<Forward | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<Forward | null>(null)
  const [pickInboundOpen, setPickInboundOpen] = useState(false)
  const [relayInbound, setRelayInbound] = useState<Inbound | null>(null)

  const nodesQ = useNodes()
  const forwardsQ = useForwards()
  const inboundsQ = useAllInbounds({}, { enabled: relaysEnabled && pickInboundOpen })
  const setEnabledMut = useSetForwardEnabled()
  const deleteMut = useDeleteForward()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const allForwards = useMemo(() => forwardsQ.data?.forwards ?? [], [forwardsQ.data?.forwards])

  const nodeMap = useMemo(() => {
    const m = new Map(nodes.map((n) => [n.id, n]))
    return m
  }, [nodes])

  const relayList = useMemo(
    () => allForwards.filter((f) => f.kind === 'relay'),
    [allForwards],
  )
  const genericList = useMemo(
    () => allForwards.filter((f) => f.kind !== 'relay'),
    [allForwards],
  )

  const activePool = relaysEnabled ? (tab === 'relay' ? relayList : genericList) : genericList

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return activePool.filter((f) => {
      if (filterNode !== 'all' && f.node_id !== Number(filterNode)) return false
      const effStatus: StatusFilter =
        f.status === 'landing_disabled' || !f.enabled
          ? 'disabled'
          : f.status === 'offline'
            ? 'offline'
            : f.status === 'error'
              ? 'error'
              : 'ok'
      if (filterStatus !== 'all' && effStatus !== filterStatus) return false
      if (q) {
        const ri = f.relay_inbound
        const riText = ri ? `${ri.node_name} ${ri.protocol} ${ri.port} ${ri.tag}` : ''
        const hay = `${f.name} ${f.port} ${f.listen} ${f.node_name} ${f.targets.map((t) => t.addr).join(' ')} ${riText} ${f.remark}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [activePool, filterNode, filterStatus, search])

  const activeCount = allForwards.filter(
    (f) => f.enabled && f.status === 'ok',
  ).length
  const errorCount = allForwards.filter(
    (f) => f.enabled && f.status === 'error',
  ).length

  const nodeOptions = useMemo(
    () => [
      { value: 'all', label: '全部节点' },
      ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
    ],
    [nodes],
  )

  const handleToggleEnabled = async (f: Forward) => {
    try {
      await setEnabledMut.mutateAsync({ id: f.id, enabled: !f.enabled })
      toast.success(f.enabled ? `已停用「${f.name}」` : `已启用「${f.name}」并下发`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '切换状态失败')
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
      toast.error(err instanceof ApiError ? err.message : '删除失败')
    }
  }

  const isRelayTab = relaysEnabled && tab === 'relay'
  const hasFilter = search.trim() !== '' || filterNode !== 'all' || filterStatus !== 'all'
  const eligibleInbounds = useMemo(
    () => inboundsQ.data?.inbounds ?? [],
    [inboundsQ.data?.inbounds],
  )

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">端口转发</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            {relaysEnabled
              ? `${relayList.length} 个中转入口 · ${genericList.length} 条通用转发 · ${activeCount} 条运行中${errorCount ? ` · ${errorCount} 条错误` : ''}`
              : `${genericList.length} 条规则 · ${activeCount} 条运行中${errorCount ? ` · ${errorCount} 条错误` : ''}，与代理入站共享节点端口空间`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {isRelayTab && (
            <Button variant="outline" onClick={() => setPickInboundOpen(true)}>
              <Plus />
              添加中转入口
            </Button>
          )}
          <Button
            onClick={() => {
              setEditTarget(null)
              setFormOpen(true)
            }}
          >
            <Plus />
            新建转发
          </Button>
        </div>
      </div>

      {relaysEnabled && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div
            role="tablist"
            className="inline-flex items-center gap-1 rounded-[8px] border border-border bg-muted p-1"
          >
            {(
              [
                { key: 'relay', label: '中转入口', count: relayList.length },
                { key: 'generic', label: '通用转发', count: genericList.length },
              ] as const
            ).map((it) => {
              const active = tab === it.key
              return (
                <button
                  key={it.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setTab(it.key)}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-[6px] px-3 py-1.5 text-[13px] transition-colors cursor-pointer',
                    active
                      ? 'bg-card font-semibold text-foreground shadow-xs'
                      : 'font-medium text-muted-foreground hover:text-foreground',
                  )}
                >
                  <span>{it.label}</span>
                  <span
                    className={cn(
                      'tabular-mono rounded-full px-1.5 py-0 text-[11px]',
                      active
                        ? 'bg-primary-soft text-primary-ink'
                        : 'bg-background text-muted-foreground',
                    )}
                  >
                    {it.count}
                  </span>
                </button>
              )
            })}
          </div>
          <span className="text-[12px] text-muted-foreground">
            {isRelayTab ? (
              <>
                中转入口由入站创建，目标与协议跟随入站自动同步 ·{' '}
                <Link to="/inbounds" className="text-primary-ink hover:underline">
                  前往入站配置 →
                </Link>
              </>
            ) : (
              '通用转发支持多目标与负载均衡，适用于任意 TCP/UDP 服务'
            )}
          </span>
        </div>
      )}

      {forwardsQ.isError ? (
        <ErrorState
          title="无法加载转发列表"
          message={forwardsQ.error instanceof Error ? forwardsQ.error.message : '请检查主控服务状态'}
          onRetry={() => void forwardsQ.refetch()}
        />
      ) : (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative w-full sm:w-[220px]">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={isRelayTab ? '搜索名称、端口或落地入站…' : '搜索名称、端口或目标…'}
                  className="h-[34px] pl-8 text-[13px]"
                />
              </div>
              <Select
                value={filterNode}
                onChange={setFilterNode}
                options={nodeOptions}
                ariaLabel="按节点筛选"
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
              显示 {filtered.length} / {activePool.length} 条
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
                title={hasFilter ? '没有匹配的转发规则' : isRelayTab ? '还没有中转入口' : '还没有端口转发规则'}
                description={
                  hasFilter
                    ? '可调整筛选条件或重置筛选。'
                    : isRelayTab
                      ? '从入站详情或点击上方「添加中转入口」选择落地入站和中转节点即可创建。'
                      : '点击右上角「新建转发」创建第一条 TCP/UDP 转发规则。'
                }
                action={
                  hasFilter ? (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        setSearch('')
                        setFilterNode('all')
                        setFilterStatus('all')
                      }}
                    >
                      重置筛选
                    </Button>
                  ) : isRelayTab ? (
                    <Button size="sm" onClick={() => setPickInboundOpen(true)}>
                      <Plus />
                      添加中转入口
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditTarget(null)
                        setFormOpen(true)
                      }}
                    >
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
                      <TableHead className="w-[14%]">名称</TableHead>
                      <TableHead className="w-[12%]">{isRelayTab ? '中转节点' : '节点'}</TableHead>
                      <TableHead className="w-[13%]">监听</TableHead>
                      <TableHead className="w-[23%]">{isRelayTab ? '指向落地入站' : '目标 / 均衡'}</TableHead>
                      <TableHead className="w-[12%] whitespace-nowrap text-right">今日流量</TableHead>
                      <TableHead className="w-[9%] whitespace-nowrap">状态</TableHead>
                      <TableHead className="w-[17%] whitespace-nowrap text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filtered.map((f) => (
                      <TableRow key={f.id}>
                        <TableCell className="whitespace-nowrap">
                          <Link
                            to="/forwards/$forwardId"
                            params={{ forwardId: String(f.id) }}
                            className={cn(
                              'block truncate font-semibold text-foreground hover:text-primary-ink hover:underline',
                              isRelayTab ? 'max-w-[130px] xl:max-w-[175px]' : 'max-w-[150px] xl:max-w-[190px]',
                            )}
                            title={f.name}
                          >
                            {f.name}
                          </Link>
                          {f.remark && (
                            <div
                              className={cn(
                                'truncate text-[11px] text-muted-foreground',
                                isRelayTab ? 'max-w-[130px] xl:max-w-[175px]' : 'max-w-[150px] xl:max-w-[190px]',
                              )}
                              title={f.remark}
                            >
                              {f.remark}
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Link
                            to="/nodes/$nodeId"
                            params={{ nodeId: String(f.node_id) }}
                            className="text-primary-ink hover:underline"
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
                              size="sm"
                              disabled={setEnabledMut.isPending}
                              onClick={() => void handleToggleEnabled(f)}
                            >
                              {f.enabled ? '停用' : '启用'}
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => {
                                setEditTarget(f)
                                setFormOpen(true)
                              }}
                            >
                              编辑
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

              <div className="flex flex-col gap-2.5 p-3 md:hidden">
                {filtered.map((f) => {
                  const ri = f.relay_inbound
                  const targetText =
                    f.kind === 'relay' && ri
                      ? `→ ${formatRelayInboundLabel(ri)}`
                      : `${f.targets[0]?.addr || '—'}${f.targets.length > 1 ? ` +${f.targets.length - 1}` : ''}`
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
                        <span>
                          {f.node_name} ·{' '}
                          {f.kind === 'relay'
                            ? '中转入口'
                            : formatForwardBalance(f.balance, f.targets.length)}
                        </span>
                        <span className="tabular-mono">
                          {formatForwardListen(f.listen, f.port, f.port_end)} ({f.network.toUpperCase()})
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
                            onClick={() => {
                              setEditTarget(f)
                              setFormOpen(true)
                            }}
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
      )}

      <ForwardFormDialog
        open={formOpen}
        onOpenChange={(v) => {
          setFormOpen(v)
          if (!v) setEditTarget(null)
        }}
        existing={editTarget}
        onCreated={() => setTab('generic')}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="删除转发规则"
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

      {relaysEnabled && (
        <Dialog
          open={pickInboundOpen}
          onOpenChange={setPickInboundOpen}
          title="选择落地入站"
          description="选择一个支持中转的落地入站，随后进入「添加中转入口」对话框"
          footer={
            <Button variant="outline" onClick={() => setPickInboundOpen(false)}>
              取消
            </Button>
          }
        >
          {inboundsQ.isLoading ? (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : eligibleInbounds.length === 0 ? (
            <div className="py-6 text-center text-[13px] text-muted-foreground">
              暂无支持中转的入站配置
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              {eligibleInbounds.map((ib) => {
                const ndName = ib.node_name || nodeMap.get(ib.node_id)?.name || `#${ib.node_id}`
                const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
                return (
                  <button
                    key={ib.id}
                    type="button"
                    onClick={() => {
                      setPickInboundOpen(false)
                      setRelayInbound(ib)
                    }}
                    className="flex w-full items-center justify-between gap-2 rounded-[8px] border border-border bg-muted px-3 py-2 text-left transition-colors hover:border-primary hover:bg-accent cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      <span className="tabular-mono truncate text-[13px] font-semibold">{ib.tag}</span>
                      <ProtocolBadge protocol={ib.protocol} />
                      {!ib.enabled && <Badge className="text-[10px]">已停用</Badge>}
                    </span>
                    <span className="tabular-mono shrink-0 text-[12px] text-muted-foreground">
                      {ndName} {listen.primary}
                    </span>
                  </button>
                )
              })}
            </div>
          )}
        </Dialog>
      )}

      {relayInbound && (
        <AddRelayDialog
          open={Boolean(relayInbound)}
          onOpenChange={(v) => {
            if (!v) setRelayInbound(null)
          }}
          inbound={relayInbound}
          landingNodeName={
            relayInbound.node_name ||
            nodeMap.get(relayInbound.node_id)?.name ||
            `节点 #${relayInbound.node_id}`
          }
          landingNodeAddress={
            nodeMap.get(relayInbound.node_id)?.relay_address ||
            nodeMap.get(relayInbound.node_id)?.address
          }
        />
      )}
    </div>
  )
}
