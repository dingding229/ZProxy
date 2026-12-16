import { Fragment, useMemo, useState } from 'react'
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Globe,
  Link2,
  Loader2,
  Network,
  Pencil,
  Play,
  Plus,
  Server,
  Shield,
  Sparkles,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  OutboundInUseError,
  formatRoutingError,
  isAutoWarpOutbound,
  useDeleteOutbound,
  useOutboundNodes,
  useOutbounds,
  useRouteSets,
  type OutboundItem,
  type OutboundRef,
  type OutboundType,
} from '@/api/routing'
import { useNodes } from '@/api/nodes'
import { fmtTime } from '@/lib/format'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { OutboundFormDialog } from './OutboundFormDialog'
import { OutboundTestDialog } from './OutboundTestDialog'
import { formatOutboundEgressSummary } from './outboundFormConfig'

function OutboundTypeIcon({ item }: { item: OutboundItem }) {
  if (isAutoWarpOutbound(item)) return <Sparkles className="size-4 text-primary-ink" />
  switch (item.type) {
    case 'wireguard':
      return <Shield className="size-4 text-primary-ink" />
    case 'socks5':
      return <Network className="size-4 text-info" />
    case 'http':
      return <Globe className="size-4 text-info" />
    case 'node':
      return <Link2 className="size-4 text-warning" />
    case 'direct':
    default:
      return <Server className="size-4 text-muted-foreground" />
  }
}

function typeLabel(item: OutboundItem): string {
  if (isAutoWarpOutbound(item)) return 'WARP 自动'
  const map: Record<OutboundType, string> = {
    direct: '自定义直连',
    socks5: 'SOCKS5',
    http: 'HTTP',
    node: '服务器链式',
    wireguard: 'WireGuard',
  }
  return map[item.type] ?? item.type
}

function summarizeOutbound(item: OutboundItem): string {
  const s = item.settings ?? {}
  if (isAutoWarpOutbound(item)) {
    return `每服务器自动注册 · MTU ${s.mtu || 1280}`
  }
  if (item.type === 'socks5' || item.type === 'http') {
    const auth = s.username ? `${s.username}@` : ''
    const tls = item.type === 'http' && s.tls ? ' (TLS)' : ''
    const egress = formatOutboundEgressSummary(item)
    return `${auth}${s.server ?? '—'}:${s.port ?? '—'}${tls}${egress ? ` · ${egress}` : ''}`
  }
  if (item.type === 'wireguard') {
    return s.endpoint || '—'
  }
  if (item.type === 'node') {
    return `目标入站 #${item.target_inbound_id ?? '—'} · 用户 #${item.via_user_id ?? '—'}`
  }
  const egress = formatOutboundEgressSummary(item)
  if (egress && s.domain_strategy) return `${egress} · 策略 ${s.domain_strategy}`
  if (egress) return egress
  if (s.domain_strategy) return `策略 ${s.domain_strategy}`
  return '默认直连'
}

function OutboundNodesPanel({ outbound }: { outbound: OutboundItem }) {
  const nodesQ = useOutboundNodes(outbound.id, true)

  if (nodesQ.isLoading) {
    return (
      <div className="flex items-center gap-2 py-3 text-[12.5px] text-muted-foreground">
        <Loader2 className="size-3.5 animate-spin" />
        加载各服务器状态…
      </div>
    )
  }
  if (nodesQ.isError) {
    return (
      <div className="py-2 text-[12.5px] text-destructive">
        加载服务器状态失败：{formatRoutingError(nodesQ.error)}
      </div>
    )
  }
  const rows = nodesQ.data?.nodes ?? []
  if (rows.length === 0) {
    return <div className="py-2 text-[12.5px] text-muted-foreground">暂无服务器</div>
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="text-[12px] font-medium text-muted-foreground">
        各服务器运行与注册状态（GET /api/outbounds/{outbound.id}/nodes）
      </div>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {rows.map((st) => (
          <div
            key={st.node_id}
            className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-card p-2.5 text-[12px]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-semibold text-foreground">
                <StatusDot variant={st.online ? 'success' : 'muted'} />
                {st.node_name}
              </span>
              <div className="flex items-center gap-1">
                {st.bound ? <Badge variant="teal">已引用</Badge> : null}
                {st.available ? (
                  <Badge variant="success">可用</Badge>
                ) : (
                  <Badge variant="default">不可用</Badge>
                )}
              </div>
            </div>

            {st.warp_status && (
              <div className="flex items-center justify-between gap-2 text-[11.5px]">
                <span className="text-muted-foreground">WARP 账户</span>
                {st.warp_status === 'ready' ? (
                  <Badge variant="success">已就绪</Badge>
                ) : st.warp_status === 'pending' ? (
                  <Badge variant="info">
                    <Loader2 className="size-3 animate-spin" />
                    注册中
                  </Badge>
                ) : (
                  <Badge variant="destructive">注册失败</Badge>
                )}
              </div>
            )}
            {st.warp_error && (
              <div className="text-[11.5px] text-destructive break-all">{st.warp_error}</div>
            )}

            <div className="tabular-mono flex items-center justify-between gap-2 text-[11.5px] text-muted-foreground">
              <span>健康探测</span>
              {st.health_ok === true ? (
                <span className="text-success font-medium">
                  正常 {st.latency_ms ? `${st.latency_ms}ms` : ''}
                </span>
              ) : st.health_ok === false ? (
                <span className="text-destructive truncate" title={st.health_error}>
                  异常：{st.health_error || '连接失败'}
                </span>
              ) : (
                <span>未探测</span>
              )}
            </div>
            {st.checked_at ? (
              <div className="text-[11px] text-muted-subtle">
                探测于 {fmtTime(st.checked_at, 'relative')}
              </div>
            ) : null}
          </div>
        ))}
      </div>
    </div>
  )
}

export function OutboundsTab() {
  const outboundsQ = useOutbounds()
  const routeSetsQ = useRouteSets()
  const { data: nodes = [] } = useNodes()
  const deleteOutbound = useDeleteOutbound()

  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<OutboundItem | null>(null)
  const [testing, setTesting] = useState<OutboundItem | null>(null)
  const [expandedId, setExpandedId] = useState<number | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<OutboundItem | null>(null)
  const [inUseError, setInUseError] = useState<{
    outbound: OutboundItem
    refs: OutboundRef[]
  } | null>(null)

  const outbounds = useMemo(() => outboundsQ.data ?? [], [outboundsQ.data])
  const routeSets = useMemo(() => routeSetsQ.data ?? [], [routeSetsQ.data])

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const refCountMap = useMemo(() => {
    const m = new Map<string, number>()
    for (const rs of routeSets) {
      if (rs.default_outbound) {
        m.set(rs.default_outbound, (m.get(rs.default_outbound) ?? 0) + 1)
      }
      for (const r of rs.rules ?? []) {
        m.set(r.outbound, (m.get(r.outbound) ?? 0) + 1)
      }
    }
    return m
  }, [routeSets])

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    const target = deleteTarget
    try {
      await deleteOutbound.mutateAsync(target.id)
      toast.success(`已删除出站「${target.name}」`)
      setDeleteTarget(null)
    } catch (err) {
      setDeleteTarget(null)
      if (err instanceof OutboundInUseError) {
        setInUseError({ outbound: target, refs: err.references })
      } else {
        toast.error(formatRoutingError(err))
      }
    }
  }

  if (outboundsQ.isLoading && outbounds.length === 0) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </CardContent>
      </Card>
    )
  }

  if (outboundsQ.isError) {
    return (
      <ErrorState
        title="加载出站列表失败"
        message={formatRoutingError(outboundsQ.error)}
        onRetry={() => void outboundsQ.refetch()}
      />
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-[13px] text-muted-foreground">
          内置 <span className="tabular-mono font-medium text-foreground">direct</span>（直连）与{' '}
          <span className="tabular-mono font-medium text-foreground">block</span>（屏蔽）始终可用，此处管理自定义出口。
        </div>
        <Button
          variant="default"
          onClick={() => {
            setEditing(null)
            setFormOpen(true)
          }}
        >
          <Plus />
          新建出站
        </Button>
      </div>

      {outbounds.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Network />}
              title="还没有自定义出站"
              description="可创建每服务器自动注册的 WARP 出口、SOCKS5 / HTTP 上游代理、自建 WireGuard 或服务器链式出口。"
              action={
                <Button
                  variant="default"
                  onClick={() => {
                    setEditing(null)
                    setFormOpen(true)
                  }}
                >
                  <Plus />
                  新建第一个出站
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[44px] pr-0" />
                  <TableHead className="w-[20%]">名称 / 标识</TableHead>
                  <TableHead className="w-[10%] whitespace-nowrap">类型</TableHead>
                  <TableHead className="w-[13%] whitespace-nowrap">适用范围</TableHead>
                  <TableHead className="w-[22%]">出口目标</TableHead>
                  <TableHead className="w-[9%] whitespace-nowrap text-right">引用规则</TableHead>
                  <TableHead className="w-[22%] whitespace-nowrap text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {outbounds.map((o) => {
                  const expanded = expandedId === o.id
                  const refCnt = refCountMap.get(o.tag) ?? 0
                  return (
                    <Fragment key={o.id}>
                      <TableRow>
                        <TableCell className="pr-0">
                          <button
                            type="button"
                            aria-label={expanded ? '收起服务器状态' : '展开服务器状态'}
                            onClick={() => setExpandedId(expanded ? null : o.id)}
                            className="inline-flex size-6 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
                          >
                            {expanded ? (
                              <ChevronDown className="size-4" />
                            ) : (
                              <ChevronRight className="size-4" />
                            )}
                          </button>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <OutboundTypeIcon item={o} />
                            <div>
                              <div className="flex items-center gap-1.5 font-semibold text-foreground">
                                <span>{o.name}</span>
                                {o.needs_reentry ? (
                                  <Badge variant="warning">需重填凭据</Badge>
                                ) : null}
                                {o.egress_delivery?.status === 'stripped' ? (
                                  <Badge variant="warning" title={o.egress_delivery.detail}>
                                    源地址未生效
                                  </Badge>
                                ) : o.egress_delivery?.status === 'degraded' ? (
                                  <Badge variant="warning" title={o.egress_delivery.detail}>
                                    仅 IPv4 生效
                                  </Badge>
                                ) : null}
                              </div>
                              <div className="tabular-mono text-[11px] text-muted-foreground">
                                {o.tag}
                              </div>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant={isAutoWarpOutbound(o) ? 'teal' : 'default'}>
                            {typeLabel(o)}
                          </Badge>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          {o.node_id ? (
                            <Badge variant="info">
                              {nodeNameMap.get(o.node_id) ?? `服务器 #${o.node_id}`}
                            </Badge>
                          ) : (
                            <Badge variant="success">全局</Badge>
                          )}
                        </TableCell>
                        <TableCell className="tabular-mono max-w-[260px] truncate text-[12px] text-muted-foreground">
                          {summarizeOutbound(o)}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right">
                          {refCnt > 0 ? <Badge variant="default">{refCnt} 条</Badge> : '0'}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button variant="outline" size="xs" onClick={() => setTesting(o)}>
                              <Play className="size-3" />
                              测试
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              title="编辑出站"
                              aria-label="编辑出站"
                              onClick={() => {
                                setEditing(o)
                                setFormOpen(true)
                              }}
                            >
                              <Pencil className="size-3.5" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              title="删除出站"
                              aria-label="删除出站"
                              className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                              onClick={() => setDeleteTarget(o)}
                            >
                              <Trash2 className="size-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                      {expanded && (
                        <TableRow className="bg-muted/25 hover:bg-muted/25">
                          <TableCell colSpan={7} className="p-4">
                            <OutboundNodesPanel outbound={o} />
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          {/* Mobile cards */}
          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {outbounds.map((o) => {
              const expanded = expandedId === o.id
              const refCnt = refCountMap.get(o.tag) ?? 0
              return (
                <div key={o.id} className="flex flex-col gap-2.5 rounded-[10px] border border-border bg-card p-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <OutboundTypeIcon item={o} />
                      <div>
                        <div className="font-semibold text-[13.5px]">{o.name}</div>
                        <div className="tabular-mono text-[11px] text-muted-foreground">
                          {o.tag} · {typeLabel(o)}
                        </div>
                      </div>
                    </div>
                    {o.node_id ? (
                      <Badge variant="info">{nodeNameMap.get(o.node_id) ?? `#${o.node_id}`}</Badge>
                    ) : (
                      <Badge variant="success">全局</Badge>
                    )}
                  </div>
                  <div className="tabular-mono text-[12px] text-muted-foreground break-all">
                    {summarizeOutbound(o)}
                  </div>
                  {o.egress_delivery?.status === 'stripped' ||
                  o.egress_delivery?.status === 'degraded' ? (
                    <div className="flex flex-wrap items-center gap-1.5 text-[11.5px] text-warning">
                      <Badge variant="warning">
                        {o.egress_delivery.status === 'stripped' ? '源地址未生效' : '仅 IPv4 生效'}
                      </Badge>
                      {o.egress_delivery.detail ? <span>{o.egress_delivery.detail}</span> : null}
                    </div>
                  ) : null}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2">
                    <span className="text-[11.5px] text-muted-foreground">引用 {refCnt} 处</span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => setExpandedId(expanded ? null : o.id)}
                      >
                        {expanded ? '收起服务器' : '服务器状态'}
                      </Button>
                      <Button variant="outline" size="xs" onClick={() => setTesting(o)}>
                        测试
                      </Button>
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => {
                          setEditing(o)
                          setFormOpen(true)
                        }}
                      >
                        编辑
                      </Button>
                      <Button
                        variant="destructive-outline"
                        size="xs"
                        onClick={() => setDeleteTarget(o)}
                      >
                        删除
                      </Button>
                    </div>
                  </div>
                  {expanded && (
                    <div className="rounded-[8px] border border-border bg-muted/30 p-2.5">
                      <OutboundNodesPanel outbound={o} />
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </Card>
      )}

      <OutboundFormDialog open={formOpen} onOpenChange={setFormOpen} editing={editing} />
      <OutboundTestDialog outbound={testing} onClose={() => setTesting(null)} />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => {
          if (!o) setDeleteTarget(null)
        }}
        title="删除出站"
        description={`确定删除出站「${deleteTarget?.name ?? ''}」（${deleteTarget?.tag ?? ''}）吗？此操作不可撤销。`}
        confirmLabel="确认删除"
        loading={deleteOutbound.isPending}
        onConfirm={() => void handleConfirmDelete()}
      />

      {/* 409 outbound_in_use conflict dialog */}
      <Dialog
        open={Boolean(inUseError)}
        onOpenChange={(o) => {
          if (!o) setInUseError(null)
        }}
        title="无法删除出站：正被路由规则引用"
        description={
          inUseError
            ? `出站「${inUseError.outbound.name}」（${inUseError.outbound.tag}）仍被以下路由方案或规则引用，请先修改或移除引用后再删除。`
            : undefined
        }
        footer={
          <Button variant="default" onClick={() => setInUseError(null)}>
            知道了
          </Button>
        }
      >
        <div className="flex flex-col gap-2">
          {(inUseError?.refs ?? []).map((r, i) => (
            <div
              key={`${r.route_set_id}-${r.rule_id ?? 0}-${i}`}
              className="flex items-center justify-between gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12.5px]"
            >
              <span className="flex items-center gap-2 font-medium text-foreground">
                <AlertTriangle className="size-3.5 text-warning" />
                {r.route_set_name}
              </span>
              <span className="text-muted-foreground">
                {!r.rule_id || r.remark === 'default_outbound'
                  ? '设为默认出站'
                  : `规则 #${r.rule_id}${r.remark ? `（${r.remark}）` : ''}`}
              </span>
            </div>
          ))}
        </div>
      </Dialog>
    </div>
  )
}
