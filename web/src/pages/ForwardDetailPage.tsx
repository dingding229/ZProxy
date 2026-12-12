import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangle, ArrowLeftRight, Pencil, Power, Sparkles, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useAllInbounds } from '@/api/inbounds'
import { useAllConns, useKillNodeConns } from '@/api/conns'
import {
  useConvertForwardToRelay,
  useDeleteForward,
  useForward,
  useForwardConnLogs,
  useForwardTraffic,
  useSetForwardEnabled,
} from '@/api/forwards'
import { ApiError } from '@/api/http'
import { fmtBytes, fmtTime } from '@/lib/format'
import { getProtocolMeta } from '@/lib/protocols'
import {
  formatForwardBalance,
  formatForwardDeleteError,
  formatForwardListen,
  formatForwardNetwork,
  formatForwardTargetChain,
  formatRelayApiError,
  getForwardLandingInboundId,
  isDevRelaysEnabled,
  isPortRangeInbound,
} from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { DetailPageHeader } from '@/components/ui/detail-page-header'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { SegmentedControl, Tabs } from '@/components/ui/tabs'
import { ConfigHistoryPanel } from '@/components/history/ConfigHistoryPanel'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { ForwardStatusBadge } from '@/components/forwards/ForwardShared'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { ForwardLiveAndLogsCards, ForwardTargetHealthCard } from './forwards/ForwardDetailSubCards'

type TrafficRange = '24h' | '7d' | '30d'
const LOG_PAGE_SIZE = 20

export function ForwardDetailPage({ forwardId }: { forwardId: number }) {
  const navigate = useNavigate()
  const relaysEnabled = isDevRelaysEnabled()
  const [range, setRange] = useState<TrafficRange>('24h')
  const [detailTab, setDetailTab] = useState<'overview' | 'history'>('overview')
  const [cursorStack, setCursorStack] = useState<number[]>([])
  const [editOpen, setEditOpen] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [confirmConvert, setConfirmConvert] = useState(false)
  const [killConnId, setKillConnId] = useState<string | null>(null)

  const fwdQ = useForward(forwardId)
  const fwd = fwdQ.data

  const [nowMin, setNowMin] = useState(() => Math.floor(Date.now() / 60_000) * 60)

  useEffect(() => {
    if (detailTab !== 'overview') return
    const syncNow = () => {
      if (document.visibilityState !== 'visible') return
      setNowMin(Math.floor(Date.now() / 60_000) * 60)
    }
    syncNow()
    const id = window.setInterval(syncNow, 60_000)
    document.addEventListener('visibilitychange', syncNow)
    return () => {
      window.clearInterval(id)
      document.removeEventListener('visibilitychange', syncNow)
    }
  }, [detailTab])

  const trafficParams = useMemo(() => {
    if (range === '24h') return { granularity: 'hour' as const, from: nowMin - 24 * 3600, to: nowMin }
    if (range === '7d') return { granularity: 'day' as const, from: nowMin - 7 * 86400, to: nowMin }
    return { granularity: 'day' as const, from: nowMin - 30 * 86400, to: nowMin }
  }, [range, nowMin])

  const isOverviewTab = detailTab === 'overview'
  const trafficQ = useForwardTraffic(forwardId, trafficParams, {
    enabled: Boolean(fwd) && isOverviewTab,
  })
  const currentBeforeId = cursorStack[cursorStack.length - 1]
  const logsQ = useForwardConnLogs(
    forwardId,
    { before_id: currentBeforeId, limit: LOG_PAGE_SIZE },
    { enabled: Boolean(fwd) && isOverviewTab },
  )

  const connsQ = useAllConns(
    { node_id: fwd?.node_id },
    { enabled: Boolean(fwd && fwd.status !== 'offline') && isOverviewTab, refetchInterval: 5_000 },
  )
  const nodesQ = useNodes()
  const inboundsQ = useAllInbounds(
    {},
    { enabled: relaysEnabled && Boolean(fwd && fwd.kind !== 'relay' && fwd.targets.length === 1) },
  )

  const setEnabledMut = useSetForwardEnabled()
  const deleteMut = useDeleteForward()
  const convertMut = useConvertForwardToRelay()
  const killConnMut = useKillNodeConns(fwd?.node_id ?? 0)

  const matchedInbound = useMemo(() => {
    if (!relaysEnabled || !fwd || fwd.kind === 'relay' || fwd.targets.length !== 1) return null
    const addr = fwd.targets[0].addr.trim()
    const nodeMap = new Map((nodesQ.data ?? []).map((n) => [n.id, n]))
    for (const ib of inboundsQ.data?.inbounds ?? []) {
      if (ib.node_id === fwd.node_id || isPortRangeInbound(ib) || !ib.port) continue
      const nd = nodeMap.get(ib.node_id)
      if (!nd) continue
      const cands = [nd.address, nd.relay_address].filter(Boolean).map((h) => `${h}:${ib.port}`)
      if (cands.includes(addr)) {
        return { ib, node: nd, protoLabel: getProtocolMeta(ib.protocol).label }
      }
    }
    return null
  }, [relaysEnabled, fwd, nodesQ.data, inboundsQ.data?.inbounds])

  const { chartData, chartUnit } = useMemo<{ chartData: SeriesPoint[]; chartUnit: string }>(() => {
    const pts = trafficQ.data?.points ?? []
    if (!pts.length) return { chartData: [], chartUnit: 'GiB' }
    const maxBytes = Math.max(...pts.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      chartData: pts.map((p) => ({
        label: range === '24h' ? fmtTime(p.time, 'hm') : fmtTime(p.time, 'md'),
        up: p.up / divisor,
        down: p.down / divisor,
      })),
      chartUnit: unit,
    }
  }, [trafficQ.data?.points, range])

  const liveConns = useMemo(() => {
    if (!fwd) return []
    return (connsQ.data?.conns ?? []).filter((c) => c.inbound_tag === fwd.tag)
  }, [connsQ.data?.conns, fwd])

  if (fwdQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-10 w-64" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 w-full" />
          ))}
        </div>
        <Skeleton className="h-60 w-full" />
      </div>
    )
  }

  if (fwdQ.isError || !fwd) {
    const isNotFound =
      (fwdQ.error instanceof ApiError && fwdQ.error.status === 404) || (!fwdQ.isError && !fwd)
    if (isNotFound) {
      return (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<ArrowLeftRight />}
              title="转发规则不存在"
              description="该转发规则可能已被删除，或访问的链接无效。"
              action={
                <Button variant="outline" onClick={() => void navigate({ to: '/forwards' })}>
                  返回转发列表
                </Button>
              }
            />
          </CardContent>
        </Card>
      )
    }
    return (
      <ErrorState
        title="无法加载转发详情"
        message={fwdQ.error instanceof Error ? fwdQ.error.message : '请检查主控服务状态'}
        onRetry={() => void fwdQ.refetch()}
      />
    )
  }

  const isRelay = fwd.kind === 'relay'
  const showWeight = !isRelay && fwd.balance !== 'failover'
  const hMap = new Map(fwd.health.map((h) => [h.addr, h]))
  const healthyCount = fwd.health.filter((h) => h.ok).length
  const logs = logsQ.data?.logs ?? []
  const hasMoreLogs = logs.length >= LOG_PAGE_SIZE

  const handleToggleEnabled = async () => {
    try {
      await setEnabledMut.mutateAsync({ id: fwd.id, enabled: !fwd.enabled })
      toast.success(fwd.enabled ? `已停用「${fwd.name}」` : `已启用「${fwd.name}」并下发`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '操作失败')
    }
  }

  const handleDelete = async () => {
    try {
      await deleteMut.mutateAsync({
        id: fwd.id,
        nodeId: fwd.node_id,
        relayInboundId: fwd.relay_inbound_id,
      })
      toast.success(`已删除「${fwd.name}」`)
      void navigate({ to: '/forwards' })
    } catch (err) {
      toast.error(formatForwardDeleteError(err))
    }
  }

  const handleConvert = async () => {
    if (!matchedInbound) return
    try {
      await convertMut.mutateAsync({ forwardId: fwd.id, inboundId: matchedInbound.ib.id })
      toast.success('已关联为入站转发')
      setConfirmConvert(false)
    } catch (err) {
      toast.error(formatRelayApiError(err, '关联转发失败'))
    }
  }

  const handleKillConn = async () => {
    if (!killConnId) return
    try {
      await killConnMut.mutateAsync({ ids: [killConnId] })
      toast.success(`已断开连接 ${killConnId}`)
      setKillConnId(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '断开连接失败')
    }
  }

  return (
    <div className="flex flex-col gap-5">
      {/* Header */}
      <DetailPageHeader
        title={fwd.name}
        badges={
          <>
            {isRelay && <Badge variant="info">转发</Badge>}
            <ForwardStatusBadge forward={fwd} />
          </>
        }
        summary={
          <span className="tabular-mono">
            <Link
              to="/nodes/$nodeId"
              params={{ nodeId: String(fwd.node_id) }}
              className="text-primary-ink hover:underline"
            >
              {fwd.node_name}
            </Link>
            {' · '}
            {formatForwardListen(fwd.listen, fwd.port, fwd.port_end)}
            {' · '}
            {formatForwardNetwork(fwd.network)}
            {isRelay && (fwd.relay_inbound || fwd.relay_forward_id || (fwd.chain?.hops?.length ?? 0) > 0) ? (
              <>
                {' · '}
                {getForwardLandingInboundId(fwd) ? (
                  <Link
                    to="/inbounds/$inboundId"
                    params={{ inboundId: String(getForwardLandingInboundId(fwd)) }}
                    className="text-primary-ink hover:underline"
                  >
                    → {formatForwardTargetChain(fwd)}
                  </Link>
                ) : (
                  <span>→ {formatForwardTargetChain(fwd)}</span>
                )}
              </>
            ) : (
              ` · ${formatForwardBalance(fwd.balance, fwd.targets.length)}`
            )}
            {fwd.remark ? ` · ${fwd.remark}` : ''}
          </span>
        }
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              disabled={setEnabledMut.isPending}
              onClick={() => void handleToggleEnabled()}
            >
              <Power />
              {fwd.enabled ? '停用' : '启用'}
            </Button>
            <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
              <Pencil />
              {isRelay ? '编辑转发' : '编辑规则'}
            </Button>
            <Button
              variant="destructive-outline"
              size="sm"
              onClick={() => setConfirmDelete(true)}
            >
              <Trash2 />
              删除
            </Button>
          </>
        }
      />

      <Tabs
        value={detailTab}
        onChange={(v) => setDetailTab(v as 'overview' | 'history')}
        items={[
          { value: 'overview', label: '概览' },
          { value: 'history', label: '历史' },
        ]}
      />

      {detailTab === 'history' ? (
        <ConfigHistoryPanel objectType="forward" objectId={String(fwd.id)} compact />
      ) : (
        <>

      {/* Banners */}
      {fwd.status === 'landing_disabled' && fwd.relay_inbound && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-warning/40 bg-warning-soft px-4 py-3 text-[13px]">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
            <div>
              <div className="font-semibold text-foreground">落地入站已停用</div>
              <div className="text-[12px] text-muted-foreground">
                此转发已自动暂停；重新启用落地入站后将自动恢复。
              </div>
            </div>
          </div>
          <Link to="/inbounds/$inboundId" params={{ inboundId: String(fwd.relay_inbound.id) }}>
            <Button variant="outline" size="sm">
              查看入站
            </Button>
          </Link>
        </div>
      )}

      {matchedInbound && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-primary/35 bg-primary-soft px-4 py-3 text-[13px]">
          <div className="flex items-start gap-2.5">
            <Sparkles className="mt-0.5 size-4 shrink-0 text-primary-ink" />
            <div>
              <div className="font-semibold text-primary-ink">可关联为入站转发</div>
              <div className="text-[12px] text-primary-ink/85">
                检测到该转发的唯一目标指向入站{' '}
                <strong>
                  {matchedInbound.node.name} · {matchedInbound.protoLabel} :{matchedInbound.ib.port}
                </strong>
                （<span className="tabular-mono">{matchedInbound.ib.tag}</span>
                ）。关联后目标与协议将自动跟随入站变化，并在订阅中生成中转节点。
              </div>
            </div>
          </div>
          <Button variant="outline" size="sm" onClick={() => setConfirmConvert(true)}>
            关联为入站转发
          </Button>
        </div>
      )}

      {fwd.status === 'error' && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-destructive/35 bg-destructive-soft px-4 py-3 text-[13px]">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
            <div>
              <div className="font-semibold text-destructive">
                规则应用失败（Tag: {fwd.tag}）
              </div>
              <div className="tabular-mono text-[12px] text-destructive/90">
                {fwd.error || 'Agent 应用配置失败'}
              </div>
            </div>
          </div>
          <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
            修改端口
          </Button>
        </div>
      )}

      {/* KPIs */}
      <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="今日转发流量"
          value={fmtBytes(fwd.today_up + fwd.today_down)}
          meta={
            <span className="tabular-mono flex items-center gap-2">
              <span className="text-[var(--chart-up)]">↑ {fmtBytes(fwd.today_up)}</span>
              <span className="text-[var(--chart-down)]">↓ {fmtBytes(fwd.today_down)}</span>
            </span>
          }
        />
        <KpiCard
          label="本月累计"
          value={fmtBytes(fwd.month_up + fwd.month_down)}
          meta={
            <span className="tabular-mono flex items-center gap-2">
              <span className="text-[var(--chart-up)]">↑ {fmtBytes(fwd.month_up)}</span>
              <span className="text-[var(--chart-down)]">↓ {fmtBytes(fwd.month_down)}</span>
            </span>
          }
        />
        <KpiCard
          label={isRelay ? '落地可达性' : '健康目标'}
          badge={
            fwd.health_check ? (
              <Badge variant="success">探测中</Badge>
            ) : (
              <Badge>未开启</Badge>
            )
          }
          value={
            fwd.health_check ? (
              <span>
                {healthyCount}{' '}
                <span className="text-[14px] font-medium text-muted-foreground">
                  / {fwd.targets.length}
                </span>
              </span>
            ) : (
              fwd.targets.length
            )
          }
          meta={
            isRelay
              ? '转发（单目标锁定）'
              : `${formatForwardBalance(fwd.balance, fwd.targets.length)} · UDP 超时 ${fwd.udp_idle_sec || 60}s`
          }
        />
        <KpiCard
          label="在线连接"
          value={liveConns.length}
          meta={<span className="tabular-mono">连接日志：{fwd.conn_log ? '已开启' : '已关闭'}</span>}
        />
      </div>

      {/* Traffic Chart */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>转发流量趋势</CardTitle>
            <CardDescription>
              粒度：{range === '24h' ? '按小时（近 24 小时）' : range === '7d' ? '按天（近 7 天）' : '按天（近 30 天）'} · 悬停查看精确数值
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-3 text-[12px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <span className="size-2 rounded-full bg-[var(--chart-down)]" />
                下行
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="size-2 rounded-full bg-[var(--chart-up)]" />
                上行
              </span>
            </div>
            <SegmentedControl
              value={range}
              onChange={(v) => setRange(v as TrafficRange)}
              items={[
                { value: '24h', label: '24 小时' },
                { value: '7d', label: '7 天' },
                { value: '30d', label: '30 天' },
              ]}
            />
          </div>
        </CardHeader>
        <CardContent>
          {trafficQ.isLoading ? (
            <Skeleton className="h-[224px] w-full" />
          ) : (
            <AreaChart
              data={chartData}
              unit={chartUnit}
              emptyText="该时间范围暂无转发流量记录"
            />
          )}
        </CardContent>
      </Card>

      <ForwardTargetHealthCard
        fwd={fwd}
        isRelay={isRelay}
        showWeight={showWeight}
        hMap={hMap}
        onOpenEdit={() => setEditOpen(true)}
      />

      <ForwardLiveAndLogsCards
        fwd={fwd}
        liveConns={liveConns}
        logs={logs}
        logsLoading={logsQ.isLoading}
        hasMoreLogs={hasMoreLogs}
        canGoNewer={cursorStack.length > 0}
        onNewerLogs={() => setCursorStack((prev) => prev.slice(0, -1))}
        onOlderLogs={() => {
          const last = logs[logs.length - 1]
          if (last) setCursorStack((prev) => [...prev, last.id])
        }}
        onKillConn={setKillConnId}
      />
        </>
      )}

      <ForwardFormDialog open={editOpen} onOpenChange={setEditOpen} existing={fwd} />

      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title="删除转发规则"
        description={`确定删除「${fwd.name}」吗？关联流量统计与连接日志将一并级联删除。`}
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={() => void handleDelete()}
      />

      <ConfirmDialog
        open={confirmConvert}
        onOpenChange={setConfirmConvert}
        title="关联为入站转发"
        description={
          matchedInbound
            ? `确定将该通用转发关联为入站「${matchedInbound.node.name} · ${matchedInbound.protoLabel} :${matchedInbound.ib.port}」的转发吗？关联后目标将锁定并跟随入站自动同步。`
            : ''
        }
        confirmLabel="确认关联"
        loading={convertMut.isPending}
        onConfirm={() => void handleConvert()}
      />

      <ConfirmDialog
        open={Boolean(killConnId)}
        onOpenChange={(v) => {
          if (!v) setKillConnId(null)
        }}
        title="断开实时连接"
        description={`确定强制断开连接 ${killConnId ?? ''} 吗？`}
        confirmLabel="确认断开"
        destructive
        loading={killConnMut.isPending}
        onConfirm={() => void handleKillConn()}
      />
    </div>
  )
}
