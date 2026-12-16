import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangle, ArrowLeftRight, Pencil, Power, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useAllConns, useKillNodeConns } from '@/api/conns'
import { useNodes } from '@/api/nodes'
import { useForwardExtEntries } from '@/api/extEntries'
import {
  useDeleteForward,
  useForward,
  useForwardConnLogs,
  useForwardTraffic,
  useSetForwardEnabled,
} from '@/api/forwards'
import { ApiError } from '@/api/http'
import { fmtBytes, fmtTime } from '@/lib/format'
import { formatBindErrorMessage, matchesForwardDetailConn } from '@/lib/inboundOrder'
import {
  formatForwardDeleteError,
  formatForwardListen,
  formatForwardNetwork,
  formatForwardTargetChain,
  getForwardLandingInboundId,
  isUdpOnlyForward,
} from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { DetailPageHeader } from '@/components/ui/detail-page-header'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { SegmentedControl, Tabs } from '@/components/ui/tabs'
import { ConfigHistoryPanel } from '@/components/history/ConfigHistoryPanel'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit, fillTrafficSeries } from '@/components/charts/nice-ticks'
import { ForwardStatusBadge } from '@/components/forwards/ForwardShared'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { ExtEntriesCard } from '@/components/extEntries/ExtEntriesCard'
import { ForwardLiveAndLogsCards, ForwardTargetHealthCard } from './forwards/ForwardDetailSubCards'

type TrafficRange = '24h' | '7d' | '30d'
const LOG_PAGE_SIZE = 20

export function ForwardDetailPage({ forwardId }: { forwardId: number }) {
  const navigate = useNavigate()
  const [range, setRange] = useState<TrafficRange>('24h')
  const [detailTab, setDetailTab] = useState<'overview' | 'history'>('overview')
  const [cursorStack, setCursorStack] = useState<number[]>([])
  const [editOpen, setEditOpen] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [killConnId, setKillConnId] = useState<string | null>(null)

  const fwdQ = useForward(forwardId)
  const fwd = fwdQ.data
  const nodesQ = useNodes()
  const extEntriesQ = useForwardExtEntries(forwardId, {
    enabled: Boolean(fwd) && detailTab === 'overview',
  })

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
  const setEnabledMut = useSetForwardEnabled()
  const deleteMut = useDeleteForward()
  const killConnMut = useKillNodeConns(fwd?.node_id ?? 0)

  const { chartData, chartUnit } = useMemo<{ chartData: SeriesPoint[]; chartUnit: string }>(() => {
    const pts = trafficQ.data?.points ?? []
    if (!pts.length) return { chartData: [], chartUnit: 'GiB' }
    const filled = fillTrafficSeries(pts, {
      granularity: range === '24h' ? 'hour' : 'day',
      count: range === '24h' ? 24 : range === '7d' ? 7 : 30,
      formatLabel: (ts) => (range === '24h' ? fmtTime(ts, 'hm') : fmtTime(ts, 'md')),
    })
    const maxBytes = Math.max(...filled.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      chartData: filled.map((p) => ({
        label: p.label,
        up: p.up / divisor,
        down: p.down / divisor,
      })),
      chartUnit: unit,
    }
  }, [trafficQ.data?.points, range])

  const liveConns = useMemo(() => {
    if (!fwd) return []
    return (connsQ.data?.conns ?? []).filter((c) => matchesForwardDetailConn(c, fwd))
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
        <SlowLoadHint loading={fwdQ.isLoading} onRetry={() => void fwdQ.refetch()} />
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

  const isRelay = true
  const showWeight = false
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
            {formatForwardListen(fwd.listen, fwd.port, fwd.port_end, fwd.public_port)}
            {fwd.send_through ? (
              <>
                {' · 出口 '}
                {fwd.send_through}
                {fwd.send_through_status === 'stripped' ? '（旧 Agent 未生效）' : ''}
              </>
            ) : null}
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
            ) : null}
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

      {fwd.status === 'error' && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-destructive/35 bg-destructive-soft px-4 py-3 text-[13px]">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
            <div>
              <div className="font-semibold text-destructive">
                规则应用失败（Tag: {fwd.tag}）
              </div>
              {(() => {
                const parsed = formatBindErrorMessage(fwd.error, fwd.port)
                return (
                  <div
                    className={
                      parsed.translated
                        ? 'text-[12px] text-destructive/90'
                        : 'tabular-mono text-[12px] text-destructive/90'
                    }
                    title={parsed.raw || undefined}
                  >
                    {parsed.friendly || 'Agent 应用配置失败'}
                  </div>
                )
              })()}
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
            fwd.health_check && isUdpOnlyForward(fwd)
              ? '纯 UDP 转发（仅 DNS 检查，无 RTT）'
              : '转发（单目标锁定）'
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

      <ExtEntriesCard
        entries={extEntriesQ.data ?? []}
        loading={extEntriesQ.isLoading}
        unsupportedReason={
          !isRelay ? '普通转发（目标是任意地址、不生成订阅节点）不能添加外部入口。' : undefined
        }
        target={{
          kind: 'forward',
          id: fwd.id,
          targetNodeName: fwd.node_name,
          targetNodeAddress: nodesQ.data?.find((n) => n.id === fwd.node_id)?.address ?? '',
          targetNodeRelayAddress: nodesQ.data?.find((n) => n.id === fwd.node_id)?.relay_address ?? '',
          targetNodeReportedIPv4: nodesQ.data?.find((n) => n.id === fwd.node_id)?.reported_ipv4 ?? '',
          targetNodeReportedIPv6: nodesQ.data?.find((n) => n.id === fwd.node_id)?.reported_ipv6 ?? '',
          targetListenPort: fwd.port,
          targetPublicPort: fwd.public_port,
          targetNetwork: fwd.network,
          portSpan:
            fwd.port_end && fwd.port_end > fwd.port ? fwd.port_end - fwd.port + 1 : 1,
          landingNodeName: fwd.relay_inbound?.node_name ?? fwd.chain?.inbound?.node_name ?? '',
          landingInboundPort: fwd.relay_inbound?.port ?? fwd.chain?.inbound?.port ?? 0,
          landingInboundPortEnd: fwd.relay_inbound?.port_end ?? fwd.chain?.inbound?.port_end,
          chain: fwd.chain?.hops ?? [],
        }}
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
        description={`确定删除「${fwd.name}」吗？关联流量统计与连接日志将一并级联删除${
          (extEntriesQ.data?.length || fwd.ext_entry_count || 0) > 0
            ? `，同时会一并删除 ${extEntriesQ.data?.length || fwd.ext_entry_count} 个关联外部入口`
            : ''
        }。`}
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={() => void handleDelete()}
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
