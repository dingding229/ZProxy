import { useMemo, useState, type ReactNode } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { ArrowUpCircle, Plus, Server } from 'lucide-react'
import { nodeKeys, nodesApi, useNodes } from '@/api/nodes'
import { useSystemUpdate } from '@/api/systemUpdate'
import { useAuditLogs } from '@/api/audit'
import { useForwards } from '@/api/forwards'
import { useStatsOverview, useStatsTraffic } from '@/api/stats'
import { fmtBytes, fmtPct, fmtRate, fmtTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { CreateNodeDialog } from '@/components/CreateNodeDialog'
import { UpdateNoticeDialog } from '@/components/UpdateNoticeDialog'
import { DashboardAlertsAndTopUsers } from './dashboard/DashboardAlertsAndTopUsers'
import { DashboardNodeHealthSection } from './dashboard/DashboardNodeHealthSection'

export function DashboardPage() {
  const navigate = useNavigate()
  const [createOpen, setCreateOpen] = useState(false)
  const [updateOpen, setUpdateOpen] = useState(false)

  const nodesQ = useNodes()
  const sysUpdateQ = useSystemUpdate()
  const overviewQ = useStatsOverview()
  const forwardsQ = useForwards()
  const trafficQ = useStatsTraffic({ granularity: 'hour' }, { refetchInterval: 30_000 })
  const auditQ = useAuditLogs(5)

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const overview = overviewQ.data
  const audits = auditQ.data ?? []

  const onlineNodes = useMemo(() => nodes.filter((n) => n.online), [nodes])
  const offlineNodes = nodes.filter((n) => !n.online)
  const laggingNodes = nodes.filter((n) => n.online && n.applied_rev < n.revision)
  const upgradableNodesCount = nodes.filter((n) => n.upgrade_available).length
  const sysUpdate = sysUpdateQ.data

  const onlineNodeIds = useMemo(() => onlineNodes.map((n) => n.id), [onlineNodes])
  const batchMetricsQ = useQuery({
    queryKey: nodeKeys.batchMetrics(onlineNodeIds, 15),
    queryFn: ({ signal }) => nodesApi.getBatchNodeMetrics(onlineNodeIds, 15, signal),
    enabled: onlineNodeIds.length > 0,
    staleTime: 30_000,
    refetchInterval: 60_000,
  })

  const nodeSparklineMap = useMemo(() => {
    const map = new Map<number, number[]>()
    const data = batchMetricsQ.data
    if (!data) return map
    for (const id of onlineNodeIds) {
      const pts = data[String(id)]?.points ?? []
      if (pts.length) {
        map.set(
          id,
          pts.map((p) => p.net_rx_bps + p.net_tx_bps),
        )
      }
    }
    return map
  }, [batchMetricsQ.data, onlineNodeIds])

  const totalRxBps = onlineNodes.reduce((s, n) => s + (n.status?.net_rx_bps ?? 0), 0)
  const totalTxBps = onlineNodes.reduce((s, n) => s + (n.status?.net_tx_bps ?? 0), 0)
  const totalConns = onlineNodes.reduce((s, n) => s + (n.status?.proxy_conns ?? 0), 0)

  const todayUp = overview?.today.up ?? 0
  const todayDown = overview?.today.down ?? 0
  const monthUp = overview?.month.up ?? 0
  const monthDown = overview?.month.down ?? 0

  const topUsers = useMemo(() => {
    const list = overview?.users ?? []
    return [...list]
      .sort((a, b) => b.today_up + b.today_down - (a.today_up + a.today_down))
      .slice(0, 4)
  }, [overview?.users])

  const maxUserToday = Math.max(...topUsers.map((u) => u.today_up + u.today_down), 1)

  const { chartData, chartUnit } = useMemo<{ chartData: SeriesPoint[]; chartUnit: string }>(() => {
    const pts = trafficQ.data?.points ?? []
    if (!pts.length) return { chartData: [], chartUnit: 'GiB' }
    const maxBytes = Math.max(...pts.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    const mapped = pts.map((p) => ({
      label: fmtTime(p.time, 'hm'),
      up: p.up / divisor,
      down: p.down / divisor,
    }))
    return { chartData: mapped, chartUnit: unit }
  }, [trafficQ.data?.points])

  let body: ReactNode
  if (nodesQ.isLoading && !nodesQ.data) {
    body = (
      <div className="flex flex-col gap-5">
        <div className="flex items-end justify-between">
          <div>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">正在加载节点与流量数据…</p>
          </div>
        </div>
        <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="rounded-[10px] border border-border bg-card p-5">
              <Skeleton className="h-3 w-20" />
              <Skeleton className="mt-2.5 h-7 w-28" />
              <Skeleton className="mt-2 h-3 w-36" />
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.7fr_1fr]">
          <Card><CardContent><Skeleton className="h-[224px] w-full" /></CardContent></Card>
          <Card><CardContent><Skeleton className="h-[224px] w-full" /></CardContent></Card>
        </div>
      </div>
    )
  } else if (nodesQ.isError) {
    body = (
      <div className="flex flex-col gap-5">
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
        <ErrorState
          title="无法获取节点数据"
          message={nodesQ.error instanceof Error ? nodesQ.error.message : '请检查主控服务状态'}
          onRetry={() => {
            void nodesQ.refetch()
            void overviewQ.refetch()
          }}
        />
      </div>
    )
  } else if (nodes.length === 0) {
    body = (
      <div className="flex flex-col gap-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">节点健康、实时吞吐与待处理事项</p>
          </div>
        </div>
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Server />}
              title="还没有接入任何节点"
              description="先创建第一台节点并部署 Agent，仪表盘将自动汇总心跳、流量与在线连接。"
              action={
                <Button variant="default" onClick={() => setCreateOpen(true)}>
                  <Plus />
                  新建第一个节点
                </Button>
              }
            />
          </CardContent>
        </Card>
      </div>
    )
  } else {
    body = (
      <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            {nodes.length} 台节点 · {onlineNodes.length} 台在线 · {totalConns} 条活跃连接
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" onClick={() => void navigate({ to: '/nodes' })}>
            全部节点
          </Button>
          <Button variant="default" onClick={() => setCreateOpen(true)}>
            <Plus />
            新建节点
          </Button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-2 gap-2.5 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="在线节点"
          badge={
            offlineNodes.length > 0 ? (
              <Badge variant="warning">{offlineNodes.length} 离线</Badge>
            ) : (
              <Badge variant="success">正常</Badge>
            )
          }
          value={
            <>
              {onlineNodes.length}{' '}
              <span className="text-[14px] font-medium text-muted-foreground">/ {nodes.length}</span>
            </>
          }
          meta={
            <>
              <span className="tabular-mono">↑ {fmtRate(totalRxBps)}</span>
              <span className="tabular-mono">↓ {fmtRate(totalTxBps)}</span>
            </>
          }
        />

        <KpiCard
          label="在线用户"
          badge={<Badge variant={overview && overview.online_users > 0 ? 'success' : 'default'}>实时</Badge>}
          value={
            <>
              {overview?.online_users ?? 0}{' '}
              <span className="text-[14px] font-medium text-muted-foreground">
                / {overview?.users.length ?? 0}
              </span>
            </>
          }
          meta={<span className="tabular-mono">{totalConns} 活跃连接</span>}
        />

        <KpiCard
          label="今日流量"
          value={fmtBytes(todayUp + todayDown)}
          meta={
            <>
              <span className="tabular-mono text-chart-up">↑ {fmtBytes(todayUp)}</span>
              <span className="tabular-mono text-chart-down">↓ {fmtBytes(todayDown)}</span>
            </>
          }
        />

        <KpiCard
          label="本月累计流量"
          value={fmtBytes(monthUp + monthDown)}
          meta={
            <>
              <span className="tabular-mono text-chart-up">↑ {fmtBytes(monthUp)}</span>
              <span className="tabular-mono text-chart-down">↓ {fmtBytes(monthDown)}</span>
            </>
          }
        />
      </div>

      {/* 版本与升级状态卡片（UPD1） */}
      <Card data-card="version-upgrade">
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3.5">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-[13px]">
            <div className="flex items-center gap-2">
              <span className="text-muted-foreground">主控版本</span>
              <span className="tabular-mono font-semibold text-foreground">
                v{sysUpdate?.current_version || 'dev'}
              </span>
              {sysUpdate?.has_update ? (
                <button
                  type="button"
                  onClick={() => setUpdateOpen(true)}
                  className="inline-flex items-center gap-1 rounded-[6px] border border-info/40 bg-info/10 px-2 py-0.5 text-[11.5px] font-medium text-info transition-colors hover:bg-info/20 cursor-pointer"
                >
                  <ArrowUpCircle className="size-3" />
                  发现新版本 v{sysUpdate.latest_version}
                </button>
              ) : (
                <Badge variant="success">已是最新</Badge>
              )}
            </div>
            <div className="flex items-center gap-2">
              <span className="text-muted-foreground">待升级节点</span>
              {upgradableNodesCount > 0 ? (
                <Link
                  to="/nodes"
                  className="inline-flex items-center gap-1 rounded-[6px] border border-warning-border bg-warning-soft px-2 py-0.5 text-[11.5px] font-medium text-warning no-underline hover:underline"
                >
                  {upgradableNodesCount} 个节点可升级
                </Link>
              ) : (
                <span className="tabular-mono text-[12.5px] text-muted-foreground">0 个（全部最新）</span>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="xs" onClick={() => setUpdateOpen(true)}>
              版本详情
            </Button>
            {upgradableNodesCount > 0 && (
              <Button variant="default" size="xs" onClick={() => void navigate({ to: '/nodes' })}>
                前往升级
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {/* 24h Traffic + Attention & Top Users */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.7fr_1fr]">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>24 小时全网流量</CardTitle>
              <CardDescription>按小时汇总上行与下行字节，悬停查看精确数值</CardDescription>
            </div>
            <div className="flex items-center gap-3.5 text-[12px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                <span className="inline-block size-2.5 rounded-[3px] bg-chart-down" />
                下行
              </span>
              <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                <span className="inline-block size-2.5 rounded-[3px] bg-chart-up" />
                上行
              </span>
            </div>
          </CardHeader>
          <CardContent>
            {trafficQ.isLoading ? (
              <Skeleton className="h-[224px] w-full" />
            ) : (
              <AreaChart
                data={chartData}
                unit={chartUnit}
                emptyText="近 24 小时暂无流量上报"
              />
            )}
            {(() => {
              const fwds = forwardsQ.data?.forwards ?? []
              if (fwds.length === 0) return null
              const fwdToday = fwds.reduce((s, f) => s + f.today_up + f.today_down, 0)
              const proxyToday = todayUp + todayDown
              const totalToday = proxyToday + fwdToday
              const proxyPct = totalToday > 0 ? (proxyToday / totalToday) * 100 : 0
              const fwdPct = totalToday > 0 ? (fwdToday / totalToday) * 100 : 0
              return (
                <div className="mt-4 border-t border-border pt-3">
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[12px]">
                    <span className="font-medium text-foreground-secondary">
                      今日流量构成（代理 vs 转发）
                    </span>
                    <Link to="/forwards" className="text-primary-ink hover:underline">
                      端口转发（{fwds.length}）→
                    </Link>
                  </div>
                  <div className="flex h-2 overflow-hidden rounded-full bg-muted gap-0.5">
                    {totalToday > 0 ? (
                      <>
                        <div
                          className="bg-chart-up transition-all"
                          style={{ width: `${proxyPct.toFixed(1)}%` }}
                        />
                        <div
                          className="bg-chart-down transition-all"
                          style={{ width: `${fwdPct.toFixed(1)}%` }}
                        />
                      </>
                    ) : (
                      <div className="w-full bg-border-strong/50" />
                    )}
                  </div>
                  <div className="tabular-mono mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span>
                      代理入站 {fmtBytes(proxyToday)}
                      {totalToday > 0 ? `（${fmtPct(proxyPct)}）` : ''}
                    </span>
                    <span>
                      端口转发 {fmtBytes(fwdToday)}
                      {totalToday > 0 ? `（${fmtPct(fwdPct)}）` : ''}
                    </span>
                  </div>
                </div>
              )
            })()}
          </CardContent>
        </Card>

        <DashboardAlertsAndTopUsers
          offlineNodes={offlineNodes}
          laggingNodes={laggingNodes}
          topUsers={topUsers}
          maxUserToday={maxUserToday}
        />
      </div>

      <DashboardNodeHealthSection
        nodes={nodes}
        nodeSparklineMap={nodeSparklineMap}
        audits={audits}
      />
    </div>
    )
  }

  return (
    <>
      {body}
      <CreateNodeDialog open={createOpen} onOpenChange={setCreateOpen} />
      <UpdateNoticeDialog open={updateOpen} onOpenChange={setUpdateOpen} status={sysUpdate} />
    </>
  )
}
