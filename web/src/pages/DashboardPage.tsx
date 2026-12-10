import { useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { useQueries } from '@tanstack/react-query'
import { ArrowUpCircle, CheckCircle2, Plus, Server } from 'lucide-react'
import { nodeKeys, nodesApi, useNodes } from '@/api/nodes'
import { useSystemUpdate } from '@/api/systemUpdate'
import { useAuditLogs } from '@/api/audit'
import { useForwards } from '@/api/forwards'
import { useStatsOverview, useStatsTraffic } from '@/api/stats'
import { calcPct, fmtBytes, fmtPct, fmtRate, fmtTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TwoLineCell } from '@/components/ui/table'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { Sparkline } from '@/components/charts/Sparkline'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { CreateNodeDialog } from '@/components/CreateNodeDialog'
import { UpdateNoticeDialog } from '@/components/UpdateNoticeDialog'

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

  const nodeMetricQueries = useQueries({
    queries: onlineNodes.map((n) => ({
      queryKey: nodeKeys.metrics(n.id, 15),
      queryFn: () => nodesApi.getNodeMetrics(n.id, 15),
      refetchInterval: 30_000,
    })),
  })

  const nodeSparklineMap = useMemo(() => {
    const map = new Map<number, number[]>()
    onlineNodes.forEach((n, idx) => {
      const pts = nodeMetricQueries[idx]?.data?.points ?? []
      if (pts.length) {
        map.set(
          n.id,
          pts.map((p) => p.net_rx_bps + p.net_tx_bps),
        )
      }
    })
    return map
  }, [onlineNodes, nodeMetricQueries])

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

  if (nodesQ.isLoading && !nodesQ.data) {
    return (
      <div className="flex flex-col gap-5">
        <div className="flex items-end justify-between">
          <div>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">正在加载节点与流量数据...</p>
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
  }

  if (nodesQ.isError) {
    return (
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
  }

  if (nodes.length === 0) {
    return (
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
        <CreateNodeDialog open={createOpen} onOpenChange={setCreateOpen} />
      </div>
    )
  }

  const attentionCount = offlineNodes.length + laggingNodes.length

  return (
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
                  className="inline-flex items-center gap-1 rounded-[5px] border border-info/40 bg-info/10 px-2 py-0.5 text-[11.5px] font-medium text-info transition-colors hover:bg-info/20 cursor-pointer"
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
                  className="inline-flex items-center gap-1 rounded-[5px] border border-warning-border bg-warning-soft px-2 py-0.5 text-[11.5px] font-medium text-warning no-underline hover:underline"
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
              const proxyPct = totalToday > 0 ? (proxyToday / totalToday) * 100 : 100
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
                    <div
                      className="bg-primary transition-all"
                      style={{ width: `${proxyPct.toFixed(1)}%` }}
                    />
                    <div
                      className="bg-chart-up transition-all"
                      style={{ width: `${fwdPct.toFixed(1)}%` }}
                    />
                  </div>
                  <div className="tabular-mono mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span>
                      代理入站 {fmtBytes(proxyToday)}（{fmtPct(proxyPct)}）
                    </span>
                    <span>
                      端口转发 {fmtBytes(fwdToday)}（{fmtPct(fwdPct)}）
                    </span>
                  </div>
                </div>
              )
            })()}
          </CardContent>
        </Card>

        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader>
              <CardTitle>待处理事项</CardTitle>
              <Badge variant={attentionCount > 0 ? 'warning' : 'success'}>
                {attentionCount > 0 ? `${attentionCount} 项` : '无异常'}
              </Badge>
            </CardHeader>
            <CardContent className="flex flex-col gap-2.5">
              {attentionCount === 0 ? (
                <div className="flex items-center gap-2.5 rounded-[6px] border border-success-border bg-success-soft px-3.5 py-3 text-[13px] text-success">
                  <CheckCircle2 className="size-4 shrink-0" />
                  <span>全部节点在线且配置版本已同步</span>
                </div>
              ) : (
                <>
                  {offlineNodes.map((n) => (
                    <div
                      key={`off-${n.id}`}
                      className="flex items-start justify-between gap-3 rounded-[6px] border border-destructive-border bg-destructive-soft px-3.5 py-2.5"
                    >
                      <div className="min-w-0">
                        <div className="text-[13px] font-semibold text-foreground">{n.name} 已离线</div>
                        <div className="mt-0.5 text-[12px] text-foreground-secondary">
                          最近心跳 {fmtTime(n.last_seen_at, 'relative')} · 配置{' '}
                          <span className="tabular-mono">r{n.applied_rev}</span>
                        </div>
                      </div>
                      <Link
                        to="/nodes/$nodeId"
                        params={{ nodeId: String(n.id) }}
                        className="inline-flex h-[26px] shrink-0 items-center rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                      >
                        排查
                      </Link>
                    </div>
                  ))}
                  {laggingNodes.map((n) => (
                    <div
                      key={`lag-${n.id}`}
                      className="flex items-start justify-between gap-3 rounded-[6px] border border-warning-border bg-warning-soft px-3.5 py-2.5"
                    >
                      <div className="min-w-0">
                        <div className="text-[13px] font-semibold text-foreground">{n.name} 配置未同步</div>
                        <div className="tabular-mono mt-0.5 text-[12px] text-foreground-secondary">
                          applied_rev {n.applied_rev} &lt; revision {n.revision}
                        </div>
                      </div>
                      <Link
                        to="/nodes/$nodeId"
                        params={{ nodeId: String(n.id) }}
                        className="inline-flex h-[26px] shrink-0 items-center rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                      >
                        查看
                      </Link>
                    </div>
                  ))}
                </>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>今日用量 Top 用户</CardTitle>
              <Link to="/traffic" className="text-[12px] text-primary-ink hover:underline">
                详细分析 →
              </Link>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {topUsers.length === 0 ? (
                <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">暂无用户流量记录</p>
              ) : (
                topUsers.map((u) => {
                  const total = u.today_up + u.today_down
                  const pct = (total / maxUserToday) * 100
                  return (
                    <Link
                      key={u.user_id}
                      to="/users/$userId"
                      params={{ userId: String(u.user_id) }}
                      className="block text-inherit no-underline hover:no-underline"
                    >
                      <div className="mb-1.5 flex items-center justify-between gap-2 text-[13px]">
                        <span className="truncate font-semibold text-foreground">{u.name}</span>
                        <span className="tabular-mono shrink-0 font-medium text-foreground">
                          {fmtBytes(total)}
                        </span>
                      </div>
                      <Progress value={pct} />
                    </Link>
                  )
                })
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Node Health + Recent Audit */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.7fr_1fr]">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>节点健康状况</CardTitle>
              <CardDescription>实时 CPU、内存、吞吐速率与配置版本</CardDescription>
            </div>
            <Link to="/nodes" className="text-[12px] text-primary-ink hover:underline">
              全部节点 →
            </Link>
          </CardHeader>

          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[19%]">节点</TableHead>
                  <TableHead className="w-[12%] whitespace-nowrap">状态</TableHead>
                  <TableHead className="w-[17%] whitespace-nowrap">CPU</TableHead>
                  <TableHead className="w-[9%] whitespace-nowrap text-right">内存</TableHead>
                  <TableHead className="w-[23%]">↑ / ↓ 速率</TableHead>
                  <TableHead className="w-[9%] whitespace-nowrap text-right">连接</TableHead>
                  <TableHead className="w-[11%] whitespace-nowrap">配置</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {nodes.map((n) => {
                  const st = n.status
                  const memPct = st ? calcPct(st.mem_used, st.mem_total) : null
                  const revOk = n.applied_rev === n.revision
                  return (
                    <TableRow
                      key={n.id}
                      className="cursor-pointer"
                      onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
                    >
                      <TableCell>
                        <TwoLineCell
                          primary={n.name}
                          primaryClassName="font-semibold text-foreground"
                          secondary={n.address}
                          secondaryClassName="tabular-mono"
                        />
                      </TableCell>
                      <TableCell>
                        {n.online ? (
                          <Badge variant="success">
                            <StatusDot variant="success" />
                            在线
                          </Badge>
                        ) : (
                          <Badge variant="destructive">
                            <StatusDot variant="destructive" />
                            离线
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="tabular-mono">
                        {n.online && st ? (
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span className="shrink-0 text-[12px]">{fmtPct(st.cpu_pct)}</span>
                            <Progress value={st.cpu_pct} warn={st.cpu_pct > 60} className="min-w-0 flex-1 max-w-[52px]" />
                          </div>
                        ) : (
                          '—'
                        )}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                        {n.online && memPct !== null ? fmtPct(memPct) : '—'}
                      </TableCell>
                      <TableCell className="tabular-mono">
                        {n.online && st ? (
                          <div className="flex min-w-0 items-center gap-2">
                            <span className="hidden shrink-0 xl:inline-flex">
                              <Sparkline
                                values={nodeSparklineMap.get(n.id) ?? []}
                                online={n.online}
                                width={40}
                                height={18}
                                ariaLabel={`${n.name} 近 15 分钟速率趋势`}
                              />
                            </span>
                            <TwoLineCell
                              className="min-w-0 flex-1"
                              primary={`↑ ${fmtRate(st.net_rx_bps)}`}
                              primaryClassName="tabular-mono text-[11.5px] text-chart-up"
                              secondary={`↓ ${fmtRate(st.net_tx_bps)}`}
                              secondaryClassName="tabular-mono text-[11.5px] text-chart-down"
                            />
                          </div>
                        ) : (
                          '—'
                        )}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                        {n.online && st ? st.proxy_conns : '—'}
                      </TableCell>
                      <TableCell className="tabular-mono">
                        {revOk ? (
                          <Badge variant="success" className="max-w-full truncate">
                            r{n.applied_rev}
                          </Badge>
                        ) : (
                          <Badge variant="warning" className="max-w-full truncate">
                            r{n.applied_rev}→r{n.revision}
                          </Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {nodes.map((n) => (
              <div
                key={n.id}
                onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
                className="flex flex-col gap-2 rounded-[10px] border border-border bg-card p-3 cursor-pointer"
              >
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-[13px]">{n.name}</strong>
                  {n.online ? <Badge variant="success">在线</Badge> : <Badge variant="destructive">离线</Badge>}
                </div>
                <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                  <span>
                    CPU {n.online && n.status ? fmtPct(n.status.cpu_pct) : '—'} · 连接{' '}
                    {n.online && n.status ? n.status.proxy_conns : 0}
                  </span>
                  <span>
                    r{n.applied_rev}/r{n.revision}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>最近操作审计</CardTitle>
            <Link to="/logs" className="text-[12px] text-primary-ink hover:underline">
              查看全部 →
            </Link>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {audits.length === 0 ? (
              <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">暂无审计记录</p>
            ) : (
              audits.map((a) => (
                <div
                  key={a.id}
                  className="flex gap-2.5 border-b border-border pb-2.5 last:border-0 last:pb-0"
                >
                  <span className="tabular-mono shrink-0 text-[11px] text-muted-foreground">
                    {fmtTime(a.created_at, 'hm')}
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5 text-[13px]">
                      <Badge className="text-[11px]">{a.action}</Badge>
                      <strong className="truncate text-foreground">{a.target || a.actor}</strong>
                    </div>
                    <div className="mt-0.5 text-[12px] text-muted-foreground">
                      {a.actor} · {a.ip || '—'}
                    </div>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      <CreateNodeDialog open={createOpen} onOpenChange={setCreateOpen} />
      <UpdateNoticeDialog open={updateOpen} onOpenChange={setUpdateOpen} status={sysUpdate} />
    </div>
  )
}
