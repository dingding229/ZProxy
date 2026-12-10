import { Fragment, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Info,
  Search,
} from 'lucide-react'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useAllInbounds } from '@/api/inbounds'
import { getInboundDisplayName } from '@/lib/protocols'
import {
  useTrafficForwards,
  useTrafficIPs,
  useTrafficInbounds,
  useTrafficPeaks,
  useTrafficServers,
  useTrafficUnattributed,
  useTrafficUsers,
  type DailyUpDown,
  type TrafficIPGeo,
  type TrafficQueryParams,
} from '@/api/traffic'
import { fmtBytes, fmtRate, fmtTime } from '@/lib/format'
import { formatGeoLocation } from '@/lib/ipgeo'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs } from '@/components/ui/tabs'
import { Tooltip } from '@/components/ui/tooltip'
import { BarChart } from '@/components/charts/BarChart'
import { StackedSeriesChart, type StackedSeriesItem } from '@/components/charts/StackedSeriesChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import type { SeriesPoint } from '@/components/charts/AreaChart'
import { DateRangePicker, type DateRangeValue } from '@/components/common/DateRangePicker'
import { dateRangeToQueryParams, defaultDateRange, fmtDateYMD } from '@/components/common/dateRange'
import { QuotaProgressBar } from '@/components/common/QuotaProgressBar'
import { DonutChart } from '@/components/traffic/DonutChart'
import { AccessStatsPanel } from '@/components/access/AccessStatsPanel'

type TrafficTabKey =
  | 'servers'
  | 'users'
  | 'inbounds'
  | 'ips'
  | 'peaks'
  | 'forwards'
  | 'unattributed'
  | 'access_stats'

function fmtGeo(geo?: TrafficIPGeo): string {
  if (!geo) return '—'
  if (geo.private) return '内网 / 私有地址'
  const loc = formatGeoLocation({
    country: geo.country ?? '',
    region: geo.region ?? '',
    city: geo.city ?? '',
    isp: geo.isp ?? '',
    asn: 0,
    as_org: geo.as_org ?? '',
    private: false,
  })
  const isp = geo.isp || geo.as_org || ''
  return [loc, isp].filter(Boolean).join(' · ') || '—'
}

function buildDailyBar(daily: DailyUpDown[]): { data: SeriesPoint[]; unit: string } {
  if (!daily.length) return { data: [], unit: 'MiB' }
  const maxVal = Math.max(...daily.map((d) => d.up + d.down), 1)
  const { divisor, unit } = chooseByteUnit(maxVal)
  return {
    unit,
    data: daily.map((d) => ({
      label: fmtTime(d.day, 'md'),
      up: d.up / divisor,
      down: d.down / divisor,
    })),
  }
}

export function TrafficPage() {
  const [tab, setTab] = useState<TrafficTabKey>('servers')
  const [dateRange, setDateRange] = useState<DateRangeValue>(() => defaultDateRange('this_month'))
  const [filterNode, setFilterNode] = useState('0')
  const [filterUser, setFilterUser] = useState('0')
  const [ipSearch, setIpSearch] = useState('')
  const [ipPage, setIpPage] = useState(0)
  const [expandedUserId, setExpandedUserId] = useState<number | null>(null)
  const [expandedInboundId, setExpandedInboundId] = useState<number | null>(null)

  const nodesQ = useNodes()
  const usersQ = useUsers()
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])

  const nodeMap = useMemo(() => {
    const m = new Map<number, (typeof nodes)[number]>()
    for (const n of nodes) m.set(n.id, n)
    return m
  }, [nodes])

  const baseParams: TrafficQueryParams = useMemo(() => {
    const r = dateRangeToQueryParams(dateRange)
    const nid = Number(filterNode) || 0
    const uid = Number(filterUser) || 0
    return {
      ...r,
      ...(nid > 0 ? { node_id: nid } : {}),
      ...(uid > 0 ? { user_id: uid } : {}),
    }
  }, [dateRange, filterNode, filterUser])

  const ipParams: TrafficQueryParams = useMemo(
    () => ({
      ...baseParams,
      ip: ipSearch.trim() || undefined,
      limit: 50,
      offset: ipPage * 50,
    }),
    [baseParams, ipSearch, ipPage],
  )

  const serversQ = useTrafficServers(baseParams, tab === 'servers')
  const usersDetailQ = useTrafficUsers(baseParams, tab === 'users')
  const inboundsDetailQ = useTrafficInbounds(baseParams, tab === 'inbounds')
  const ipsQ = useTrafficIPs(ipParams, tab === 'ips')
  const peaksQ = useTrafficPeaks(baseParams, tab === 'peaks')
  const forwardsQ = useTrafficForwards(baseParams, tab === 'forwards')
  const unattrQ = useTrafficUnattributed(baseParams, tab === 'unattributed')
  const allInboundsQ = useAllInbounds(
    {},
    { enabled: tab === 'inbounds' || tab === 'users' || tab === 'peaks' },
  )
  const inboundNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const ib of allInboundsQ.data?.inbounds ?? []) {
      m.set(ib.id, getInboundDisplayName(ib))
    }
    return m
  }, [allInboundsQ.data?.inbounds])

  const nodeOptions = useMemo(
    () => [
      { value: '0', label: '全部节点' },
      ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
    ],
    [nodes],
  )

  const userOptions = useMemo(
    () => [
      { value: '0', label: '全部用户' },
      ...users.map((u) => ({ value: String(u.id), label: u.name })),
    ],
    [users],
  )

  // Server tab stacked chart data
  const serverStacked = useMemo(() => {
    const daily = serversQ.data?.daily ?? []
    if (!daily.length) return { labels: [] as string[], series: [] as StackedSeriesItem[], unit: 'MiB' }
    const maxV = Math.max(...daily.map((d) => d.proxy_total + d.forward_total + d.other), 1)
    const { divisor, unit } = chooseByteUnit(maxV)
    return {
      unit,
      labels: daily.map((d) => fmtTime(d.day, 'md')),
      series: [
        {
          key: 'proxy',
          label: '代理流量',
          color: '#0D7A6E',
          values: daily.map((d) => d.proxy_total / divisor),
        },
        {
          key: 'forward',
          label: '转发流量',
          color: '#2563EB',
          values: daily.map((d) => d.forward_total / divisor),
        },
        {
          key: 'other',
          label: '其他（未归属）',
          color: '#94A3B8',
          values: daily.map((d) => d.other / divisor),
        },
      ],
    }
  }, [serversQ.data?.daily])

  const usersBar = useMemo(
    () => buildDailyBar(usersDetailQ.data?.daily ?? []),
    [usersDetailQ.data?.daily],
  )
  const inboundsBar = useMemo(
    () => buildDailyBar(inboundsDetailQ.data?.daily ?? []),
    [inboundsDetailQ.data?.daily],
  )
  const forwardsBar = useMemo(
    () => buildDailyBar(forwardsQ.data?.daily ?? []),
    [forwardsQ.data?.daily],
  )

  const unattrStacked = useMemo(() => {
    const daily = unattrQ.data?.daily ?? []
    if (!daily.length) return { labels: [] as string[], series: [] as StackedSeriesItem[], unit: 'MiB' }
    const maxV = Math.max(...daily.map((d) => d.nic_total), 1)
    const { divisor, unit } = chooseByteUnit(maxV)
    return {
      unit,
      labels: daily.map((d) => fmtTime(d.day, 'md')),
      series: [
        {
          key: 'attributed',
          label: '已归属（代理+转发）',
          color: '#0D7A6E',
          values: daily.map((d) => d.attributed / divisor),
        },
        {
          key: 'other',
          label: '未归属（其他）',
          color: '#D97706',
          values: daily.map((d) => d.other / divisor),
        },
      ],
    }
  }, [unattrQ.data?.daily])

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">流量明细</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          按服务器、用户、入站、连接 IP、网速峰值、转发与未归属维度分析流量构成与趋势
        </p>
      </div>

      {/* Filter Bar */}
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
          <DateRangePicker
            value={dateRange}
            onChange={(next) => {
              setDateRange(next)
              setIpPage(0)
            }}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={filterNode}
              onChange={(v) => {
                setFilterNode(v)
                setIpPage(0)
              }}
              options={nodeOptions}
              className="min-w-[140px]"
              ariaLabel="按节点筛选"
            />
            <Select
              value={filterUser}
              onChange={(v) => {
                setFilterUser(v)
                setIpPage(0)
              }}
              options={userOptions}
              className="min-w-[140px]"
              ariaLabel="按用户筛选"
            />
          </div>
        </CardContent>
      </Card>

      {/* 7 Dimension Tabs */}
      <Tabs
        value={tab}
        onChange={setTab}
        items={[
          { value: 'servers', label: '按服务器' },
          { value: 'users', label: '按用户' },
          { value: 'inbounds', label: '按入站' },
          { value: 'ips', label: '连接 IP' },
          { value: 'peaks', label: '网速峰值' },
          { value: 'forwards', label: '转发' },
          { value: 'unattributed', label: '未归属' },
          { value: 'access_stats', label: '访问统计' },
        ]}
      />

      {/* 1. Servers Tab */}
      {tab === 'servers' && (
        serversQ.isLoading && !serversQ.data ? (
          <Skeleton className="h-72 w-full" />
        ) : serversQ.isError ? (
          <ErrorState
            title="加载服务器流量失败"
            message={serversQ.error instanceof Error ? serversQ.error.message : '请稍后重试'}
            onRetry={() => void serversQ.refetch()}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <div className="grid grid-cols-2 gap-2.5 md:gap-4 lg:grid-cols-4">
              <KpiCard
                label="网卡总量"
                value={fmtBytes(serversQ.data?.summary.nic_total ?? 0)}
                meta={`RX ${fmtBytes(serversQ.data?.summary.nic_rx ?? 0)} · TX ${fmtBytes(serversQ.data?.summary.nic_tx ?? 0)}`}
              />
              <KpiCard
                label="代理流量"
                value={fmtBytes(serversQ.data?.summary.proxy_total ?? 0)}
                meta={`↑ ${fmtBytes(serversQ.data?.summary.proxy_up ?? 0)} · ↓ ${fmtBytes(serversQ.data?.summary.proxy_down ?? 0)}`}
              />
              <KpiCard
                label="转发流量"
                value={fmtBytes(serversQ.data?.summary.forward_total ?? 0)}
                meta={`出站 ${fmtBytes(serversQ.data?.summary.outbound_total ?? 0)}`}
              />
              <KpiCard
                label="其他（未归属）"
                value={fmtBytes(serversQ.data?.summary.other ?? 0)}
                meta="网卡总量减去已归属业务流量"
              />
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.6fr_1fr]">
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>每日流量堆叠趋势</CardTitle>
                    <CardDescription>代理流量 + 转发流量 + 其他（未归属）</CardDescription>
                  </div>
                </CardHeader>
                <CardContent>
                  <StackedSeriesChart
                    labels={serverStacked.labels}
                    series={serverStacked.series}
                    unit={serverStacked.unit}
                    emptyText="所选区间暂无每日服务器流量"
                  />
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>流量构成环图</CardTitle>
                    <CardDescription>所选区间内各类型流量占比</CardDescription>
                  </div>
                </CardHeader>
                <CardContent>
                  <DonutChart
                    totalLabel="网卡总计"
                    slices={[
                      {
                        key: 'proxy',
                        label: '代理流量',
                        value: serversQ.data?.summary.proxy_total ?? 0,
                        color: '#0D7A6E',
                      },
                      {
                        key: 'forward',
                        label: '转发流量',
                        value: serversQ.data?.summary.forward_total ?? 0,
                        color: '#2563EB',
                      },
                      {
                        key: 'other',
                        label: '其他（未归属）',
                        value: serversQ.data?.summary.other ?? 0,
                        color: '#94A3B8',
                      },
                    ]}
                  />
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <CardTitle>各服务器明细</CardTitle>
              </CardHeader>
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[18%]">节点</TableHead>
                      <TableHead className="w-[12%] whitespace-nowrap">网卡总量</TableHead>
                      <TableHead className="w-[12%] whitespace-nowrap">代理流量</TableHead>
                      <TableHead className="w-[12%] whitespace-nowrap">转发流量</TableHead>
                      <TableHead className="w-[12%] whitespace-nowrap">出站流量</TableHead>
                      <TableHead className="w-[10%] whitespace-nowrap">其他</TableHead>
                      <TableHead className="w-[24%]">本周期额度</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(serversQ.data?.servers ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={7} className="py-8 text-center text-muted-foreground">
                          所选区间暂无服务器流量记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      (serversQ.data?.servers ?? []).map((srv) => {
                        const node = nodeMap.get(srv.node_id)
                        return (
                          <TableRow key={srv.node_id}>
                            <TableCell className="font-semibold">
                              <Link
                                to="/nodes/$nodeId"
                                params={{ nodeId: String(srv.node_id) }}
                                className="block truncate text-foreground hover:text-primary-ink hover:underline"
                                title={srv.node_name}
                              >
                                {srv.node_name}
                              </Link>
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap">
                              {fmtBytes(srv.nic_total)}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap">
                              {fmtBytes(srv.proxy_total)}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap">
                              {fmtBytes(srv.forward_total)}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap">
                              {fmtBytes(srv.outbound_total)}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap text-muted-foreground">
                              {fmtBytes(srv.other)}
                            </TableCell>
                            <TableCell>
                              <QuotaProgressBar
                                compact
                                usedBytes={node?.quota?.used_bytes ?? 0}
                                quotaBytes={node?.quota?.quota_bytes ?? node?.quota_bytes ?? 0}
                                exceeded={node?.quota?.exceeded ?? Boolean(node?.quota_exceeded)}
                                willExceedBeforeReset={node?.quota?.will_exceed_before_reset}
                              />
                            </TableCell>
                          </TableRow>
                        )
                      })
                    )}
                  </TableBody>
                </Table>
              </div>
              <div className="flex flex-col gap-2.5 p-3 md:hidden">
                {(serversQ.data?.servers ?? []).length === 0 ? (
                  <p className="m-0 py-6 text-center text-[13px] text-muted-foreground">
                    所选区间暂无服务器流量记录
                  </p>
                ) : (
                  (serversQ.data?.servers ?? []).map((srv) => {
                    const node = nodeMap.get(srv.node_id)
                    return (
                      <div key={srv.node_id} className="rounded-[8px] border border-border bg-muted/40 p-3 text-[12px]">
                        <div className="flex items-center justify-between gap-2">
                          <Link
                            to="/nodes/$nodeId"
                            params={{ nodeId: String(srv.node_id) }}
                            className="min-w-0 truncate font-semibold text-foreground hover:text-primary-ink"
                          >
                            {srv.node_name}
                          </Link>
                          <span className="tabular-mono shrink-0 font-semibold">{fmtBytes(srv.nic_total)}</span>
                        </div>
                        <div className="tabular-mono mt-1.5 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                          <span>代理 {fmtBytes(srv.proxy_total)}</span>
                          <span>转发 {fmtBytes(srv.forward_total)}</span>
                          <span>出站 {fmtBytes(srv.outbound_total)}</span>
                        </div>
                        <div className="mt-2">
                          <QuotaProgressBar
                            compact
                            usedBytes={node?.quota?.used_bytes ?? 0}
                            quotaBytes={node?.quota?.quota_bytes ?? node?.quota_bytes ?? 0}
                            exceeded={node?.quota?.exceeded ?? Boolean(node?.quota_exceeded)}
                            willExceedBeforeReset={node?.quota?.will_exceed_before_reset}
                          />
                        </div>
                      </div>
                    )
                  })
                )}
              </div>
            </Card>
          </div>
        )
      )}

      {/* 2. Users Tab */}
      {tab === 'users' && (
        usersDetailQ.isLoading && !usersDetailQ.data ? (
          <Skeleton className="h-72 w-full" />
        ) : usersDetailQ.isError ? (
          <ErrorState
            title="加载用户流量失败"
            message={usersDetailQ.error instanceof Error ? usersDetailQ.error.message : '请稍后重试'}
            onRetry={() => void usersDetailQ.refetch()}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <CardTitle>每日用户流量趋势</CardTitle>
              </CardHeader>
              <CardContent>
                <BarChart data={usersBar.data} unit={usersBar.unit} emptyText="所选区间暂无用户流量" />
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>按用户汇总（点击展开入站拆分）</CardTitle>
              </CardHeader>
              <div className="w-full">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[34px] pr-0" />
                      <TableHead>用户</TableHead>
                      <TableHead>上行</TableHead>
                      <TableHead>下行</TableHead>
                      <TableHead>总计</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(usersDetailQ.data?.users ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                          所选区间暂无用户流量记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      (usersDetailQ.data?.users ?? []).map((u) => {
                        const expanded = expandedUserId === u.user_id
                        return (
                          <Fragment key={u.user_id}>
                            <TableRow
                              className="cursor-pointer"
                              onClick={() => setExpandedUserId(expanded ? null : u.user_id)}
                            >
                              <TableCell className="pr-0">
                                {expanded ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                              </TableCell>
                              <TableCell className="font-semibold">
                                <Link
                                  to="/users/$userId"
                                  params={{ userId: String(u.user_id) }}
                                  onClick={(e) => e.stopPropagation()}
                                  className="text-foreground hover:text-primary-ink hover:underline"
                                >
                                  {u.user_name}
                                </Link>
                              </TableCell>
                              <TableCell className="tabular-mono">↑ {fmtBytes(u.up)}</TableCell>
                              <TableCell className="tabular-mono">↓ {fmtBytes(u.down)}</TableCell>
                              <TableCell className="tabular-mono font-semibold">{fmtBytes(u.total)}</TableCell>
                            </TableRow>
                            {expanded && (
                              <TableRow className="bg-muted/25 hover:bg-muted/25">
                                <TableCell colSpan={5} className="p-3.5">
                                  {(u.inbounds ?? []).length === 0 ? (
                                    <span className="text-[12px] text-muted-foreground">无入站明细</span>
                                  ) : (
                                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                                      {(u.inbounds ?? []).map((ib) => (
                                        <div
                                          key={ib.inbound_id}
                                          className="flex items-center justify-between gap-2 rounded-[7px] border border-border bg-card px-3 py-2 text-[12px]"
                                        >
                                          <div className="flex min-w-0 flex-col">
                                            <span
                                              className="truncate font-semibold"
                                              title={`${inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}（${ib.inbound_tag}）`}
                                            >
                                              {inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}
                                            </span>
                                            <span className="text-[11px] text-muted-foreground">
                                              {ib.node_name} · {ib.protocol}
                                            </span>
                                          </div>
                                          <span className="tabular-mono font-semibold">{fmtBytes(ib.total)}</span>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </TableCell>
                              </TableRow>
                            )}
                          </Fragment>
                        )
                      })
                    )}
                  </TableBody>
                </Table>
              </div>
            </Card>
          </div>
        )
      )}

      {/* 3. Inbounds Tab */}
      {tab === 'inbounds' && (
        inboundsDetailQ.isLoading && !inboundsDetailQ.data ? (
          <Skeleton className="h-72 w-full" />
        ) : inboundsDetailQ.isError ? (
          <ErrorState
            title="加载入站流量失败"
            message={inboundsDetailQ.error instanceof Error ? inboundsDetailQ.error.message : '请稍后重试'}
            onRetry={() => void inboundsDetailQ.refetch()}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <CardTitle>每日入站流量趋势</CardTitle>
              </CardHeader>
              <CardContent>
                <BarChart data={inboundsBar.data} unit={inboundsBar.unit} emptyText="所选区间暂无入站流量" />
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>按入站汇总（点击展开用户排行）</CardTitle>
              </CardHeader>
              <div className="w-full">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[34px] pr-0" />
                      <TableHead>入站</TableHead>
                      <TableHead>协议</TableHead>
                      <TableHead>所属节点</TableHead>
                      <TableHead>上行</TableHead>
                      <TableHead>下行</TableHead>
                      <TableHead>总计</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(inboundsDetailQ.data?.inbounds ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={7} className="py-8 text-center text-muted-foreground">
                          所选区间暂无入站流量记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      (inboundsDetailQ.data?.inbounds ?? []).map((ib) => {
                        const expanded = expandedInboundId === ib.inbound_id
                        return (
                          <Fragment key={ib.inbound_id}>
                            <TableRow
                              className="cursor-pointer"
                              onClick={() => setExpandedInboundId(expanded ? null : ib.inbound_id)}
                            >
                              <TableCell className="pr-0">
                                {expanded ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                              </TableCell>
                              <TableCell>
                                <div
                                  className="font-semibold"
                                  title={`${inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}（${ib.inbound_tag}）`}
                                >
                                  {inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}
                                  {ib.port > 0 ? (
                                    <span className="tabular-mono ml-1 text-[12px] font-normal text-muted-foreground">
                                      :{ib.port}
                                    </span>
                                  ) : null}
                                </div>
                                {inboundNameMap.get(ib.inbound_id) &&
                                  inboundNameMap.get(ib.inbound_id) !== ib.inbound_tag && (
                                    <div className="tabular-mono text-[11px] text-muted-foreground">
                                      {ib.inbound_tag}
                                    </div>
                                  )}
                              </TableCell>
                              <TableCell>
                                <div className="flex items-center gap-1.5">
                                  <ProtocolBadge protocol={ib.protocol} />
                                  {ib.protocol.startsWith('snell') && (
                                    <Tooltip content="Snell 限速由 nftables 实现，存在轻微误差；网速峰值为上报周期粒度">
                                      <Info className="size-3.5 text-muted-foreground" />
                                    </Tooltip>
                                  )}
                                </div>
                              </TableCell>
                              <TableCell>{ib.node_name}</TableCell>
                              <TableCell className="tabular-mono">↑ {fmtBytes(ib.up)}</TableCell>
                              <TableCell className="tabular-mono">↓ {fmtBytes(ib.down)}</TableCell>
                              <TableCell className="tabular-mono font-semibold">{fmtBytes(ib.total)}</TableCell>
                            </TableRow>
                            {expanded && (
                              <TableRow className="bg-muted/25 hover:bg-muted/25">
                                <TableCell colSpan={7} className="p-3.5">
                                  {(ib.top_users ?? []).length === 0 ? (
                                    <span className="text-[12px] text-muted-foreground">暂无用户排行</span>
                                  ) : (
                                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                                      {(ib.top_users ?? []).map((u) => (
                                        <div
                                          key={u.user_id}
                                          className="flex items-center justify-between gap-2 rounded-[7px] border border-border bg-card px-3 py-2 text-[12px]"
                                        >
                                          <span className="font-medium">{u.user_name}</span>
                                          <span className="tabular-mono font-semibold">{fmtBytes(u.total)}</span>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </TableCell>
                              </TableRow>
                            )}
                          </Fragment>
                        )
                      })
                    )}
                  </TableBody>
                </Table>
              </div>
            </Card>
          </div>
        )
      )}

      {/* 4. Connection IPs Tab */}
      {tab === 'ips' && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>连接来源 IP（用户 × IP × 天）</CardTitle>
              <CardDescription>记录各用户每日活跃来源 IP、归属地与连接数峰值</CardDescription>
            </div>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
              <Input
                value={ipSearch}
                onChange={(e) => {
                  setIpSearch(e.target.value)
                  setIpPage(0)
                }}
                placeholder="按 IP 前缀过滤…"
                className="tabular-mono h-8 w-[190px] pl-8 text-[12px]"
              />
            </div>
          </CardHeader>
          {ipsQ.isLoading && !ipsQ.data ? (
            <CardContent>
              <Skeleton className="h-52 w-full" />
            </CardContent>
          ) : ipsQ.isError ? (
            <CardContent>
              <ErrorState
                title="加载连接 IP 记录失败"
                message={ipsQ.error instanceof Error ? ipsQ.error.message : '请稍后重试'}
                onRetry={() => void ipsQ.refetch()}
              />
            </CardContent>
          ) : (
            <>
              <div className="w-full">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>日期</TableHead>
                      <TableHead>用户</TableHead>
                      <TableHead>来源 IP</TableHead>
                      <TableHead>归属地 / 运营商</TableHead>
                      <TableHead>首次 / 最后出现</TableHead>
                      <TableHead className="text-right">连接峰值</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(ipsQ.data?.items ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                          所选区间暂无连接 IP 记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      (ipsQ.data?.items ?? []).map((item, idx) => (
                        <TableRow key={`${item.user_id}-${item.day}-${item.ip}-${idx}`}>
                          <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                            {fmtDateYMD(item.day)}
                          </TableCell>
                          <TableCell className="font-semibold">{item.user_name}</TableCell>
                          <TableCell className="tabular-mono">{item.ip}</TableCell>
                          <TableCell className="text-[12px] text-muted-foreground">
                            {fmtGeo(item.geo)}
                          </TableCell>
                          <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                            {fmtTime(item.first_seen, 'hm')} ~ {fmtTime(item.last_seen, 'hm')}
                          </TableCell>
                          <TableCell className="tabular-mono text-right">{item.max_conns}</TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
              {(ipsQ.data?.total ?? 0) > 50 && (
                <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-[12px] text-muted-foreground">
                  <span>共 {ipsQ.data?.total ?? 0} 条记录</span>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={ipPage === 0}
                      onClick={() => setIpPage((p) => Math.max(0, p - 1))}
                    >
                      上一页
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={(ipPage + 1) * 50 >= (ipsQ.data?.total ?? 0)}
                      onClick={() => setIpPage((p) => p + 1)}
                    >
                      下一页
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </Card>
      )}

      {/* 5. Speed Peaks Tab */}
      {tab === 'peaks' && (
        peaksQ.isLoading && !peaksQ.data ? (
          <Skeleton className="h-72 w-full" />
        ) : peaksQ.isError ? (
          <ErrorState
            title="加载网速峰值失败"
            message={peaksQ.error instanceof Error ? peaksQ.error.message : '请稍后重试'}
            onRetry={() => void peaksQ.refetch()}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <span>用户 × 入站小时峰值速率</span>
                    <Tooltip content="网速峰值为上报周期粒度（非瞬时精确值）；Snell 限速由 nftables 实现，可能存在轻微误差">
                      <Info className="size-4 text-muted-foreground" />
                    </Tooltip>
                  </CardTitle>
                  <CardDescription>
                    统计区间内各用户在入站上的最高上行/下行速率（上报周期粒度）
                  </CardDescription>
                </div>
              </CardHeader>
              <div className="w-full">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>用户</TableHead>
                      <TableHead>入站 / 节点</TableHead>
                      <TableHead>峰值上行</TableHead>
                      <TableHead>峰值下行</TableHead>
                      <TableHead>峰值时刻</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(peaksQ.data?.user_inbounds ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                          所选区间暂无用户入站峰值记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      (peaksQ.data?.user_inbounds ?? []).map((p) => (
                        <TableRow key={`${p.user_id}-${p.inbound_id}`}>
                          <TableCell className="font-semibold">{p.user_name}</TableCell>
                          <TableCell>
                            <span
                              className="font-medium"
                              title={`${inboundNameMap.get(p.inbound_id) || p.inbound_tag}（${p.inbound_tag}）`}
                            >
                              {inboundNameMap.get(p.inbound_id) || p.inbound_tag}
                            </span>{' '}
                            <span className="text-muted-foreground">({p.node_name})</span>
                          </TableCell>
                          <TableCell className="tabular-mono">↑ {fmtRate(p.peak_up)}</TableCell>
                          <TableCell className="tabular-mono font-semibold">↓ {fmtRate(p.peak_down)}</TableCell>
                          <TableCell className="tabular-mono text-[12px] text-muted-foreground">
                            {fmtTime(p.peak_down_at || p.peak_up_at, 'full')}
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>节点网卡小时峰值速率</CardTitle>
              </CardHeader>
              <div className="w-full">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>节点</TableHead>
                      <TableHead>网卡峰值 RX</TableHead>
                      <TableHead>网卡峰值 TX</TableHead>
                      <TableHead>峰值时刻</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(peaksQ.data?.nodes ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="py-8 text-center text-muted-foreground">
                          所选区间暂无节点网卡峰值记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      (peaksQ.data?.nodes ?? []).map((n) => (
                        <TableRow key={n.node_id}>
                          <TableCell className="font-semibold">{n.node_name}</TableCell>
                          <TableCell className="tabular-mono">↓ {fmtRate(n.peak_rx)}</TableCell>
                          <TableCell className="tabular-mono font-semibold">↑ {fmtRate(n.peak_tx)}</TableCell>
                          <TableCell className="tabular-mono text-[12px] text-muted-foreground">
                            {fmtTime(n.peak_tx_at || n.peak_rx_at, 'full')}
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            </Card>
          </div>
        )
      )}

      {/* 6. Forwards Tab */}
      {tab === 'forwards' && (
        forwardsQ.isLoading && !forwardsQ.data ? (
          <Skeleton className="h-72 w-full" />
        ) : forwardsQ.isError ? (
          <ErrorState
            title="加载转发流量失败"
            message={forwardsQ.error instanceof Error ? forwardsQ.error.message : '请稍后重试'}
            onRetry={() => void forwardsQ.refetch()}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <CardTitle>每日转发流量趋势</CardTitle>
              </CardHeader>
              <CardContent>
                <BarChart data={forwardsBar.data} unit={forwardsBar.unit} emptyText="所选区间暂无转发流量" />
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>转发规则明细</CardTitle>
              </CardHeader>
              <div className="w-full">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>转发名称</TableHead>
                      <TableHead>节点 / 监听</TableHead>
                      <TableHead>上行</TableHead>
                      <TableHead>下行</TableHead>
                      <TableHead>总计</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(forwardsQ.data?.forwards ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                          所选区间暂无转发流量记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      (forwardsQ.data?.forwards ?? []).map((f) => (
                        <TableRow key={f.forward_id}>
                          <TableCell className="font-semibold">{f.name}</TableCell>
                          <TableCell className="tabular-mono text-[12px] text-muted-foreground">
                            {f.node_name} · {f.listen}:{f.port} ({f.network.toUpperCase()})
                          </TableCell>
                          <TableCell className="tabular-mono">↑ {fmtBytes(f.up)}</TableCell>
                          <TableCell className="tabular-mono">↓ {fmtBytes(f.down)}</TableCell>
                          <TableCell className="tabular-mono font-semibold">{fmtBytes(f.total)}</TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            </Card>
          </div>
        )
      )}

      {/* 7. Unattributed Tab */}
      {tab === 'unattributed' && (
        unattrQ.isLoading && !unattrQ.data ? (
          <Skeleton className="h-72 w-full" />
        ) : unattrQ.isError ? (
          <ErrorState
            title="加载未归属流量失败"
            message={unattrQ.error instanceof Error ? unattrQ.error.message : '请稍后重试'}
            onRetry={() => void unattrQ.refetch()}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>未归属流量每日趋势</CardTitle>
                  <CardDescription>
                    未归属（其他）= max(0, 网卡总量 − 已归属代理与转发流量)，通常来自系统更新、SSH、面板心跳或非代理服务
                  </CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <StackedSeriesChart
                  labels={unattrStacked.labels}
                  series={unattrStacked.series}
                  unit={unattrStacked.unit}
                  emptyText="所选区间暂无未归属流量数据"
                />
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>各节点未归属流量汇总</CardTitle>
              </CardHeader>
              {(unattrQ.data?.nodes ?? []).length === 0 ? (
                <CardContent className="p-0">
                  <EmptyState
                    icon={<Activity />}
                    title="所选区间暂无数据"
                    description="节点连入并上报网卡与代理流量后将自动计算未归属流量。"
                  />
                </CardContent>
              ) : (
                <div className="w-full">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>节点</TableHead>
                        <TableHead>网卡总量</TableHead>
                        <TableHead>已归属流量</TableHead>
                        <TableHead>未归属（其他）</TableHead>
                        <TableHead>未归属占比</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {(unattrQ.data?.nodes ?? []).map((n) => {
                        const ratio = n.nic_total > 0 ? (n.other / n.nic_total) * 100 : 0
                        return (
                          <TableRow key={n.node_id}>
                            <TableCell className="font-semibold">{n.node_name}</TableCell>
                            <TableCell className="tabular-mono">{fmtBytes(n.nic_total)}</TableCell>
                            <TableCell className="tabular-mono">{fmtBytes(n.attributed)}</TableCell>
                            <TableCell className="tabular-mono font-semibold text-warning">
                              {fmtBytes(n.other)}
                            </TableCell>
                            <TableCell className="tabular-mono">
                              <Badge variant={ratio >= 30 ? 'warning' : 'default'}>
                                {ratio.toFixed(1)}%
                              </Badge>
                            </TableCell>
                          </TableRow>
                        )
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </Card>
          </div>
        )
      )}

      {/* 8. Access Stats Tab (ALS1) */}
      {tab === 'access_stats' && (
        <AccessStatsPanel
          params={{
            user_id: baseParams.user_id,
            node_id: baseParams.node_id,
            from: baseParams.from,
            to: baseParams.to,
          }}
          showRefresh
        />
      )}
    </div>
  )
}
