import { useMemo, useState } from 'react'
import { Activity, Info, Search } from 'lucide-react'
import {
  useTrafficForwards,
  useTrafficIPs,
  useTrafficPeaks,
  useTrafficUnattributed,
  type TrafficQueryParams,
} from '@/api/traffic'
import { fmtBytes, fmtRate, fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip } from '@/components/ui/tooltip'
import { BarChart } from '@/components/charts/BarChart'
import { CategoryBarChart, type CategoryBarItem } from '@/components/charts/CategoryBarChart'
import { StackedSeriesChart, type StackedSeriesItem } from '@/components/charts/StackedSeriesChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { fmtDateYMD } from '@/components/common/dateRange'
import { buildDailyBar, fmtTrafficGeo } from './trafficHelpers'

export function TrafficIpsTab({ params }: { params: TrafficQueryParams }) {
  const [ipSearch, setIpSearch] = useState('')
  const [ipPage, setIpPage] = useState(0)

  const ipParams: TrafficQueryParams = useMemo(
    () => ({
      ...params,
      ip: ipSearch.trim() || undefined,
      limit: 50,
      offset: ipPage * 50,
    }),
    [params, ipSearch, ipPage],
  )
  const ipsQ = useTrafficIPs(ipParams, true)

  return (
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
          <div data-allow-h-scroll className="w-full overflow-x-auto">
            <Table className="min-w-[680px]">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[1%] whitespace-nowrap">日期</TableHead>
                  <TableHead className="whitespace-nowrap">用户</TableHead>
                  <TableHead className="w-[1%] whitespace-nowrap">来源 IP</TableHead>
                  <TableHead className="whitespace-nowrap">归属地 / 运营商</TableHead>
                  <TableHead className="w-[1%] whitespace-nowrap">首次 / 最后出现</TableHead>
                  <TableHead className="w-[1%] whitespace-nowrap text-right">连接峰值</TableHead>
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
                  (ipsQ.data?.items ?? []).map((item, idx) => {
                    const geoText = fmtTrafficGeo(item.geo)
                    return (
                      <TableRow key={`${item.user_id}-${item.day}-${item.ip}-${idx}`}>
                        <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-[12px]">
                          {fmtDateYMD(item.day)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-semibold" title={item.user_name}>
                          {item.user_name}
                        </TableCell>
                        <TableCell className="tabular-mono w-[1%] whitespace-nowrap">{item.ip}</TableCell>
                        <TableCell
                          className="max-w-[260px] truncate whitespace-nowrap text-[12px] text-muted-foreground"
                          title={geoText}
                        >
                          {geoText}
                        </TableCell>
                        <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-[12px] text-muted-foreground">
                          {fmtTime(item.first_seen, 'hm')} ~ {fmtTime(item.last_seen, 'hm')}
                        </TableCell>
                        <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-right">
                          {item.max_conns}
                        </TableCell>
                      </TableRow>
                    )
                  })
                )}
              </TableBody>
            </Table>
          </div>
          {((ipsQ.data?.total ?? 0) > 50 || ipPage > 0) && (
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
  )
}

export function TrafficPeaksTab({
  params,
  inboundNameMap,
}: {
  params: TrafficQueryParams
  inboundNameMap: Map<number, string>
}) {
  const peaksQ = useTrafficPeaks(params, true)

  if (peaksQ.isLoading && !peaksQ.data) {
    return <Skeleton className="h-72 w-full" />
  }
  if (peaksQ.isError) {
    return (
      <ErrorState
        title="加载网速峰值失败"
        message={peaksQ.error instanceof Error ? peaksQ.error.message : '请稍后重试'}
        onRetry={() => void peaksQ.refetch()}
      />
    )
  }

  return (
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
        <div data-allow-h-scroll className="w-full overflow-x-auto">
          <Table className="min-w-[680px]">
            <TableHeader>
              <TableRow>
                <TableHead className="w-[1%] whitespace-nowrap">用户</TableHead>
                <TableHead className="whitespace-nowrap">入站 / 服务器</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">峰值上行</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">峰值下行</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">峰值时刻</TableHead>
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
                (peaksQ.data?.user_inbounds ?? []).map((p) => {
                  const inbLabel = inboundNameMap.get(p.inbound_id) || p.inbound_tag
                  const fullTitle = `${inbLabel} (${p.node_name})`
                  return (
                    <TableRow key={`${p.user_id}-${p.inbound_id}`}>
                      <TableCell className="w-[1%] whitespace-nowrap font-semibold" title={p.user_name}>
                        {p.user_name}
                      </TableCell>
                      <TableCell className="max-w-[420px] whitespace-nowrap" title={fullTitle}>
                        <div className="flex min-w-0 items-center gap-1.5 whitespace-nowrap">
                          <span className="shrink-0 font-medium">{inbLabel}</span>
                          <span className="min-w-0 truncate text-muted-foreground">({p.node_name})</span>
                        </div>
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap">
                        ↑ {fmtRate(p.peak_up)}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap font-semibold">
                        ↓ {fmtRate(p.peak_down)}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-[12px] text-muted-foreground">
                        {fmtTime(p.peak_down_at || p.peak_up_at, 'full')}
                      </TableCell>
                    </TableRow>
                  )
                })
              )}
            </TableBody>
          </Table>
        </div>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>服务器网卡小时峰值速率</CardTitle>
        </CardHeader>
        <div data-allow-h-scroll className="w-full overflow-x-auto">
          <Table className="min-w-[640px]">
            <TableHeader>
              <TableRow>
                <TableHead className="whitespace-nowrap">服务器</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">网卡峰值 RX</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">网卡峰值 TX</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">峰值时刻</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(peaksQ.data?.nodes ?? []).length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-8 text-center text-muted-foreground">
                    所选区间暂无服务器网卡峰值记录
                  </TableCell>
                </TableRow>
              ) : (
                (peaksQ.data?.nodes ?? []).map((n) => (
                  <TableRow key={n.node_id}>
                    <TableCell className="whitespace-nowrap font-semibold" title={n.node_name}>
                      {n.node_name}
                    </TableCell>
                    <TableCell className="tabular-mono w-[1%] whitespace-nowrap">
                      ↓ {fmtRate(n.peak_rx)}
                    </TableCell>
                    <TableCell className="tabular-mono w-[1%] whitespace-nowrap font-semibold">
                      ↑ {fmtRate(n.peak_tx)}
                    </TableCell>
                    <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-[12px] text-muted-foreground">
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
}

export function TrafficForwardsTab({ params }: { params: TrafficQueryParams }) {
  const forwardsQ = useTrafficForwards(params, true)

  const forwardsBar = useMemo(
    () => buildDailyBar(forwardsQ.data?.daily ?? []),
    [forwardsQ.data?.daily],
  )
  const forwardCategoryItems = useMemo<CategoryBarItem[]>(
    () =>
      (forwardsQ.data?.forwards ?? []).map((f) => ({
        key: String(f.forward_id),
        label: f.name,
        sublabel: f.node_name || undefined,
        up: f.up,
        down: f.down,
      })),
    [forwardsQ.data?.forwards],
  )

  if (forwardsQ.isLoading && !forwardsQ.data) {
    return <Skeleton className="h-72 w-full" />
  }
  if (forwardsQ.isError) {
    return (
      <ErrorState
        title="加载转发流量失败"
        message={forwardsQ.error instanceof Error ? forwardsQ.error.message : '请稍后重试'}
        onRetry={() => void forwardsQ.refetch()}
      />
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="h-full">
          <CardHeader>
            <CardTitle>每日转发流量趋势</CardTitle>
          </CardHeader>
          <CardContent>
            <BarChart data={forwardsBar.data} unit={forwardsBar.unit} emptyText="所选区间暂无转发流量" />
          </CardContent>
        </Card>
        <Card className="h-full">
          <CardHeader>
            <CardTitle>按转发流量分布</CardTitle>
          </CardHeader>
          <CardContent>
            <CategoryBarChart
              items={forwardCategoryItems}
              ariaLabel="按转发流量分布"
              emptyText="所选区间暂无转发流量"
            />
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>转发规则明细</CardTitle>
        </CardHeader>
        <div data-allow-h-scroll className="w-full overflow-x-auto">
          <Table className="min-w-[640px]">
            <TableHeader>
              <TableRow>
                <TableHead className="whitespace-nowrap">转发名称</TableHead>
                <TableHead className="whitespace-nowrap">服务器 / 监听</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">上行</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">下行</TableHead>
                <TableHead className="w-[1%] whitespace-nowrap">总计</TableHead>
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
                (forwardsQ.data?.forwards ?? []).map((f) => {
                  const listenLabel = `${f.listen}:${f.port} (${f.network.toUpperCase()})`
                  const fullLabel = `${f.node_name} · ${listenLabel}`
                  return (
                    <TableRow key={f.forward_id}>
                      <TableCell className="whitespace-nowrap font-semibold" title={f.name}>
                        {f.name}
                      </TableCell>
                      <TableCell
                        className="tabular-mono max-w-[360px] whitespace-nowrap text-[12px] text-muted-foreground"
                        title={fullLabel}
                      >
                        <div className="flex min-w-0 items-center gap-1 whitespace-nowrap">
                          <span className="min-w-0 truncate">{f.node_name}</span>
                          <span className="shrink-0">· {listenLabel}</span>
                        </div>
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap">
                        ↑ {fmtBytes(f.up)}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap">
                        ↓ {fmtBytes(f.down)}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap font-semibold">
                        {fmtBytes(f.total)}
                      </TableCell>
                    </TableRow>
                  )
                })
              )}
            </TableBody>
          </Table>
        </div>
      </Card>
    </div>
  )
}

export function TrafficUnattributedTab({ params }: { params: TrafficQueryParams }) {
  const unattrQ = useTrafficUnattributed(params, true)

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

  if (unattrQ.isLoading && !unattrQ.data) {
    return <Skeleton className="h-72 w-full" />
  }
  if (unattrQ.isError) {
    return (
      <ErrorState
        title="加载未归属流量失败"
        message={unattrQ.error instanceof Error ? unattrQ.error.message : '请稍后重试'}
        onRetry={() => void unattrQ.refetch()}
      />
    )
  }

  return (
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
          <CardTitle>各服务器未归属流量汇总</CardTitle>
        </CardHeader>
        {(unattrQ.data?.nodes ?? []).length === 0 ? (
          <CardContent className="p-0">
            <EmptyState
              icon={<Activity />}
              title="所选区间暂无数据"
              description="服务器连入并上报网卡与代理流量后将自动计算未归属流量。"
            />
          </CardContent>
        ) : (
          <div data-allow-h-scroll className="w-full overflow-x-auto">
            <Table className="min-w-[680px]">
              <TableHeader>
                <TableRow>
                  <TableHead className="whitespace-nowrap">服务器</TableHead>
                  <TableHead className="w-[1%] whitespace-nowrap">网卡总量</TableHead>
                  <TableHead className="w-[1%] whitespace-nowrap">已归属流量</TableHead>
                  <TableHead className="w-[1%] whitespace-nowrap">未归属（其他）</TableHead>
                  <TableHead className="w-[1%] whitespace-nowrap">未归属占比</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(unattrQ.data?.nodes ?? []).map((n) => {
                  const ratio = n.nic_total > 0 ? (n.other / n.nic_total) * 100 : 0
                  return (
                    <TableRow key={n.node_id}>
                      <TableCell className="whitespace-nowrap font-semibold" title={n.node_name}>
                        {n.node_name}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap">
                        {fmtBytes(n.nic_total)}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap">
                        {fmtBytes(n.attributed)}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap font-semibold text-warning">
                        {fmtBytes(n.other)}
                      </TableCell>
                      <TableCell className="tabular-mono w-[1%] whitespace-nowrap">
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
}
