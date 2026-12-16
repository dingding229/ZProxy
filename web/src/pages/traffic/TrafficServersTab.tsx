import { useMemo } from 'react'
import { Link } from '@tanstack/react-router'
import type { NodeItem } from '@/api/nodes'
import { useTrafficServers, type TrafficQueryParams } from '@/api/traffic'
import { fmtBytes } from '@/lib/format'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { StackedSeriesChart, type StackedSeriesItem } from '@/components/charts/StackedSeriesChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { fmtTime } from '@/lib/format'
import { QuotaProgressBar } from '@/components/common/QuotaProgressBar'
import { DonutChart } from '@/components/traffic/DonutChart'

export function TrafficServersTab({
  params,
  nodeMap,
  nodesLoaded = true,
}: {
  params: TrafficQueryParams
  nodeMap: Map<number, NodeItem>
  nodesLoaded?: boolean
}) {
  const serversQ = useTrafficServers(params, true)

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

  if (serversQ.isLoading && !serversQ.data) {
    return <Skeleton className="h-72 w-full" />
  }
  if (serversQ.isError) {
    return (
      <ErrorState
        title="加载服务器流量失败"
        message={serversQ.error instanceof Error ? serversQ.error.message : '请稍后重试'}
        onRetry={() => void serversQ.refetch()}
      />
    )
  }

  return (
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
                <TableHead className="w-[18%]">服务器</TableHead>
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
                        {!nodesLoaded ? (
                          <Skeleton className="h-4 w-24" />
                        ) : node ? (
                          <QuotaProgressBar
                            compact
                            usedBytes={node.quota?.used_bytes ?? 0}
                            quotaBytes={node.quota?.quota_bytes ?? node.quota_bytes ?? 0}
                            exceeded={node.quota?.exceeded ?? Boolean(node.quota_exceeded)}
                            willExceedBeforeReset={node.quota?.will_exceed_before_reset}
                          />
                        ) : (
                          <span className="text-[12px] text-muted-foreground">—</span>
                        )}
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
                    {!nodesLoaded ? (
                      <Skeleton className="h-4 w-24" />
                    ) : node ? (
                      <QuotaProgressBar
                        compact
                        usedBytes={node.quota?.used_bytes ?? 0}
                        quotaBytes={node.quota?.quota_bytes ?? node.quota_bytes ?? 0}
                        exceeded={node.quota?.exceeded ?? Boolean(node.quota_exceeded)}
                        willExceedBeforeReset={node.quota?.will_exceed_before_reset}
                      />
                    ) : (
                      <span className="text-[12px] text-muted-foreground">—</span>
                    )}
                  </div>
                </div>
              )
            })
          )}
        </div>
      </Card>
    </div>
  )
}
