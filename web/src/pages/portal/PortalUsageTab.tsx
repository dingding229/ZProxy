import { useMemo } from 'react'
import { RefreshCw, Smartphone } from 'lucide-react'
import { usePortalOnlineDevices, usePortalOverview } from '@/api/portal'
import { fmtBytes, fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { BarChart } from '@/components/charts/BarChart'
import type { SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { computeAvgDailyBytes } from './portalUtils'

export function PortalUsageTab() {
  const overviewQ = usePortalOverview(true)
  const devicesQ = usePortalOnlineDevices(true)

  const overview = overviewQ.data
  const daily30d = useMemo(() => overview?.daily_30d ?? [], [overview?.daily_30d])
  const avgDailyBytes = useMemo(() => computeAvgDailyBytes(daily30d), [daily30d])

  const { chartData, chartUnit } = useMemo<{ chartData: SeriesPoint[]; chartUnit: string }>(() => {
    if (!daily30d.length) return { chartData: [], chartUnit: 'GiB' }
    const maxBytes = Math.max(...daily30d.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      chartData: daily30d.map((p) => ({
        label: fmtTime(p.ts, 'md'),
        up: p.up / divisor,
        down: p.down / divisor,
      })),
      chartUnit: unit,
    }
  }, [daily30d])

  const devices = devicesQ.data?.available ? devicesQ.data.devices : []
  const totalConns = devicesQ.data?.available ? devicesQ.data.online_conns : 0

  if (overviewQ.isLoading && !overview) {
    return (
      <div className="flex flex-col gap-5">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">用量与设备</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">正在加载流量趋势与在线设备…</p>
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 md:gap-4">
          {[0, 1, 2].map((i) => (
            <div key={i} className="rounded-[10px] border border-border bg-card p-5">
              <Skeleton className="h-3 w-20" />
              <Skeleton className="mt-2.5 h-7 w-28" />
            </div>
          ))}
        </div>
        <Card><CardContent><Skeleton className="h-[260px] w-full" /></CardContent></Card>
      </div>
    )
  }

  if (overviewQ.isError) {
    return (
      <div className="flex flex-col gap-5">
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">用量与设备</h1>
        <ErrorState
          title="暂时无法加载用量数据"
          message={overviewQ.error instanceof Error ? overviewQ.error.message : '请稍后重试'}
          onRetry={() => {
            void overviewQ.refetch()
            void devicesQ.refetch()
          }}
        />
      </div>
    )
  }

  const totalDown = overview?.total_down ?? 0
  const totalUp = overview?.total_up ?? 0

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">用量与设备</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            近 30 天每日上下行明细与当前正在连接的设备
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void overviewQ.refetch()
            void devicesQ.refetch()
          }}
          disabled={overviewQ.isFetching || devicesQ.isFetching}
        >
          <RefreshCw className={cn('size-3.5', (overviewQ.isFetching || devicesQ.isFetching) && 'animate-spin')} />
          刷新
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 md:gap-4">
        <KpiCard
          label="累计总流量"
          value={fmtBytes(totalDown + totalUp)}
          meta={
            <span>
              下行 {fmtBytes(totalDown)} · 上行 {fmtBytes(totalUp)}
            </span>
          }
        />
        <KpiCard
          label="近 7 天日均"
          value={avgDailyBytes > 0 ? fmtBytes(avgDailyBytes) : '0 B'}
          meta={<span>按最近 7 天均值计算</span>}
        />
        <KpiCard
          label="当前在线设备"
          className="col-span-2 md:col-span-1"
          value={
            devicesQ.isLoading ? (
              <Skeleton className="h-6 w-14" />
            ) : devicesQ.data?.available ? (
              `${devices.length} 台`
            ) : (
              '—'
            )
          }
          meta={
            devicesQ.data?.available ? (
              <span>{totalConns} 条活跃连接</span>
            ) : (
              <span>暂不可用</span>
            )
          }
        />
      </div>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>近 30 天每日用量</CardTitle>
            <CardDescription>悬停或点选柱状图查看每天的上传、下载与合计</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <BarChart
            data={chartData}
            stacked
            unit={chartUnit}
            height={260}
            emptyText="暂无近期流量数据"
          />
          {chartData.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-4 text-[12px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block size-2.5 rounded-[2px]" style={{ backgroundColor: 'var(--chart-down)' }} />
                下行（累计 {fmtBytes(totalDown)}）
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block size-2.5 rounded-[2px]" style={{ backgroundColor: 'var(--chart-up)' }} />
                上行（累计 {fmtBytes(totalUp)}）
              </span>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>当前在线设备</CardTitle>
            <CardDescription>正在使用节点代理的设备来源 IP 与活跃连接数</CardDescription>
          </div>
          {devicesQ.data?.available && devices.length > 0 && (
            <Badge variant="teal">
              {devices.length} 台在线 · {totalConns} 条连接
            </Badge>
          )}
        </CardHeader>
        <CardContent className="p-0">
          {devicesQ.isLoading ? (
            <div className="p-4 md:p-5">
              <Skeleton className="h-24 w-full" />
            </div>
          ) : !devicesQ.data?.available || devices.length === 0 ? (
            <EmptyState
              compact
              icon={<Smartphone />}
              title="当前没有在线设备"
              description="当你的手机或电脑通过订阅连接节点后，这里会显示来源 IP 与归属地。"
            />
          ) : (
            <>
              {/* Desktop Table */}
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[30%]">来源 IP</TableHead>
                      <TableHead className="w-[34%]">归属地</TableHead>
                      <TableHead className="w-[18%]">活跃连接</TableHead>
                      <TableHead className="w-[18%]">最近活跃</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {devices.map((d) => (
                      <TableRow key={d.ip}>
                        <TableCell className="tabular-mono font-medium text-foreground">{d.ip}</TableCell>
                        <TableCell className="text-muted-foreground">{d.location || '—'}</TableCell>
                        <TableCell>
                          <Badge variant="default" className="tabular-mono">
                            {d.conns ?? 0} 条
                          </Badge>
                        </TableCell>
                        <TableCell className="text-muted-foreground">
                          {d.last_seen_at ? fmtTime(d.last_seen_at, 'relative') : '刚刚活跃'}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              {/* Mobile Cards */}
              <div className="flex flex-col gap-2.5 p-4 md:hidden">
                {devices.map((d) => (
                  <div
                    key={d.ip}
                    className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/20 px-3.5 py-3"
                  >
                    <div className="min-w-0">
                      <div className="truncate tabular-mono text-[13px] font-semibold text-foreground">
                        {d.ip}
                      </div>
                      <div className="mt-0.5 text-[12px] text-muted-foreground">
                        {d.location || '未知归属地'} ·{' '}
                        {d.last_seen_at ? fmtTime(d.last_seen_at, 'relative') : '刚刚活跃'}
                      </div>
                    </div>
                    <Badge variant="default" className="shrink-0 tabular-mono">
                      {d.conns ?? 0} 条连接
                    </Badge>
                  </div>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
