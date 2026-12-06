import { useMemo, useState } from 'react'
import { Activity } from 'lucide-react'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useStatsTrafficGrouped } from '@/api/stats'
import type { TrafficGroupBy } from '@/api/types'
import { fmtBytes, fmtPct, fmtTime } from '@/lib/format'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { BarChart } from '@/components/charts/BarChart'
import { StackedSeriesChart, type StackedSeriesItem } from '@/components/charts/StackedSeriesChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import type { SeriesPoint } from '@/components/charts/AreaChart'

type RangeKey = 'today' | '7d' | '30d' | 'custom'
type ChartMode = 'series' | 'direction'

const SERIES_PALETTE = [
  '#0D7A6E', // Atlas teal
  '#2563EB', // Blue
  '#D97706', // Amber
  '#7C3AED', // Violet
  '#DB2777', // Pink
  '#059669', // Emerald
  '#DC2626', // Red
  '#0891B2', // Cyan
  '#4F46E5', // Indigo
  '#EA580C', // Orange
]
const OTHER_COLOR = '#94A3B8'

function seriesColor(key: string, idx: number): string {
  if (key === 'other') return OTHER_COLOR
  return SERIES_PALETTE[idx % SERIES_PALETTE.length]
}

function toDateInputValue(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

function fmtDayTick(unixSec: number): string {
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

const DIM_META: Record<TrafficGroupBy, { label: string; colTitle: string; desc: string }> = {
  user: { label: '按用户', colTitle: '用户', desc: '所选时段各用户用量汇总' },
  node: { label: '按节点', colTitle: '节点', desc: '所选时段各节点用量汇总' },
  inbound: { label: '按入站', colTitle: '入站', desc: '所选时段各入站用量汇总' },
}

export function TrafficPage() {
  const [range, setRange] = useState<RangeKey>('today')
  const [customFrom, setCustomFrom] = useState(() => toDateInputValue(new Date(Date.now() - 7 * 86400 * 1000)))
  const [customTo, setCustomTo] = useState(() => toDateInputValue(new Date()))
  const [filterNode, setFilterNode] = useState('all')
  const [filterUser, setFilterUser] = useState('all')
  const [chartMode, setChartMode] = useState<ChartMode>('series')
  const [dim, setDim] = useState<TrafficGroupBy>('user')

  const nodesQ = useNodes()
  const usersQ = useUsers()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])

  const rangeParams = useMemo(() => {
    const now = Math.floor(Date.now() / 1000)
    if (range === 'today') {
      return { granularity: 'hour' as const, from: now - 24 * 3600, to: now }
    }
    if (range === '7d') {
      return { granularity: 'day' as const, from: now - 7 * 86400, to: now }
    }
    if (range === '30d') {
      return { granularity: 'day' as const, from: now - 30 * 86400, to: now }
    }
    const f = Math.floor(new Date(`${customFrom}T00:00:00`).getTime() / 1000)
    const t = Math.floor(new Date(`${customTo}T23:59:59`).getTime() / 1000)
    const span = Math.max(3600, t - f)
    return {
      granularity: (span <= 2 * 86400 ? 'hour' : 'day') as 'hour' | 'day',
      from: Number.isFinite(f) ? f : now - 7 * 86400,
      to: Number.isFinite(t) && t >= f ? t : now,
    }
  }, [range, customFrom, customTo])

  const groupedParams = useMemo(
    () => ({
      ...rangeParams,
      group_by: dim,
      node_id: filterNode !== 'all' ? Number(filterNode) : undefined,
      user_id: filterUser !== 'all' ? Number(filterUser) : undefined,
    }),
    [rangeParams, dim, filterNode, filterUser],
  )

  const trafficQ = useStatsTrafficGrouped(groupedParams)

  const {
    totalUp,
    totalDown,
    breakdownRows,
    timeLabels,
    stackedSeries,
    stackedUnit,
    directionData,
    directionUnit,
  } = useMemo(() => {
    const rawSeries = trafficQ.data?.series ?? []
    const isHour = (trafficQ.data?.granularity ?? rangeParams.granularity) === 'hour'

    let sumUp = 0
    let sumDown = 0
    const tsSet = new Set<number>()
    const rows: Array<{ key: string; label: string; color: string; up: number; down: number }> = []

    rawSeries.forEach((s, idx) => {
      let sUp = 0
      let sDown = 0
      for (const p of s.points) {
        sUp += p.up
        sDown += p.down
        tsSet.add(p.t)
      }
      sumUp += sUp
      sumDown += sDown
      rows.push({
        key: s.key,
        label: s.label,
        color: seriesColor(s.key, idx),
        up: sUp,
        down: sDown,
      })
    })

    const sortedTs = Array.from(tsSet).sort((a, b) => a - b)
    const labels = sortedTs.map((t) => (isHour ? fmtTime(t, 'hm') : fmtDayTick(t)))

    if (!sortedTs.length || !rawSeries.length) {
      return {
        totalUp: sumUp,
        totalDown: sumDown,
        breakdownRows: rows,
        timeLabels: [] as string[],
        stackedSeries: [] as StackedSeriesItem[],
        stackedUnit: 'GiB',
        directionData: [] as SeriesPoint[],
        directionUnit: 'GiB',
      }
    }

    const tsIndex = new Map<number, number>()
    sortedTs.forEach((t, i) => tsIndex.set(t, i))

    // Aggregate per-bucket totals for stacked series & up/down direction chart
    const bucketTotals = new Array<number>(sortedTs.length).fill(0)
    const bucketUp = new Array<number>(sortedTs.length).fill(0)
    const bucketDown = new Array<number>(sortedTs.length).fill(0)

    const seriesRawValues = rawSeries.map((s) => {
      const vals = new Array<number>(sortedTs.length).fill(0)
      for (const p of s.points) {
        const idx = tsIndex.get(p.t)
        if (idx === undefined) continue
        const tot = p.up + p.down
        vals[idx] += tot
        bucketTotals[idx] += tot
        bucketUp[idx] += p.up
        bucketDown[idx] += p.down
      }
      return vals
    })

    const maxBucketTotal = Math.max(...bucketTotals, 1)
    const { divisor: sDiv, unit: sUnit } = chooseByteUnit(maxBucketTotal)
    const stacked: StackedSeriesItem[] = rawSeries.map((s, idx) => ({
      key: s.key,
      label: s.label,
      color: seriesColor(s.key, idx),
      values: seriesRawValues[idx].map((v) => v / sDiv),
    }))

    const maxDir = Math.max(...bucketUp, ...bucketDown, 1)
    const { divisor: dDiv, unit: dUnit } = chooseByteUnit(maxDir)
    const dirData: SeriesPoint[] = sortedTs.map((_, i) => ({
      label: labels[i],
      up: bucketUp[i] / dDiv,
      down: bucketDown[i] / dDiv,
    }))

    return {
      totalUp: sumUp,
      totalDown: sumDown,
      breakdownRows: rows,
      timeLabels: labels,
      stackedSeries: stacked,
      stackedUnit: sUnit,
      directionData: dirData,
      directionUnit: dUnit,
    }
  }, [trafficQ.data, rangeParams.granularity])

  const breakdownTotal = totalUp + totalDown
  const dimMeta = DIM_META[dim]

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">流量分析</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            按小时（保留 30 天）与按天汇总，支持按用户、节点或入站维度拆分对比
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SegmentedControl
            value={range}
            onChange={setRange}
            items={[
              { value: 'today', label: '今天' },
              { value: '7d', label: '7 天' },
              { value: '30d', label: '30 天' },
              { value: 'custom', label: '自定义' },
            ]}
          />
          {range === 'custom' && (
            <div className="flex items-center gap-1.5">
              <Input
                type="date"
                value={customFrom}
                onChange={(e) => setCustomFrom(e.target.value)}
                className="w-[140px]"
              />
              <span className="text-[12px] text-muted-foreground">至</span>
              <Input
                type="date"
                value={customTo}
                onChange={(e) => setCustomTo(e.target.value)}
                className="w-[140px]"
              />
            </div>
          )}
        </div>
      </div>

      {/* Period Summary KPIs */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 md:gap-4">
        <KpiCard label="所选时段总流量" value={fmtBytes(breakdownTotal)} />
        <KpiCard
          label="所选时段上行"
          value={<span className="text-chart-up">{fmtBytes(totalUp)}</span>}
        />
        <KpiCard
          label="所选时段下行"
          value={<span className="text-chart-down">{fmtBytes(totalDown)}</span>}
        />
      </div>

      {/* Trend Chart */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>
              {chartMode === 'series' ? `流量堆叠趋势（${dimMeta.label}）` : '上行 / 下行趋势'}
            </CardTitle>
            <CardDescription>
              粒度：{rangeParams.granularity === 'hour' ? '按小时' : '按天'} · 悬停查看单时段精确数值
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <Select
              value={filterNode}
              onChange={setFilterNode}
              options={[
                { value: 'all', label: '全部节点' },
                ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
              ]}
              ariaLabel="按节点筛选"
            />
            <Select
              value={filterUser}
              onChange={setFilterUser}
              options={[
                { value: 'all', label: '全部用户' },
                ...users.map((u) => ({ value: String(u.id), label: u.name })),
              ]}
              ariaLabel="按用户筛选"
            />
            <SegmentedControl
              value={chartMode}
              onChange={setChartMode}
              items={[
                { value: 'series', label: '分组堆叠' },
                { value: 'direction', label: '上下行' },
              ]}
            />
          </div>
        </CardHeader>
        <CardContent>
          {trafficQ.isLoading ? (
            <Skeleton className="h-[224px] w-full" />
          ) : trafficQ.isError ? (
            <ErrorState
              title="加载流量趋势失败"
              message={trafficQ.error instanceof Error ? trafficQ.error.message : '请稍后重试'}
              onRetry={() => void trafficQ.refetch()}
            />
          ) : chartMode === 'series' ? (
            <>
              {stackedSeries.length > 0 && (
                <div className="mb-2 flex flex-wrap items-center justify-end gap-x-4 gap-y-1 text-[12px] text-muted-foreground">
                  {stackedSeries.slice(0, 10).map((s) => (
                    <span key={s.key} className="inline-flex items-center gap-1.5 whitespace-nowrap">
                      <span
                        className="inline-block size-2.5 rounded-[3px]"
                        style={{ backgroundColor: s.color }}
                      />
                      {s.label}
                    </span>
                  ))}
                  {stackedSeries.length > 10 && (
                    <span className="whitespace-nowrap">+{stackedSeries.length - 10} 项</span>
                  )}
                </div>
              )}
              <StackedSeriesChart
                labels={timeLabels}
                series={stackedSeries}
                unit={stackedUnit}
                emptyText="所选时段暂无流量记录"
              />
            </>
          ) : (
            <>
              <div className="mb-2 flex items-center justify-end gap-4 text-[12px] text-muted-foreground">
                <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <span className="inline-block size-2.5 rounded-[3px] bg-chart-down" />
                  下行
                </span>
                <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <span className="inline-block size-2.5 rounded-[3px] bg-chart-up" />
                  上行
                </span>
              </div>
              <BarChart
                data={directionData}
                stacked={false}
                unit={directionUnit}
                emptyText="所选时段暂无流量记录"
              />
            </>
          )}
        </CardContent>
      </Card>

      {/* Breakdown Table — directly backed by group_by=user|node|inbound series */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>流量明细表</CardTitle>
            <CardDescription>{dimMeta.desc}</CardDescription>
          </div>
          <SegmentedControl
            value={dim}
            onChange={setDim}
            items={[
              { value: 'user', label: '按用户' },
              { value: 'node', label: '按节点' },
              { value: 'inbound', label: '按入站' },
            ]}
          />
        </CardHeader>

        {trafficQ.isLoading ? (
          <CardContent className="flex flex-col gap-3">
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        ) : trafficQ.isError ? (
          <CardContent>
            <ErrorState
              title="加载流量明细失败"
              message={trafficQ.error instanceof Error ? trafficQ.error.message : '请稍后重试'}
              onRetry={() => void trafficQ.refetch()}
            />
          </CardContent>
        ) : breakdownRows.length === 0 ? (
          <CardContent className="p-0">
            <EmptyState icon={<Activity />} title="暂无明细数据" description="产生代理流量后将在此展示排名与占比。" />
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{dimMeta.colTitle}</TableHead>
                    <TableHead className="text-right">上行</TableHead>
                    <TableHead className="text-right">下行</TableHead>
                    <TableHead className="text-right">总流量</TableHead>
                    <TableHead>占比</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {breakdownRows.map((r) => {
                    const tot = r.up + r.down
                    const pct = breakdownTotal > 0 ? (tot / breakdownTotal) * 100 : 0
                    return (
                      <TableRow key={r.key}>
                        <TableCell className="whitespace-nowrap font-semibold">
                          <span className="inline-flex items-center gap-2">
                            <span
                              className="inline-block size-2.5 shrink-0 rounded-[3px]"
                              style={{ backgroundColor: r.color }}
                            />
                            <span className={dim === 'inbound' && r.key !== 'other' ? 'tabular-mono' : ''}>
                              {r.label}
                            </span>
                          </span>
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right text-chart-up">
                          {fmtBytes(r.up)}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right text-chart-down">
                          {fmtBytes(r.down)}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right font-semibold">
                          {fmtBytes(tot)}
                        </TableCell>
                        <TableCell className="w-[190px]">
                          <div className="flex items-center gap-2">
                            <Progress value={pct} />
                            <span className="tabular-mono w-[46px] shrink-0 text-right text-[12px]">
                              {fmtPct(pct)}
                            </span>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>

            <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
              {breakdownRows.map((r) => {
                const tot = r.up + r.down
                const pct = breakdownTotal > 0 ? (tot / breakdownTotal) * 100 : 0
                return (
                  <div key={r.key} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="inline-flex items-center gap-2 text-[13px]">
                        <span
                          className="inline-block size-2.5 shrink-0 rounded-[3px]"
                          style={{ backgroundColor: r.color }}
                        />
                        {r.label}
                      </strong>
                      <span className="tabular-mono text-[13px] font-semibold">{fmtBytes(tot)}</span>
                    </div>
                    <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                      <span>
                        ↑ {fmtBytes(r.up)} · ↓ {fmtBytes(r.down)}
                      </span>
                      <span>{fmtPct(pct)}</span>
                    </div>
                  </div>
                )
              })}
            </div>
          </>
        )}
      </Card>
    </div>
  )
}
