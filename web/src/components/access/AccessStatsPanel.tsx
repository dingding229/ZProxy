import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertTriangle, BarChart3, Globe, RefreshCw, Server } from 'lucide-react'
import { useAccessStats, type AccessStatsQueryParams } from '@/api/accessStats'
import { fmtBytes } from '@/lib/format'
import { BarChart } from '@/components/charts/BarChart'
import type { SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'

type TrendMetric = 'count' | 'traffic'
type TopSort = 'count' | 'traffic'

export function AccessStatsPanel({
  params,
  showRefresh = false,
}: {
  params: AccessStatsQueryParams
  showRefresh?: boolean
}) {
  const [trendMetric, setTrendMetric] = useState<TrendMetric>('count')
  const [topSort, setTopSort] = useState<TopSort>('count')

  const statsQ = useAccessStats(params, true)
  const data = statsQ.data

  const { barData, barUnit } = useMemo(() => {
    const daily = data?.daily ?? []
    if (!daily.length) return { barData: [] as SeriesPoint[], barUnit: trendMetric === 'count' ? '次' : 'MiB' }
    if (trendMetric === 'count') {
      return {
        barUnit: '次',
        barData: daily.map((d) => ({
          label: d.day.length >= 10 ? d.day.slice(5) : d.day,
          up: 0,
          down: d.count,
        })),
      }
    }
    const maxBytes = Math.max(...daily.map((d) => d.up + d.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      barUnit: unit,
      barData: daily.map((d) => ({
        label: d.day.length >= 10 ? d.day.slice(5) : d.day,
        up: d.up / divisor,
        down: d.down / divisor,
      })),
    }
  }, [data?.daily, trendMetric])

  const topDomains = useMemo(() => {
    if (!data) return []
    return topSort === 'count' ? data.top_domains_by_count : data.top_domains_by_traffic
  }, [data, topSort])

  const maxDomainVal = useMemo(() => {
    if (!topDomains.length) return 1
    return Math.max(
      ...topDomains.map((d) => (topSort === 'count' ? d.count : d.up + d.down)),
      1,
    )
  }, [topDomains, topSort])

  const totalNodeCount = useMemo(
    () => (data?.nodes ?? []).reduce((acc, n) => acc + n.count, 0),
    [data?.nodes],
  )
  const totalNodeBytes = useMemo(
    () => (data?.nodes ?? []).reduce((acc, n) => acc + n.up + n.down, 0),
    [data?.nodes],
  )

  if (statsQ.isLoading) {
    return (
      <div className="flex flex-col gap-3">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-[84px] w-full" />
          ))}
        </div>
        <Skeleton className="h-[260px] w-full" />
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Skeleton className="h-[260px] w-full" />
          <Skeleton className="h-[260px] w-full" />
        </div>
      </div>
    )
  }

  if (statsQ.isError) {
    return (
      <ErrorState
        title="加载访问统计失败"
        message={statsQ.error instanceof Error ? statsQ.error.message : '请稍后重试'}
        onRetry={() => void statsQ.refetch()}
      />
    )
  }

  const summary = data?.summary ?? { count: 0, up: 0, down: 0, domains: 0 }
  const unsupportedNodes = data?.unsupported_nodes ?? []
  const failedNodes = data?.failed_nodes ?? []
  const nodesDist = data?.nodes ?? []
  const truncated = Boolean(data?.truncated)

  return (
    <div className="flex flex-col gap-4" data-testid="access-stats-panel">
      {/* 需升级 Agent 提示 */}
      {unsupportedNodes.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-2.5 text-[12px] text-warning">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            以下节点 Agent 版本较旧，不支持访问统计（需升级 Agent）：
            {unsupportedNodes
              .map((n) => `${n.node_name}${n.agent_version ? ` (${n.agent_version})` : ''}`)
              .join('、')}
          </span>
        </div>
      )}

      {/* 节点离线 / 查询失败提示 */}
      {failedNodes.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-2.5 text-[12px] text-warning">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            部分节点离线或查询失败（
            {failedNodes.map((n) => `${n.node_name}: ${n.reason}`).join('；')}
            ），统计结果可能不完整
          </span>
        </div>
      )}

      {/* 扫描截断提示 */}
      {truncated && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-2.5 text-[12px] text-warning">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            单次扫描已达到上限（200 MB 或 5 秒），当前仅展示部分统计结果，请缩小时间范围。
          </span>
        </div>
      )}

      {/* KPI 摘要行 */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiCard
          label="访问总次数"
          value={summary.count.toLocaleString()}
          meta={<span>所选时间范围累计连接</span>}
        />
        <KpiCard
          label="访问总流量"
          value={fmtBytes(summary.up + summary.down)}
          meta={
            <span className="tabular-mono">
              ↑ {fmtBytes(summary.up)} · ↓ {fmtBytes(summary.down)}
            </span>
          }
        />
        <KpiCard
          label="去重注册域"
          value={summary.domains.toLocaleString()}
          meta={<span>跨节点去重统计</span>}
        />
        <KpiCard
          label="统计节点数"
          value={String(nodesDist.length)}
          meta={
            <span>
              {failedNodes.length > 0 || unsupportedNodes.length > 0
                ? `${failedNodes.length} 失败 / ${unsupportedNodes.length} 需升级`
                : '全部参与统计'}
            </span>
          }
        />
      </div>

      {/* 按天趋势图 */}
      <Card>
        <CardHeader className="flex-wrap gap-2">
          <div>
            <CardTitle className="flex items-center gap-1.5">
              <BarChart3 className="size-4 text-primary-ink" />
              <span>按天访问趋势</span>
            </CardTitle>
            <CardDescription>
              {trendMetric === 'count' ? '每日访问连接次数分布' : '每日上行 / 下行访问流量分布'}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <SegmentedControl
              value={trendMetric}
              onChange={(v) => setTrendMetric(v as TrendMetric)}
              items={[
                { value: 'count', label: '按次数' },
                { value: 'traffic', label: '按流量' },
              ]}
            />
            {showRefresh && (
              <Button
                variant="outline"
                size="xs"
                onClick={() => void statsQ.refetch()}
                disabled={statsQ.isFetching}
              >
                <RefreshCw className={statsQ.isFetching ? 'animate-spin' : ''} />
                刷新
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          <BarChart
            data={barData}
            stacked={trendMetric === 'traffic'}
            singleSeriesLabel={trendMetric === 'count' ? '访问次数' : undefined}
            unit={barUnit}
            height={230}
            emptyText="所选范围内暂无访问记录"
          />
        </CardContent>
      </Card>

      {/* Top 20 注册域榜 + 按节点分布 */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex-wrap gap-2">
            <div>
              <CardTitle className="flex items-center gap-1.5">
                <Globe className="size-4 text-primary-ink" />
                <span>Top 20 注册域</span>
              </CardTitle>
              <CardDescription>按注册域（eTLD+1）合并排序</CardDescription>
            </div>
            <SegmentedControl
              value={topSort}
              onChange={(v) => setTopSort(v as TopSort)}
              items={[
                { value: 'count', label: '按次数' },
                { value: 'traffic', label: '按流量' },
              ]}
            />
          </CardHeader>
          <CardContent>
            {topDomains.length === 0 ? (
              <EmptyState title="暂无域名数据" description="开启入站访问日志后将在此显示排行" />
            ) : (
              <div className="flex flex-col gap-2.5">
                {topDomains.map((d, idx) => {
                  const val = topSort === 'count' ? d.count : d.up + d.down
                  const pct = Math.max(2, Math.round((val / maxDomainVal) * 100))
                  return (
                    <div key={d.domain} className="flex flex-col gap-1">
                      <div className="flex items-center justify-between gap-2 text-[12.5px]">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="tabular-mono w-5 shrink-0 text-[11px] text-muted-foreground">
                            {idx + 1}.
                          </span>
                          <span className="tabular-mono truncate font-medium text-foreground" title={d.domain}>
                            {d.domain}
                          </span>
                        </div>
                        <div className="tabular-mono flex shrink-0 items-center gap-2.5 text-[11.5px] text-muted-foreground">
                          <span className={topSort === 'count' ? 'font-semibold text-foreground' : ''}>
                            {d.count.toLocaleString()} 次
                          </span>
                          <span className={topSort === 'traffic' ? 'font-semibold text-foreground' : ''}>
                            {fmtBytes(d.up + d.down)}
                          </span>
                        </div>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className="h-full rounded-full bg-primary transition-all"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-1.5">
                <Server className="size-4 text-primary-ink" />
                <span>按节点分布</span>
              </CardTitle>
              <CardDescription>各节点承载的访问次数与流量占比</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            {nodesDist.length === 0 ? (
              <EmptyState title="暂无节点分布数据" description="暂无支持访问统计的在线节点数据" />
            ) : (
              <div className="flex flex-col gap-3">
                {nodesDist.map((n) => {
                  const bytes = n.up + n.down
                  const countPct = totalNodeCount > 0 ? (n.count / totalNodeCount) * 100 : 0
                  const bytesPct = totalNodeBytes > 0 ? (bytes / totalNodeBytes) * 100 : 0
                  return (
                    <div
                      key={n.node_id}
                      className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/25 px-3 py-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <Link
                          to="/nodes/$nodeId"
                          params={{ nodeId: String(n.node_id) }}
                          className="text-[13px] font-semibold text-foreground hover:text-primary-ink hover:underline"
                        >
                          {n.node_name}
                        </Link>
                        <div className="tabular-mono flex flex-wrap items-center gap-2.5 text-[12px] text-muted-foreground">
                          <span className="font-medium text-foreground">
                            {n.count.toLocaleString()} 次 ({countPct.toFixed(1)}%)
                          </span>
                          <span>{fmtBytes(bytes)} ({bytesPct.toFixed(1)}%)</span>
                          <span>{n.domains} 域名</span>
                        </div>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className="h-full rounded-full bg-chart-down transition-all"
                          style={{ width: `${Math.max(2, Math.round(countPct))}%` }}
                        />
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
