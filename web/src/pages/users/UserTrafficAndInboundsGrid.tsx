import { useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ListTree } from 'lucide-react'
import { useStatsTraffic, useStatsTrafficGrouped } from '@/api/stats'
import type { SubNode } from '@/api/subNodes'
import { fmtTime } from '@/lib/format'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { BarChart } from '@/components/charts/BarChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'

type TrafficRange = '24h' | '30d'
type TrafficChartMode = 'total' | 'inbound' | 'node'

export function UserTrafficAndInboundsGrid({
  userId,
  assignedSubNodes,
  hasPlans,
  hasActivePlan,
  inboundsLoading,
  inboundsError,
  inboundsErrorObj,
  onRefetchInbounds,
}: {
  userId: number
  assignedSubNodes: SubNode[]
  hasPlans: boolean
  hasActivePlan: boolean
  inboundsLoading: boolean
  inboundsError: boolean
  inboundsErrorObj: unknown
  onRefetchInbounds: () => Promise<unknown>
}) {
  const [range, setRange] = useState<TrafficRange>('24h')
  const [chartMode, setChartMode] = useState<TrafficChartMode>('inbound')
  const [nowMin, setNowMin] = useState(() => Math.floor(Date.now() / 60_000) * 60)

  useEffect(() => {
    const syncNow = () => {
      if (document.hidden) return
      setNowMin(Math.floor(Date.now() / 60_000) * 60)
    }
    const id = window.setInterval(syncNow, 60_000)
    document.addEventListener('visibilitychange', syncNow)
    return () => {
      window.clearInterval(id)
      document.removeEventListener('visibilitychange', syncNow)
    }
  }, [])

  const timeWindow = useMemo(() => {
    if (range === '24h') {
      return { granularity: 'hour' as const, from: nowMin - 24 * 3600, to: nowMin }
    }
    return { granularity: 'day' as const, from: nowMin - 30 * 86400, to: nowMin }
  }, [range, nowMin])

  const totalTrafficQ = useStatsTraffic(
    { user_id: userId, ...timeWindow },
    { enabled: chartMode === 'total' },
  )
  const groupedTrafficQ = useStatsTrafficGrouped(
    {
      user_id: userId,
      group_by: chartMode === 'node' ? 'node' : 'inbound',
      ...timeWindow,
    },
    { enabled: chartMode !== 'total' },
  )

  const totalChart = useMemo<{ data: SeriesPoint[]; unit: string }>(() => {
    const pts = totalTrafficQ.data?.points ?? []
    if (!pts.length) return { data: [], unit: 'GiB' }
    const maxBytes = Math.max(...pts.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      unit,
      data: pts.map((p) => ({
        label: range === '24h' ? fmtTime(p.time, 'hm') : fmtTime(p.time, 'md'),
        up: p.up / divisor,
        down: p.down / divisor,
      })),
    }
  }, [totalTrafficQ.data?.points, range])

  const groupedChart = useMemo<{ data: SeriesPoint[]; unit: string }>(() => {
    const series = groupedTrafficQ.data?.series ?? []
    if (!series.length) return { data: [], unit: 'GiB' }
    const sums = series.map((s) => {
      let up = 0
      let down = 0
      for (const pt of s.points) {
        up += pt.up
        down += pt.down
      }
      return { label: s.label, up, down }
    })
    const maxBytes = Math.max(...sums.map((s) => s.up + s.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      unit,
      data: sums.map((s) => ({
        label: s.label,
        up: s.up / divisor,
        down: s.down / divisor,
      })),
    }
  }, [groupedTrafficQ.data?.series])

  const trafficLoading = chartMode === 'total' ? totalTrafficQ.isLoading : groupedTrafficQ.isLoading
  const trafficError = chartMode === 'total' ? totalTrafficQ.isError : groupedTrafficQ.isError
  const trafficErrObj = chartMode === 'total' ? totalTrafficQ.error : groupedTrafficQ.error

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>流量分布</CardTitle>
            <CardDescription>
              {range === '24h' ? '过去 24 小时' : '过去 30 天'}
              {chartMode === 'inbound'
                ? ' · 按入站堆叠'
                : chartMode === 'node'
                  ? ' · 按节点堆叠'
                  : ' · 总趋势'}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              value={chartMode}
              onChange={setChartMode}
              items={[
                { value: 'inbound', label: '按入站' },
                { value: 'node', label: '按节点' },
                { value: 'total', label: '趋势' },
              ]}
            />
            <SegmentedControl
              value={range}
              onChange={setRange}
              items={[
                { value: '24h', label: '24 小时' },
                { value: '30d', label: '30 天' },
              ]}
            />
          </div>
        </CardHeader>
        <CardContent>
          {trafficLoading ? (
            <Skeleton className="h-[224px] w-full" />
          ) : trafficError ? (
            <ErrorState
              title="加载流量数据失败"
              message={trafficErrObj instanceof Error ? trafficErrObj.message : '请稍后重试'}
              onRetry={() => {
                if (chartMode === 'total') void totalTrafficQ.refetch()
                else void groupedTrafficQ.refetch()
              }}
            />
          ) : chartMode === 'total' ? (
            <AreaChart
              data={totalChart.data}
              unit={totalChart.unit}
              height={totalChart.data.length === 0 ? 110 : 224}
              emptyText={range === '24h' ? '过去 24 小时暂无流量记录' : '过去 30 天暂无流量记录'}
            />
          ) : (
            <BarChart
              data={groupedChart.data}
              stacked
              unit={groupedChart.unit}
              height={groupedChart.data.length === 0 ? 110 : 224}
              emptyText={
                range === '24h' ? '过去 24 小时暂无分组流量记录' : '过去 30 天暂无分组流量记录'
              }
            />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>包含订阅节点（{assignedSubNodes.length}）</CardTitle>
            <CardDescription>
              由生效中套餐勾选的订阅节点并集决定；全局隐藏的节点不会出现在用户订阅中
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          {inboundsLoading ? (
            <div className="flex flex-col gap-2.5">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-11 w-full" />
              ))}
            </div>
          ) : inboundsError ? (
            <ErrorState
              title="加载订阅节点失败"
              message={inboundsErrorObj instanceof Error ? inboundsErrorObj.message : '请稍后重试'}
              onRetry={() => void onRefetchInbounds()}
            />
          ) : assignedSubNodes.length === 0 ? (
            <EmptyState
              className="py-8"
              icon={<ListTree />}
              title={
                !hasPlans
                  ? '未绑定套餐 → 无节点'
                  : !hasActivePlan
                    ? '套餐已过期 / 不可用 → 无节点'
                    : '生效套餐暂未包含订阅节点'
              }
              description={
                !hasPlans
                  ? '请先在下方「用户套餐」卡片中为该用户开通套餐，凭据与订阅节点才会下发。'
                  : !hasActivePlan
                    ? '当前没有处于生效状态的套餐（可能已过期、用尽或暂停），订阅为空且节点无该用户凭据。'
                    : '请前往「套餐」页面为对应套餐勾选订阅节点。'
              }
            />
          ) : (
            <div className="flex flex-col gap-2">
              {assignedSubNodes.map((sn) => {
                const isRangeRelay = sn.kind === 'relay' && sn.mapped_port > 0
                const endpoint =
                  sn.kind === 'relay'
                    ? isRangeRelay
                      ? `转发端口：${sn.relay_node_address || '-'}:${sn.mapped_port}`
                      : `${sn.relay_node_address || '-'}:${sn.forward_port || '-'}`
                    : sn.user_port > 0
                      ? `${sn.node_address || '-'}:${sn.user_port}（独占）`
                      : `${sn.node_address || '-'}:${sn.inbound_port || '范围'}`
                return (
                  <Link
                    key={sn.id}
                    to="/inbounds/$inboundId"
                    params={{ inboundId: String(sn.inbound_id) }}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5 transition-colors hover:bg-accent"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Badge variant={sn.kind === 'direct' ? 'teal' : 'default'} className="text-[11px]">
                        {sn.kind === 'direct' ? '直连' : '中转'}
                      </Badge>
                      <ProtocolBadge protocol={sn.protocol} />
                      <span className="truncate text-[13px] font-semibold text-foreground">
                        {sn.inbound_name || sn.inbound_tag || `#${sn.inbound_id}`}
                      </span>
                      {sn.kind === 'relay' && (
                        <span className="text-[11.5px] text-muted-foreground">
                          经 {sn.relay_node_name || `节点 #${sn.relay_node_id}`}
                        </span>
                      )}
                      {!sn.visible && <Badge variant="warning">全局隐藏</Badge>}
                    </div>
                    <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
                      <span className="whitespace-nowrap">{sn.node_name}</span>
                      <span className="tabular-mono whitespace-nowrap">{endpoint}</span>
                    </div>
                  </Link>
                )
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
