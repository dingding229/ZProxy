import { useEffect, useMemo, useState } from 'react'
import { useAllInbounds } from '@/api/inbounds'
import { useNodes } from '@/api/nodes'
import { useStatsTraffic, useStatsTrafficGrouped } from '@/api/stats'
import type { SubNode } from '@/api/subNodes'
import { fmtTime } from '@/lib/format'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { CategoryBarChart, type CategoryBarItem } from '@/components/charts/CategoryBarChart'
import {
  resolveInboundCategoryLabel,
  type InboundDisplayMeta,
} from '@/components/charts/category-bar-utils'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { UserAssignedSubNodesCard } from './UserAssignedSubNodesCard'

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

  const inboundsQ = useAllInbounds()
  const nodesQ = useNodes()

  const inboundMetaById = useMemo(() => {
    const nodeNameById = new Map<number, string>()
    for (const n of nodesQ.data ?? []) {
      nodeNameById.set(n.id, n.name)
    }
    const map = new Map<number, InboundDisplayMeta>()
    for (const ib of inboundsQ.data?.inbounds ?? []) {
      map.set(ib.id, {
        name: ib.name,
        tag: ib.tag,
        node_name: ib.node_name || nodeNameById.get(ib.node_id) || '',
      })
    }
    return map
  }, [inboundsQ.data?.inbounds, nodesQ.data])

  const groupedCategoryItems = useMemo<CategoryBarItem[]>(() => {
    const series = groupedTrafficQ.data?.series ?? []
    if (!series.length) return []
    return series.map((s) => {
      let up = 0
      let down = 0
      for (const pt of s.points) {
        up += pt.up
        down += pt.down
      }
      if (chartMode === 'inbound') {
        const resolved = resolveInboundCategoryLabel(s.key, s.label, inboundMetaById)
        return {
          key: s.key,
          label: resolved.label,
          sublabel: resolved.sublabel,
          up,
          down,
        }
      }
      return {
        key: s.key,
        label: s.label,
        up,
        down,
      }
    })
  }, [groupedTrafficQ.data?.series, chartMode, inboundMetaById])

  const trafficLoading = chartMode === 'total' ? totalTrafficQ.isLoading : groupedTrafficQ.isLoading
  const trafficError = chartMode === 'total' ? totalTrafficQ.isError : groupedTrafficQ.isError
  const trafficErrObj = chartMode === 'total' ? totalTrafficQ.error : groupedTrafficQ.error

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card className="h-full lg:min-h-[360px]">
        <CardHeader>
          <div>
            <CardTitle>流量分布</CardTitle>
            <CardDescription>
              {range === '24h' ? '过去 24 小时' : '过去 30 天'}
              {chartMode === 'inbound'
                ? ' · 按入站堆叠'
                : chartMode === 'node'
                  ? ' · 按服务器堆叠'
                  : ' · 总趋势'}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              value={chartMode}
              onChange={setChartMode}
              items={[
                { value: 'inbound', label: '按入站' },
                { value: 'node', label: '按服务器' },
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
            <CategoryBarChart
              items={groupedCategoryItems}
              ariaLabel={chartMode === 'inbound' ? '按入站流量分布' : '按服务器流量分布'}
              emptyText={
                range === '24h' ? '过去 24 小时暂无分组流量记录' : '过去 30 天暂无分组流量记录'
              }
            />
          )}
        </CardContent>
      </Card>

      <UserAssignedSubNodesCard
        assignedSubNodes={assignedSubNodes}
        hasPlans={hasPlans}
        hasActivePlan={hasActivePlan}
        inboundsLoading={inboundsLoading}
        inboundsError={inboundsError}
        inboundsErrorObj={inboundsErrorObj}
        onRefetchInbounds={onRefetchInbounds}
      />
    </div>
  )
}
