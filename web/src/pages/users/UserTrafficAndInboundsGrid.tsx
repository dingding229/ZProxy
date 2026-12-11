import { useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Inbox } from 'lucide-react'
import { useStatsTraffic, useStatsTrafficGrouped } from '@/api/stats'
import { fmtTime } from '@/lib/format'
import { getInboundDisplayName } from '@/lib/protocols'
import { getInboundPortRange, isPortRangeInbound } from '@/lib/relays'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { BarChart } from '@/components/charts/BarChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import type { AssignedUserInbound } from './useUserAssignedInbounds'

type TrafficRange = '24h' | '30d'
type TrafficChartMode = 'total' | 'inbound' | 'node'

export function UserTrafficAndInboundsGrid({
  userId,
  assignedInbounds,
  hasPlans,
  inboundsLoading,
  inboundsError,
  inboundsErrorObj,
  onRefetchInbounds,
}: {
  userId: number
  assignedInbounds: AssignedUserInbound[]
  hasPlans: boolean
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
            <CardTitle>所属入站（{assignedInbounds.length}）</CardTitle>
            <CardDescription>
              {hasPlans
                ? '该用户已分配套餐，可访问入站由生效中套餐的入站列表决定'
                : '通过跨节点入站列表实时汇总该用户可访问的入站'}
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
              title="加载入站列表失败"
              message={inboundsErrorObj instanceof Error ? inboundsErrorObj.message : '请稍后重试'}
              onRetry={() => void onRefetchInbounds()}
            />
          ) : assignedInbounds.length === 0 ? (
            <EmptyState
              className="py-8"
              icon={<Inbox />}
              title={hasPlans ? '暂无生效套餐可用入站' : '暂未关联任何入站'}
              description={
                hasPlans
                  ? '当前没有处于生效状态的套餐包含可用入站（套餐可能已暂停、到期或超额）。'
                  : '在入站配置中勾选该用户（或设为全部用户）后，凭据会自动下发。'
              }
            />
          ) : (
            <div className="flex flex-col gap-2">
              {assignedInbounds.map(({ nodeId, nodeName, inbound, planNames }) => {
                const assignedPort = inbound.user_ports?.find((up) => up.user_id === userId)
                const portRange = isPortRangeInbound(inbound)
                const pr = getInboundPortRange(inbound)
                const portText = assignedPort
                  ? `:${assignedPort.port}（独占）`
                  : portRange
                    ? '每用户端口'
                    : `:${inbound.port}`
                const relayMappings = (inbound.relays ?? [])
                  .map((rf) => {
                    if (pr) {
                      if (!assignedPort) return null
                      const mapped = rf.port + (assignedPort.port - pr.start)
                      if (mapped < 1 || mapped > 65535) return null
                      return { id: rf.forward_id, nodeName: rf.node_name, port: mapped }
                    }
                    return { id: rf.forward_id, nodeName: rf.node_name, port: rf.port }
                  })
                  .filter((x): x is { id: number; nodeName: string; port: number } => x !== null)
                return (
                  <Link
                    key={`${nodeId}-${inbound.id}`}
                    to="/inbounds/$inboundId"
                    params={{ inboundId: String(inbound.id) }}
                    className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5 transition-colors hover:bg-accent"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <span
                          className="truncate text-[13px] font-semibold text-foreground"
                          title={`${getInboundDisplayName(inbound)}（${inbound.tag}）`}
                        >
                          {getInboundDisplayName(inbound)}
                        </span>
                        {inbound.name && inbound.name.trim() !== inbound.tag && (
                          <span className="tabular-mono hidden text-[11px] text-muted-foreground sm:inline">
                            {inbound.tag}
                          </span>
                        )}
                        <ProtocolBadge protocol={inbound.protocol} />
                        {!inbound.enabled && <Badge variant="default">已停用</Badge>}
                      </div>
                      <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
                        <span className="whitespace-nowrap">{nodeName}</span>
                        <span className="tabular-mono whitespace-nowrap">{portText}</span>
                        {planNames.length > 0 ? (
                          <Badge variant="teal" title={`授权套餐：${planNames.join('、')}`}>
                            套餐 · {planNames[0]}
                            {planNames.length > 1 ? ` +${planNames.length - 1}` : ''}
                          </Badge>
                        ) : (
                          <Badge variant={inbound.all_users ? 'teal' : 'default'}>
                            {inbound.all_users ? '全部用户' : '指定用户'}
                          </Badge>
                        )}
                      </div>
                    </div>
                    {relayMappings.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                        <span>转发端口：</span>
                        {relayMappings.map((rm) => (
                          <span
                            key={rm.id}
                            className="tabular-mono rounded border border-border bg-card px-1.5 py-0.5 text-foreground-secondary"
                          >
                            {rm.nodeName} :{rm.port}
                          </span>
                        ))}
                      </div>
                    )}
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
