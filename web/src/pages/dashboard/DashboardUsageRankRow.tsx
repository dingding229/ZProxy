import { Link } from '@tanstack/react-router'
import { AlertCircle, RefreshCw } from 'lucide-react'
import type { NodeItem } from '@/api/types/nodes'
import type { SubNodeStatsRange, SubNodeTrafficItem } from '@/api/types/stats'
import type { ServerTrafficItem } from '@/api/traffic'
import { computeBalancedRankLimit, computeSharePct, visibleSubNodes } from '@/lib/dashboard'
import { fmtBytes, fmtPct } from '@/lib/format'
import { getNodeConnectionState } from '@/lib/nodeStatus'
import { countryCodeToFlag, PROTOCOLS, type ProtocolId } from '@/lib/protocols'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'

export interface DashboardUsageRankRowProps {
  range: SubNodeStatsRange
  onRangeChange: (next: SubNodeStatsRange) => void
  nodes: NodeItem[]
  servers: ServerTrafficItem[]
  serversLoading: boolean
  serversError: boolean
  onRetryServers: () => void
  subNodes: SubNodeTrafficItem[]
  subNodesLoading: boolean
  subNodesError: boolean
  onRetrySubNodes: () => void
}

const RANGE_OPTIONS: Array<{ value: SubNodeStatsRange; label: string }> = [
  { value: 'today', label: '今日' },
  { value: '7d', label: '近 7 天' },
  { value: 'month', label: '本月' },
]

function protocolLabel(proto: string): string {
  const key = proto.toLowerCase() as ProtocolId
  return PROTOCOLS[key]?.label ?? proto.toUpperCase()
}

function formatUptimeCompact(uptimeSec: number | undefined): string {
  if (!uptimeSec || uptimeSec <= 0) return '在线'
  const days = Math.floor(uptimeSec / 86400)
  if (days >= 1) return `在线 ${days} 天`
  const hours = Math.floor(uptimeSec / 3600)
  if (hours >= 1) return `在线 ${hours} 小时`
  const mins = Math.max(1, Math.floor(uptimeSec / 60))
  return `在线 ${mins} 分钟`
}

export function DashboardUsageRankRow({
  range,
  onRangeChange,
  nodes,
  servers,
  serversLoading,
  serversError,
  onRetryServers,
  subNodes: allSubNodes,
  subNodesLoading,
  subNodesError,
  onRetrySubNodes,
}: DashboardUsageRankRowProps) {
  // 已隐藏的订阅节点不在概览列出（流量明细页仍可查看其用量）
  const subNodes = visibleSubNodes(allSubNodes)
  const subNodesHasEstimated = subNodes.some((s) => s.estimated)

  const nodeMap = new Map<number, NodeItem>()
  for (const n of nodes) nodeMap.set(n.id, n)

  const serverTrafficById = new Map<number, ServerTrafficItem>()
  for (const s of servers) serverTrafficById.set(s.node_id, s)

  const mergedServers = nodes
    .map((n) => {
      const st = serverTrafficById.get(n.id)
      const up = st
        ? st.nic_tx > 0 || st.nic_rx > 0
          ? st.nic_tx
          : st.proxy_up + st.forward_up
        : 0
      const down = st
        ? st.nic_tx > 0 || st.nic_rx > 0
          ? st.nic_rx
          : st.proxy_down + st.forward_down
        : 0
      const total = st
        ? st.nic_total > 0
          ? st.nic_total
          : st.proxy_total + st.forward_total
        : 0
      return { node: n, up, down, total }
    })
    .sort((a, b) => b.total - a.total || a.node.id - b.node.id)

  // 两边行数均衡上限，避免一侧 10 行、另一侧行数很少导致大块留白
  const displayLimit = computeBalancedRankLimit(mergedServers.length, subNodes.length, 10, 5)
  const grandServerTotal = mergedServers.reduce((acc, s) => acc + s.total, 0)
  const topServers = mergedServers.slice(0, displayLimit)
  const maxServerTotal = Math.max(...topServers.map((s) => s.total), 1)

  const topSubNodes = subNodes.slice(0, displayLimit)
  const maxSubTotal = Math.max(...topSubNodes.map((s) => s.up + s.down), 1)

  return (
    <div className="flex flex-col gap-3" data-overview-row="usage-rank">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <h2 className="m-0 text-[15px] font-semibold tracking-[-0.01em] text-foreground">
            服务器与订阅节点用量
          </h2>
          <span className="text-[12px] text-muted-foreground">
            各展示前 {displayLimit} 项
            {subNodesHasEstimated ? ' · 直连用量按入站减去中转估算' : ''}
          </span>
        </div>
        <SegmentedControl
          value={range}
          onChange={(v) => onRangeChange(v as SubNodeStatsRange)}
          items={RANGE_OPTIONS}
        />
      </div>

      <div
        className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-2"
        data-overview-row-cards="usage-rank"
      >
        {/* 左卡：服务器用量（与右卡保持完全一致的两行行高结构） */}
        <Card className="flex h-full flex-col" data-card="server-usage">
          <CardHeader className="items-start justify-between gap-2 pb-2">
            <div className="min-w-0">
              <CardTitle>服务器用量</CardTitle>
              <CardDescription className="truncate">
                按服务器合计流量排序，点击进入服务器详情
              </CardDescription>
            </div>
            <Link
              to="/traffic"
              search={{ tab: 'servers' }}
              className="shrink-0 whitespace-nowrap text-[12.5px] font-medium text-primary-ink no-underline hover:underline"
            >
              查看全部 →
            </Link>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col pt-2">
            {serversLoading && servers.length === 0 ? (
              <div className="flex flex-col gap-2.5">
                {[0, 1, 2, 3, 4].map((i) => (
                  <Skeleton key={i} className="h-[54px] w-full rounded-[8px]" />
                ))}
              </div>
            ) : serversError && servers.length === 0 ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-2 py-8 text-center text-[12.5px] text-muted-foreground">
                <AlertCircle className="size-5 text-destructive" />
                <span>服务器用量加载失败</span>
                <Button variant="outline" size="xs" onClick={onRetryServers}>
                  <RefreshCw className="size-3" />
                  重试
                </Button>
              </div>
            ) : topServers.length === 0 ? (
              <div className="flex flex-1 items-center justify-center py-8 text-[12.5px] text-muted-foreground">
                暂无服务器流量数据
              </div>
            ) : (
              <div
                className="flex flex-1 flex-col justify-between gap-2"
                data-card-content-end
              >
                {topServers.map((item, idx) => {
                  const state = getNodeConnectionState(item.node)
                  const dotVariant =
                    state === 'online' ? 'success' : state === 'pending' ? 'warning' : 'destructive'
                  const flag = countryCodeToFlag(item.node.effective_country_code)
                  const sharePct = computeSharePct(item.total, grandServerTotal)
                  const barWidth =
                    item.total > 0 ? Math.max(4, Math.round((item.total / maxServerTotal) * 100)) : 0
                  const quotaLimit = item.node.quota?.quota_bytes ?? item.node.quota_bytes ?? 0
                  const quotaUsed = item.node.quota?.used_bytes ?? 0
                  const quotaPct = quotaLimit > 0 ? Math.min(100, (quotaUsed / quotaLimit) * 100) : null
                  const quotaExceeded = Boolean(item.node.quota?.exceeded ?? item.node.quota_exceeded)

                  const secondaryRightText =
                    quotaLimit > 0
                      ? `本周期 ${fmtBytes(quotaUsed)} / ${fmtBytes(quotaLimit)}`
                      : state === 'online'
                        ? formatUptimeCompact(item.node.status?.uptime)
                        : state === 'pending'
                          ? '等待接入'
                          : '已离线'

                  return (
                    <Link
                      key={item.node.id}
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(item.node.id) }}
                      className="group flex flex-col gap-1.5 rounded-[8px] px-2.5 py-2 text-inherit no-underline transition-colors hover:bg-muted/60"
                    >
                      <div className="flex min-h-[20px] items-center justify-between gap-2 text-[12.5px]">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span className="tabular-mono w-5 shrink-0 text-[11.5px] font-semibold text-muted-foreground">
                            {idx + 1}
                          </span>
                          <StatusDot variant={dotVariant} />
                          <span className="truncate font-medium text-foreground group-hover:text-primary-ink">
                            {flag ? `${flag} ` : ''}
                            {item.node.name}
                          </span>
                          {quotaPct !== null && (
                            <Badge
                              variant={
                                quotaExceeded
                                  ? 'destructive'
                                  : quotaPct >= 80
                                    ? 'warning'
                                    : 'default'
                              }
                              className="shrink-0 text-[10px]"
                            >
                              额度 {fmtPct(quotaPct)}
                            </Badge>
                          )}
                        </div>
                        <div className="tabular-mono flex shrink-0 items-center gap-2 text-[12px]">
                          <span className="hidden text-[11px] text-muted-foreground sm:inline">
                            ↑{fmtBytes(item.up)} / ↓{fmtBytes(item.down)}
                          </span>
                          <span className="font-semibold text-foreground">
                            {fmtBytes(item.total)}
                          </span>
                          <span className="w-11 text-right text-[11px] text-muted-foreground">
                            {grandServerTotal > 0 ? fmtPct(sharePct) : '—'}
                          </span>
                        </div>
                      </div>
                      <div className="flex h-4 items-center justify-between gap-2">
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                          <div
                            className="h-full rounded-full bg-primary transition-all"
                            style={{ width: `${barWidth}%` }}
                          />
                        </div>
                        <span className="tabular-mono shrink-0 text-[11px] leading-4 text-muted-foreground">
                          {secondaryRightText}
                        </span>
                      </div>
                    </Link>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>

        {/* 右卡：订阅节点用量 */}
        <Card className="flex h-full flex-col" data-card="sub-node-usage">
          <CardHeader className="items-start justify-between gap-2 pb-2">
            <div className="min-w-0">
              <CardTitle>订阅节点用量</CardTitle>
              <CardDescription className="truncate">
                直连与中转去重口径，点击进入入站或转发详情
              </CardDescription>
            </div>
            <Link
              to="/traffic"
              search={{ tab: 'inbounds' }}
              className="shrink-0 whitespace-nowrap text-[12.5px] font-medium text-primary-ink no-underline hover:underline"
            >
              查看全部 →
            </Link>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col pt-2">
            {subNodesLoading && subNodes.length === 0 ? (
              <div className="flex flex-col gap-2.5">
                {[0, 1, 2, 3, 4].map((i) => (
                  <Skeleton key={i} className="h-[54px] w-full rounded-[8px]" />
                ))}
              </div>
            ) : subNodesError && subNodes.length === 0 ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-2 py-8 text-center text-[12.5px] text-muted-foreground">
                <AlertCircle className="size-5 text-destructive" />
                <span>订阅节点用量加载失败</span>
                <Button variant="outline" size="xs" onClick={onRetrySubNodes}>
                  <RefreshCw className="size-3" />
                  重试
                </Button>
              </div>
            ) : topSubNodes.length === 0 ? (
              <div className="flex flex-1 items-center justify-center py-8 text-[12.5px] text-muted-foreground">
                该时间范围内暂无订阅节点流量
              </div>
            ) : (
              <div
                className="flex flex-1 flex-col justify-between gap-2"
                data-card-content-end
              >
                {topSubNodes.map((sn, idx) => {
                  const total = sn.up + sn.down
                  const barWidth =
                    total > 0 ? Math.max(4, Math.round((total / maxSubTotal) * 100)) : 0
                  const landingNode = nodeMap.get(sn.landing_node_id)
                  const landingFlag = landingNode
                    ? countryCodeToFlag(landingNode.effective_country_code)
                    : ''
                  const isRelay = sn.kind === 'relay' && sn.forward_id && sn.forward_id > 0

                  const rowInner = (
                    <>
                      <div className="flex min-h-[20px] items-center justify-between gap-2 text-[12.5px]">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span className="tabular-mono w-5 shrink-0 text-[11.5px] font-semibold text-muted-foreground">
                            {idx + 1}
                          </span>
                          <span className="truncate font-medium text-foreground group-hover:text-primary-ink">
                            {sn.display_name}
                          </span>
                          <Badge
                            variant={
                              sn.kind === 'relay'
                                ? 'info'
                                : sn.kind === 'external'
                                  ? 'warning'
                                  : 'default'
                            }
                            className="shrink-0 text-[10px]"
                          >
                            {sn.kind === 'relay'
                              ? '中转'
                              : sn.kind === 'external'
                                ? '外部'
                                : '直连'}
                          </Badge>
                          <Badge
                            variant="default"
                            className="hidden shrink-0 text-[10px] sm:inline-flex"
                          >
                            {protocolLabel(sn.protocol)}
                          </Badge>
                          {sn.disabled && (
                            <Badge variant="destructive" className="shrink-0 text-[10px]">
                              已停用
                            </Badge>
                          )}
                        </div>
                        <div className="tabular-mono flex shrink-0 items-center gap-2 text-[12px]">
                          {sn.kind === 'external' ? (
                            <span className="text-[11px] font-normal text-muted-foreground">
                              {sn.merged_target === 'relay'
                                ? '与该中转合并统计'
                                : '与直连合并统计'}
                            </span>
                          ) : (
                            <>
                              <span className="hidden text-[11px] text-muted-foreground md:inline">
                                ↑{fmtBytes(sn.up)} / ↓{fmtBytes(sn.down)}
                              </span>
                              <span className="font-semibold text-foreground">
                                {fmtBytes(total)}
                              </span>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="flex h-4 items-center justify-between gap-2">
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                          <div
                            className="h-full rounded-full bg-chart-down transition-all"
                            style={{ width: `${barWidth}%` }}
                          />
                        </div>
                        <span className="shrink-0 text-[11px] leading-4 text-muted-foreground">
                          落地：{landingFlag ? `${landingFlag} ` : ''}
                          {sn.landing_node_name}
                        </span>
                      </div>
                    </>
                  )

                  if (isRelay) {
                    return (
                      <Link
                        key={sn.id}
                        to="/forwards/$forwardId"
                        params={{ forwardId: String(sn.forward_id) }}
                        className="group flex flex-col gap-1.5 rounded-[8px] px-2.5 py-2 text-inherit no-underline transition-colors hover:bg-muted/60"
                      >
                        {rowInner}
                      </Link>
                    )
                  }
                  return (
                    <Link
                      key={sn.id}
                      to="/inbounds/$inboundId"
                      params={{ inboundId: String(sn.inbound_id) }}
                      className="group flex flex-col gap-1.5 rounded-[8px] px-2.5 py-2 text-inherit no-underline transition-colors hover:bg-muted/60"
                    >
                      {rowInner}
                    </Link>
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
