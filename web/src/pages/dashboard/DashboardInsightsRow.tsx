import { Link } from '@tanstack/react-router'
import { AlertCircle, Plus, RefreshCw } from 'lucide-react'
import type {
  ExpiryAndQuotaEntry,
  NodeProbeQualitySummary,
  ProbeTargetQualityRow,
  ProtocolShareItem,
} from '@/lib/dashboard'
import { fmtBytes, fmtPct } from '@/lib/format'
import { PROTOCOLS, type ProtocolId } from '@/lib/protocols'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

export interface DashboardInsightsRowProps {
  protocolShares: ProtocolShareItem[]
  protocolLoading: boolean
  probeSummaries: NodeProbeQualitySummary[]
  probeTargetRows: ProbeTargetQualityRow[]
  probeTargetCount: number
  probeLoading: boolean
  probeError: boolean
  onRetryProbe: () => void
  expiryEntries: ExpiryAndQuotaEntry[]
  expiryLoading: boolean
}

function protocolMeta(proto: string): { label: string; color: string } {
  const key = proto.toLowerCase() as ProtocolId
  const meta = PROTOCOLS[key]
  if (meta) return { label: meta.label, color: meta.color }
  return { label: proto.toUpperCase(), color: 'var(--color-primary)' }
}

export function DashboardInsightsRow({
  protocolShares,
  protocolLoading,
  probeSummaries,
  probeTargetRows,
  probeTargetCount,
  probeLoading,
  probeError,
  onRetryProbe,
  expiryEntries,
  expiryLoading,
}: DashboardInsightsRowProps) {
  // 节点少（<=2）且存在多条探测目标记录时，改为按「节点 × 探测目标」逐条展开
  const useTargetBreakdown =
    probeSummaries.length <= 2 && probeTargetRows.length > probeSummaries.length
  const effectiveProbeCount = useTargetBreakdown
    ? Math.min(probeTargetRows.length, 6)
    : Math.min(probeSummaries.length, 6)

  const showProtocol = protocolLoading || protocolShares.length > 0
  const showProbe =
    probeLoading ||
    probeError ||
    effectiveProbeCount > 0 ||
    probeTargetCount === 0
  const showExpiry = expiryLoading || expiryEntries.length > 0

  const visibleCount = [showProtocol, showProbe, showExpiry].filter(Boolean).length
  if (visibleCount === 0) return null

  const gridColsClass =
    visibleCount === 3
      ? 'grid-cols-1 lg:grid-cols-3'
      : visibleCount === 2
        ? 'grid-cols-1 lg:grid-cols-2'
        : 'grid-cols-1'

  // 当同排其他卡条目很少（如单节点场景）时收敛「即将到期与额度」高度并启用卡内滚动，避免旁边两张卡留白
  const otherCardCounts: number[] = []
  if (showProtocol && !protocolLoading) otherCardCounts.push(Math.min(protocolShares.length, 6))
  if (showProbe && !probeLoading && !probeError && effectiveProbeCount > 0) {
    otherCardCounts.push(effectiveProbeCount)
  }
  const minOtherCount = otherCardCounts.length > 0 ? Math.min(...otherCardCounts) : 6
  const compactRow = minOtherCount <= 2
  // 条目数跟随同排较多的一张卡（至少 4 条），避免把整行撑高导致旁边卡片行距过大。
  const maxOtherCount = otherCardCounts.length > 0 ? Math.max(...otherCardCounts) : 6
  const visibleExpiry = expiryEntries.slice(0, Math.min(6, Math.max(4, maxOtherCount)))
  const expiryNeedsScroll = compactRow && visibleExpiry.length > 2

  const isRichProtocolMode = protocolShares.length > 0 && protocolShares.length <= 2

  return (
    <div
      className={`grid items-stretch gap-4 ${gridColsClass}`}
      data-overview-row="insights"
      data-overview-row-cards="insights"
    >
      {/* 卡 1：协议用量占比 */}
      {showProtocol && (
        <Card className="flex h-full flex-col" data-card="protocol-share">
          <CardHeader className="items-start justify-between gap-2 pb-2">
            <div className="min-w-0">
              <CardTitle>协议用量占比</CardTitle>
              <CardDescription className="truncate">当前统计范围订阅节点协议汇总</CardDescription>
            </div>
            <Link
              to="/inbounds"
              className="shrink-0 whitespace-nowrap text-[12.5px] font-medium text-primary-ink no-underline hover:underline"
            >
              入站管理 →
            </Link>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col pt-2">
            {protocolLoading && protocolShares.length === 0 ? (
              <div className="flex flex-1 flex-col justify-between gap-2.5">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-8 w-full rounded-[6px]" />
                ))}
              </div>
            ) : isRichProtocolMode ? (
              <div
                className="flex flex-1 flex-col justify-between gap-3"
                data-card-content-end
              >
                {/* 1–2 个协议时的总构成条 */}
                <div>
                  <div className="mb-1.5 flex items-center justify-between text-[11.5px] text-muted-foreground">
                    <span>协议流量构成</span>
                    <span className="tabular-mono">
                      共 {fmtBytes(protocolShares.reduce((s, x) => s + x.bytes, 0))}
                    </span>
                  </div>
                  <div className="flex h-2.5 w-full gap-0.5 overflow-hidden rounded-full bg-muted">
                    {protocolShares.map((item) => {
                      const meta = protocolMeta(item.protocol)
                      return (
                        <div
                          key={item.protocol}
                          className="h-full transition-all"
                          style={{
                            width: `${Math.max(4, item.sharePct)}%`,
                            backgroundColor: meta.color,
                          }}
                        />
                      )
                    })}
                  </div>
                </div>

                {/* 每协议详细卡片：含节点数、上行、下行、合计 */}
                <div className="flex flex-1 flex-col justify-between gap-2.5">
                  {protocolShares.map((item) => {
                    const meta = protocolMeta(item.protocol)
                    return (
                      <div
                        key={item.protocol}
                        className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/25 px-3 py-2.5"
                      >
                        <div className="flex items-center justify-between gap-2 text-[12.5px]">
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className="inline-block size-2.5 shrink-0 rounded-full"
                              style={{ backgroundColor: meta.color }}
                            />
                            <span className="truncate font-semibold text-foreground">
                              {meta.label}
                            </span>
                            <Badge variant="default" className="shrink-0 text-[10px]">
                              {item.count} 个节点
                            </Badge>
                          </div>
                          <span className="tabular-mono shrink-0 text-[12px]">
                            <span className="font-semibold text-foreground">
                              {fmtBytes(item.bytes)}
                            </span>{' '}
                            <span className="text-muted-foreground">
                              ({fmtPct(item.sharePct)})
                            </span>
                          </span>
                        </div>
                        <div className="tabular-mono flex items-center justify-between gap-2 text-[11.5px] text-muted-foreground">
                          <span className="text-chart-up">↑ 上行 {fmtBytes(item.up)}</span>
                          <span className="text-chart-down">↓ 下行 {fmtBytes(item.down)}</span>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>
            ) : (
              <div
                className="flex flex-1 flex-col justify-between gap-2.5"
                data-card-content-end
              >
                {protocolShares.slice(0, 6).map((item) => {
                  const meta = protocolMeta(item.protocol)
                  const widthPct = Math.max(4, Math.round(item.sharePct))
                  return (
                    <div key={item.protocol} className="flex flex-col gap-1.5">
                      <div className="flex items-center justify-between gap-2 text-[12.5px]">
                        <span className="flex items-center gap-1.5 font-medium text-foreground">
                          <span
                            className="inline-block size-2 shrink-0 rounded-full"
                            style={{ backgroundColor: meta.color }}
                          />
                          {meta.label}
                          <span className="text-[11px] font-normal text-muted-foreground">
                            ({item.count})
                          </span>
                        </span>
                        <span className="tabular-mono text-[12px] text-muted-foreground">
                          <span className="font-semibold text-foreground">
                            {fmtBytes(item.bytes)}
                          </span>{' '}
                          ({fmtPct(item.sharePct)})
                        </span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className="h-full rounded-full transition-all"
                          style={{
                            width: `${widthPct}%`,
                            backgroundColor: meta.color,
                          }}
                        />
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* 卡 2：线路质量 */}
      {showProbe && (
        <Card className="flex h-full flex-col" data-card="probe-quality">
          <CardHeader className="items-start justify-between gap-2 pb-2">
            <div className="min-w-0">
              <CardTitle>线路质量</CardTitle>
              <CardDescription className="truncate">平均延迟与丢包，最差优先</CardDescription>
            </div>
            <Link
              to="/probes"
              className="shrink-0 whitespace-nowrap text-[12.5px] font-medium text-primary-ink no-underline hover:underline"
            >
              探测矩阵 →
            </Link>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col pt-2">
            {probeLoading && effectiveProbeCount === 0 ? (
              <div className="flex flex-1 flex-col justify-between gap-2.5">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-9 w-full rounded-[6px]" />
                ))}
              </div>
            ) : probeError && effectiveProbeCount === 0 ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-2 py-6 text-center text-[12.5px] text-muted-foreground">
                <AlertCircle className="size-5 text-destructive" />
                <span>线路质量数据加载失败</span>
                <Button variant="outline" size="xs" onClick={onRetryProbe}>
                  <RefreshCw className="size-3" />
                  重试
                </Button>
              </div>
            ) : probeTargetCount === 0 ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-2.5 py-6 text-center">
                <p className="m-0 text-[12.5px] text-muted-foreground">
                  尚未配置探测目标，添加后将定期汇总各节点延迟与丢包率。
                </p>
                <Link
                  to="/probes"
                  className="inline-flex items-center gap-1 rounded-[7px] border border-border bg-card px-3 py-1.5 text-[12.5px] font-medium text-foreground no-underline transition-colors hover:bg-muted"
                >
                  <Plus className="size-3.5" />
                  添加探测目标
                </Link>
              </div>
            ) : effectiveProbeCount === 0 ? (
              <div className="flex flex-1 items-center justify-center py-6 text-[12.5px] text-muted-foreground">
                已配置 {probeTargetCount} 个探测目标，等待节点上报探测结果…
              </div>
            ) : useTargetBreakdown ? (
              <div
                className="flex flex-1 flex-col justify-between gap-2"
                data-card-content-end
              >
                {probeTargetRows.slice(0, 6).map((item) => {
                  const lossVariant =
                    item.lossPct >= 10
                      ? 'destructive'
                      : item.lossPct >= 2 || item.avgMs >= 250
                        ? 'warning'
                        : 'success'
                  return (
                    <Link
                      key={item.key}
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(item.nodeId) }}
                      className="flex items-center justify-between gap-2 rounded-[7px] px-2.5 py-2 text-[12.5px] text-inherit no-underline transition-colors hover:bg-muted/60"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">
                          {item.nodeName} → {item.targetName}
                        </div>
                        <div className="text-[11px] text-muted-foreground">单目标探测结果</div>
                      </div>
                      <div className="tabular-mono flex shrink-0 items-center gap-2">
                        <span className="text-[12px] font-semibold text-foreground">
                          {Math.round(item.avgMs)} ms
                        </span>
                        <Badge variant={lossVariant} className="text-[10.5px]">
                          丢包 {item.lossPct.toFixed(1)}%
                        </Badge>
                      </div>
                    </Link>
                  )
                })}
              </div>
            ) : (
              <div
                className="flex flex-1 flex-col justify-between gap-2"
                data-card-content-end
              >
                {probeSummaries.slice(0, 6).map((item) => {
                  const lossVariant =
                    item.lossPct >= 10
                      ? 'destructive'
                      : item.lossPct >= 2 || item.avgMs >= 250
                        ? 'warning'
                        : 'success'
                  return (
                    <Link
                      key={item.nodeId}
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(item.nodeId) }}
                      className="flex items-center justify-between gap-2 rounded-[7px] px-2.5 py-2 text-[12.5px] text-inherit no-underline transition-colors hover:bg-muted/60"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">{item.nodeName}</div>
                        <div className="text-[11px] text-muted-foreground">
                          {item.targetCount} 个目标均值
                        </div>
                      </div>
                      <div className="tabular-mono flex shrink-0 items-center gap-2">
                        <span className="text-[12px] font-semibold text-foreground">
                          {Math.round(item.avgMs)} ms
                        </span>
                        <Badge variant={lossVariant} className="text-[10.5px]">
                          丢包 {item.lossPct.toFixed(1)}%
                        </Badge>
                      </div>
                    </Link>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* 卡 3：即将到期与额度 */}
      {showExpiry && (
        <Card className="flex h-full flex-col" data-card="expiry-quota">
          <CardHeader className="items-start justify-between gap-2 pb-2">
            <div className="min-w-0">
              <CardTitle>即将到期与额度</CardTitle>
              <CardDescription className="truncate">套餐剩余、节点额度重置与证书</CardDescription>
            </div>
            <Link
              to="/users"
              className="shrink-0 whitespace-nowrap text-[12.5px] font-medium text-primary-ink no-underline hover:underline"
            >
              用户管理 →
            </Link>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col pt-2">
            {expiryLoading && visibleExpiry.length === 0 ? (
              <div className="flex flex-1 flex-col justify-between gap-2.5">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-9 w-full rounded-[6px]" />
                ))}
              </div>
            ) : expiryNeedsScroll ? (
              <div className="relative flex-1" data-card-content-end>
                <div className="flex max-h-[152px] flex-col gap-2 overflow-y-auto pb-5 pr-0.5">
                  {visibleExpiry.map((item) => {
                    const badgeVariant =
                      item.severity === 'critical'
                        ? 'destructive'
                        : item.severity === 'warning'
                          ? 'warning'
                          : 'default'
                    return (
                      <Link
                        key={item.key}
                        to={item.to}
                        params={item.params}
                        className="flex shrink-0 items-center justify-between gap-2 rounded-[7px] px-2.5 py-2 text-[12.5px] text-inherit no-underline transition-colors hover:bg-muted/60"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-medium text-foreground">{item.title}</div>
                          <div className="truncate text-[11px] text-muted-foreground">
                            {item.subtitle}
                          </div>
                        </div>
                        <Badge variant={badgeVariant} className="shrink-0 text-[10.5px]">
                          {item.badgeText}
                        </Badge>
                      </Link>
                    )
                  })}
                </div>
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-x-0 bottom-0 h-6 bg-gradient-to-t from-card via-card/85 to-transparent"
                />
              </div>
            ) : (
              <div
                className="flex flex-1 flex-col justify-between gap-2"
                data-card-content-end
              >
                {visibleExpiry.map((item) => {
                  const badgeVariant =
                    item.severity === 'critical'
                      ? 'destructive'
                      : item.severity === 'warning'
                        ? 'warning'
                        : 'default'
                  return (
                    <Link
                      key={item.key}
                      to={item.to}
                      params={item.params}
                      className="flex items-center justify-between gap-2 rounded-[7px] px-2.5 py-2 text-[12.5px] text-inherit no-underline transition-colors hover:bg-muted/60"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">{item.title}</div>
                        <div className="truncate text-[11px] text-muted-foreground">
                          {item.subtitle}
                        </div>
                      </div>
                      <Badge variant={badgeVariant} className="shrink-0 text-[10.5px]">
                        {item.badgeText}
                      </Badge>
                    </Link>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}
