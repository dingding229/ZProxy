import { useMemo } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertCircle, Plus, RefreshCw } from 'lucide-react'
import type { SubNodeTrafficItem } from '@/api/types/stats'
import {
  allocateProtocolBreakdownRows,
  computeInsightsRowLimit,
  computeSharePct,
  visibleSubNodes,
  type ExpiryAndQuotaEntry,
  type NodeProbeQualitySummary,
  type ProbeTargetQualityRow,
  type ProtocolShareItem,
} from '@/lib/dashboard'
import { fmtBytes, fmtPct } from '@/lib/format'
import { PROTOCOLS, type ProtocolId } from '@/lib/protocols'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

export interface DashboardInsightsRowProps {
  protocolShares: ProtocolShareItem[]
  subNodes?: SubNodeTrafficItem[]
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
  subNodes = [],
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
  const availableProbeCount = useTargetBreakdown ? probeTargetRows.length : probeSummaries.length
  const availableExpiryCount = expiryEntries.length

  // 线路质量与即将到期额度共用统一行数上限 K（3–6；仅单卡时取自身条数最多 6）
  const rowLimitK = computeInsightsRowLimit(availableProbeCount, availableExpiryCount)
  const visibleProbeTargetRows = probeTargetRows.slice(
    0,
    Math.min(probeTargetRows.length, rowLimitK),
  )
  const visibleProbeSummaries = probeSummaries.slice(0, Math.min(probeSummaries.length, rowLimitK))
  const effectiveProbeCount = useTargetBreakdown
    ? visibleProbeTargetRows.length
    : visibleProbeSummaries.length
  const visibleExpiry = expiryEntries.slice(0, Math.min(expiryEntries.length, rowLimitK))

  const showProtocol = protocolLoading || protocolShares.length > 0
  const showProbe =
    probeLoading ||
    probeError ||
    effectiveProbeCount > 0 ||
    probeTargetCount === 0
  const showExpiry = expiryLoading || expiryEntries.length > 0

  const visibleCount = [showProtocol, showProbe, showExpiry].filter(Boolean).length

  const isRichProtocolMode = protocolShares.length > 0 && protocolShares.length <= 3

  // 协议较少（1–3 个）时，仅列未隐藏订阅节点按用量降序展示；协议总量仍包含隐藏节点
  const visibleSubNodesByProtocol = useMemo(() => {
    const grouped = new Map<string, SubNodeTrafficItem[]>()
    for (const sn of visibleSubNodes(subNodes)) {
      const key = (sn.protocol || 'unknown').toLowerCase()
      const total = sn.up + sn.down
      if (total <= 0) continue
      const list = grouped.get(key)
      if (list) list.push(sn)
      else grouped.set(key, [sn])
    }
    for (const list of grouped.values()) {
      list.sort((a, b) => b.up + b.down - (a.up + a.down) || a.id - b.id)
    }
    return grouped
  }, [subNodes])

  const protocolRowAllocations = useMemo(() => {
    if (!isRichProtocolMode) return []
    const caps = protocolShares.map(
      (s) => visibleSubNodesByProtocol.get(s.protocol.toLowerCase())?.length ?? 0,
    )
    return allocateProtocolBreakdownRows(caps, rowLimitK)
  }, [isRichProtocolMode, protocolShares, visibleSubNodesByProtocol, rowLimitK])

  if (visibleCount === 0) return null

  const gridColsClass =
    visibleCount === 3
      ? 'grid-cols-1 lg:grid-cols-3'
      : visibleCount === 2
        ? 'grid-cols-1 lg:grid-cols-2'
        : 'grid-cols-1'

  const totalAllocatedSubRows = protocolRowAllocations.reduce((sum, n) => sum + n, 0)
  // 数据充足时将少量剩余高度均匀分摊到行内边距；数据稀疏（仅一两条）时从顶部自然排列不拉伸
  const distributeProbeSpace = effectiveProbeCount >= 3
  const distributeExpirySpace = visibleExpiry.length >= 3
  const distributeRichProtocolSpace =
    (protocolShares.length >= 2 || totalAllocatedSubRows >= 3) &&
    (effectiveProbeCount >= 3 || visibleExpiry.length >= 3 || totalAllocatedSubRows >= 3)

  const compactRichBlock = rowLimitK <= 3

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
              <div className="flex flex-1 flex-col gap-2.5">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-8 w-full rounded-[6px]" />
                ))}
              </div>
            ) : isRichProtocolMode ? (
              <div
                className={`flex flex-1 flex-col ${compactRichBlock ? 'gap-1.5' : 'gap-2.5'}`}
                data-card-content-end
              >
                {/* 1–3 个协议时的总构成条 */}
                <div>
                  <div
                    className={`flex items-center justify-between text-[11.5px] text-muted-foreground ${
                      compactRichBlock ? 'mb-1' : 'mb-1.5'
                    }`}
                  >
                    <span>协议流量构成</span>
                    <span className="tabular-mono">
                      共 {fmtBytes(protocolShares.reduce((s, x) => s + x.bytes, 0))}
                    </span>
                  </div>
                  <div className="flex h-2 w-full gap-0.5 overflow-hidden rounded-full bg-muted">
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

                {/* 每协议详细块：含总量、上下行及未隐藏订阅节点用量明细 */}
                <div className={`flex flex-1 flex-col ${compactRichBlock ? 'gap-1' : 'gap-1.5'}`}>
                  {protocolShares.map((item, protoIdx) => {
                    const meta = protocolMeta(item.protocol)
                    const rowLimit = protocolRowAllocations[protoIdx] ?? 0
                    const subList = (
                      visibleSubNodesByProtocol.get(item.protocol.toLowerCase()) ?? []
                    ).slice(0, rowLimit)
                    return (
                      <div
                        key={item.protocol}
                        data-protocol-block={item.protocol}
                        className={`flex flex-col rounded-[8px] border border-border bg-muted/25 px-3 ${
                          compactRichBlock ? 'gap-0.5 py-1' : 'gap-1.5 py-2'
                        } ${distributeRichProtocolSpace ? 'flex-1 justify-center' : ''}`}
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
                              {item.count} 个订阅节点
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
                        <div className="tabular-mono flex items-center justify-between gap-2 text-[11px] leading-tight text-muted-foreground">
                          <span className="text-chart-up">↑ 上行 {fmtBytes(item.up)}</span>
                          <span className="text-chart-down">↓ 下行 {fmtBytes(item.down)}</span>
                        </div>

                        {subList.length > 0 && (
                          <div
                            className={`flex flex-1 flex-col gap-0.5 border-t border-border/70 ${
                              compactRichBlock ? 'mt-0.5 pt-0.5' : 'mt-0.5 pt-1.5'
                            }`}
                          >
                            {subList.map((sn) => {
                              const total = sn.up + sn.down
                              const pctInProto = computeSharePct(total, item.bytes)
                              const isRelay =
                                sn.kind === 'relay' && sn.forward_id && sn.forward_id > 0
                              const inner = (
                                <>
                                  <span
                                    className="min-w-0 truncate text-[12px] text-foreground-secondary group-hover:text-primary-ink"
                                    title={sn.display_name}
                                  >
                                    {sn.display_name}
                                  </span>
                                  <span className="tabular-mono shrink-0 text-[11.5px] text-muted-foreground">
                                    {sn.kind === 'external' ? (
                                      <span>
                                        {sn.merged_target === 'relay'
                                          ? '与该中转合并统计'
                                          : '与直连合并统计'}
                                      </span>
                                    ) : (
                                      <>
                                        <span className="font-medium text-foreground">
                                          {fmtBytes(total)}
                                        </span>{' '}
                                        <span>({fmtPct(pctInProto)})</span>
                                      </>
                                    )}
                                  </span>
                                </>
                              )
                              const linkClass = `group flex items-center justify-between gap-2 rounded-[5px] px-1.5 text-inherit no-underline transition-colors hover:bg-muted/70 ${
                                compactRichBlock ? 'py-0.5' : 'flex-1 max-h-[40px] py-1'
                              }`
                              if (isRelay) {
                                return (
                                  <Link
                                    key={sn.id}
                                    to="/forwards/$forwardId"
                                    params={{ forwardId: String(sn.forward_id) }}
                                    className={linkClass}
                                  >
                                    {inner}
                                  </Link>
                                )
                              }
                              return (
                                <Link
                                  key={sn.id}
                                  to="/inbounds/$inboundId"
                                  params={{ inboundId: String(sn.inbound_id) }}
                                  className={linkClass}
                                >
                                  {inner}
                                </Link>
                              )
                            })}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            ) : (
              <div
                className="flex flex-1 flex-col gap-2"
                data-card-content-end
              >
                {protocolShares.slice(0, 6).map((item) => {
                  const meta = protocolMeta(item.protocol)
                  const widthPct = Math.max(4, Math.round(item.sharePct))
                  return (
                    <div
                      key={item.protocol}
                      className="flex flex-1 flex-col justify-center gap-1.5 py-0.5"
                    >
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
              <div className="flex flex-1 flex-col gap-2.5">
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
                  尚未配置探测目标，添加后将定期汇总各服务器延迟与丢包率。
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
                已配置 {probeTargetCount} 个探测目标，等待服务器上报探测结果…
              </div>
            ) : useTargetBreakdown ? (
              <div
                className="flex flex-1 flex-col gap-1.5"
                data-card-content-end
              >
                {visibleProbeTargetRows.map((item) => {
                  const isTimeout = item.allTimeout || item.avgMs === null
                  const lossVariant =
                    isTimeout || item.lossPct >= 10
                      ? 'destructive'
                      : item.lossPct >= 2 || (item.avgMs !== null && item.avgMs >= 250)
                        ? 'warning'
                        : 'success'
                  return (
                    <Link
                      key={item.key}
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(item.nodeId) }}
                      className={`flex items-center justify-between gap-2 rounded-[7px] px-2.5 py-2 text-[12.5px] text-inherit no-underline transition-colors hover:bg-muted/60 ${distributeProbeSpace ? 'flex-1 max-h-[72px]' : ''}`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">
                          {item.nodeName} → {item.targetName}
                        </div>
                        <div className="text-[11px] text-muted-foreground">单目标探测结果</div>
                      </div>
                      <div className="tabular-mono flex shrink-0 items-center gap-2">
                        {isTimeout ? (
                          <span className="text-[12px] font-semibold text-destructive">超时</span>
                        ) : (
                          <span className="text-[12px] font-semibold text-foreground">
                            {Math.round(item.avgMs!)} ms
                          </span>
                        )}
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
                className="flex flex-1 flex-col gap-1.5"
                data-card-content-end
              >
                {visibleProbeSummaries.map((item) => {
                  const isTimeout = item.allTimeout || item.avgMs === null
                  const lossVariant =
                    isTimeout || item.lossPct >= 10
                      ? 'destructive'
                      : item.lossPct >= 2 || (item.avgMs !== null && item.avgMs >= 250)
                        ? 'warning'
                        : 'success'
                  return (
                    <Link
                      key={item.nodeId}
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(item.nodeId) }}
                      className={`flex items-center justify-between gap-2 rounded-[7px] px-2.5 py-2 text-[12.5px] text-inherit no-underline transition-colors hover:bg-muted/60 ${distributeProbeSpace ? 'flex-1 max-h-[72px]' : ''}`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">{item.nodeName}</div>
                        <div className="text-[11px] text-muted-foreground">
                          {item.targetCount} 个目标均值
                        </div>
                      </div>
                      <div className="tabular-mono flex shrink-0 items-center gap-2">
                        {isTimeout ? (
                          <span className="text-[12px] font-semibold text-destructive">超时</span>
                        ) : (
                          <span className="text-[12px] font-semibold text-foreground">
                            {Math.round(item.avgMs!)} ms
                          </span>
                        )}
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
              <CardDescription className="truncate">套餐剩余、服务器额度重置与证书</CardDescription>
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
              <div className="flex flex-1 flex-col gap-2.5">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-9 w-full rounded-[6px]" />
                ))}
              </div>
            ) : (
              <div
                className="flex flex-1 flex-col gap-1.5"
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
                      className={`flex items-center justify-between gap-2 rounded-[7px] px-2.5 py-2 text-[12.5px] text-inherit no-underline transition-colors hover:bg-muted/60 ${distributeExpirySpace ? 'flex-1 max-h-[72px]' : ''}`}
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
