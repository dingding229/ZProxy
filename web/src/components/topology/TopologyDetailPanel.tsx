import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Copy, ExternalLink, Loader2, Play, X } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  useProbeTopologyLink,
  useTopologyLinkDetail,
  type TopologyExtEntry,
  type TopologyLink,
  type TopologyPartialNode,
  type TopologyPath,
  type TopologyProbeResponse,
  type TopologyProbeResultRow,
  type TopologyServer,
  type TopologySourceUser,
} from '@/api/topology'
import type { MergedTopologyEdge, TopologySelection } from '@/lib/topology/types'
import {
  fmtBpsFull,
  fmtLatencyMs,
  fmtRelativeTime,
  formatBalance,
  formatLinkOrigin,
  formatLinkTarget,
  getErrorAdvice,
  getLinkStatusLabel,
  getReasonText,
  getTargetErrorText,
  KIND_LABELS,
  maskDiagnosticText,
  NETWORK_LABELS,
  resolveMatchedLinkDetail,
  STATUS_PRIORITY,
} from '@/lib/topology/graph'
import { fmtBytes } from '@/lib/format'
import { copyText } from '@/lib/clipboard'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'
import { CountryFlagIcon, LinkStatusBadge } from './TopologyBadges'

interface TopologyDetailPanelProps {
  selected: TopologySelection
  srvMap: Map<number, TopologyServer>
  extMap: Map<number, TopologyExtEntry>
  pathMap: Map<number, TopologyPath>
  allLinks: TopologyLink[]
  allMergedEdges: MergedTopologyEdge[]
  sourceUsers: TopologySourceUser[]
  sourcesLoading: boolean
  sourcesLoaded: boolean
  sourcesPartialNodes: TopologyPartialNode[]
  refetchIntervalMs: number | false
  maxHeightPx: number
  onClose: () => void
  onPickEdgeRule: (edgeKey: string, linkId: string) => void
  onSelectLink: (link: TopologyLink) => void
  onSelectServer: (serverId: number) => void
}

function parseNumericId(prefixed: string, prefix: string): number | null {
  if (!prefixed.startsWith(prefix)) return null
  const firstSeg = prefixed.slice(prefix.length).split(':')[0] ?? ''
  const n = Number(firstSeg)
  return Number.isInteger(n) && n > 0 ? n : null
}

function linkStatusDotVariant(
  status: TopologyLink['status'],
): 'success' | 'warning' | 'destructive' | 'muted' {
  if (status === 'ok') return 'success'
  if (status === 'degraded') return 'warning'
  if (status === 'down') return 'destructive'
  return 'muted'
}

function ProbeSparkline({
  rows,
  status,
}: {
  rows: TopologyProbeResultRow[]
  status: TopologyLink['status']
}) {
  if (rows.length < 2) {
    return (
      <div className="py-1 text-[12px] text-muted-foreground">
        暂无足够的 TCPing 历史采样点
      </div>
    )
  }

  const okVals = rows
    .filter((r) => !(r.loss_pct >= 100 || (r.sent > 0 && r.lost >= r.sent)) && r.avg_ms > 0)
    .map((r) => r.avg_ms)
  const maxV = Math.max(...okVals, 100)
  const stroke =
    status === 'down'
      ? 'var(--destructive)'
      : status === 'degraded'
        ? 'var(--warning)'
        : 'var(--primary)'

  // Split polyline segments at 100% loss points and plot red markers for lossy samples
  const segments: string[] = []
  let current: string[] = []
  const lossDots: Array<{ x: number; y: number; pct: number }> = []

  rows.forEach((r, i) => {
    const x = (i * 260) / (rows.length - 1)
    const isTotalLoss = r.loss_pct >= 100 || (r.sent > 0 && r.lost >= r.sent)
    if (isTotalLoss) {
      if (current.length >= 2) segments.push(current.join(' '))
      current = []
      lossDots.push({ x, y: 8, pct: 100 })
      return
    }
    const y = 42 - (Math.max(0, r.avg_ms) / maxV) * 34
    current.push(`${x.toFixed(1)},${y.toFixed(1)}`)
    if (r.loss_pct > 0) {
      lossDots.push({ x, y, pct: r.loss_pct })
    }
  })
  if (current.length >= 2) segments.push(current.join(' '))

  return (
    <svg width="100%" height="46" viewBox="0 0 260 46" aria-label="TCPing 延迟与丢包走势图">
      {segments.map((pts, idx) => (
        <polyline key={idx} fill="none" stroke={stroke} strokeWidth="1.8" points={pts} />
      ))}
      {lossDots.map((d, idx) => (
        <circle key={`loss-${idx}`} cx={d.x} cy={d.y} r={2.8} fill="var(--destructive)">
          <title>{`丢包 ${d.pct.toFixed(1)}%`}</title>
        </circle>
      ))}
    </svg>
  )
}

export function TopologyDetailPanel({
  selected,
  srvMap,
  extMap,
  pathMap,
  allLinks,
  allMergedEdges,
  sourceUsers,
  sourcesLoading,
  sourcesLoaded,
  sourcesPartialNodes,
  refetchIntervalMs,
  maxHeightPx,
  onClose,
  onPickEdgeRule,
  onSelectLink,
  onSelectServer,
}: TopologyDetailPanelProps) {
  const [historyRange, setHistoryRange] = useState<'1h' | '24h'>('1h')
  const [maskDiag, setMaskDiag] = useState(true)
  const [probeFeedback, setProbeFeedback] = useState<{
    linkId: string
    kind: 'ok' | 'err' | 'rate_limited'
    text: string
    result?: TopologyProbeResponse
  } | null>(null)

  const activeLinkId =
    selected.kind === 'edge'
      ? selected.activeLinkId
      : selected.kind === 'link'
        ? selected.linkId
        : null
  const linkDetailQ = useTopologyLinkDetail(activeLinkId, refetchIntervalMs)
  const probeMut = useProbeTopologyLink()

  const panelBaseCls =
    'fixed inset-0 z-50 flex flex-col bg-card md:static md:z-auto md:w-[320px] md:shrink-0 md:border-l md:border-border'

  // =========================================================================
  // 1. User Detail
  // =========================================================================
  if (selected.kind === 'user') {
    if (sourcesLoading && !sourcesLoaded) {
      return (
        <aside
          aria-label="用户详情面板"
          data-testid="topology-detail-panel"
          style={{ maxHeight: `${maxHeightPx}px` }}
          className={panelBaseCls}
        >
          <div className="flex items-center justify-between border-b border-border px-3 py-2.5">
            <strong className="text-[14px]">加载用户来源中…</strong>
            <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="关闭详情">
              <X className="size-4" />
            </Button>
          </div>
          <div className="flex flex-col gap-2.5 p-3">
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-24 w-full" />
          </div>
        </aside>
      )
    }

    const user = sourceUsers.find((u) => u.user_id === selected.userId)
    if (!user) {
      return (
        <aside
          aria-label="详情面板"
          data-testid="topology-detail-panel"
          style={{ maxHeight: `${maxHeightPx}px` }}
          className={panelBaseCls}
        >
          <div className="flex items-center justify-between border-b border-border px-3 py-2.5">
            <strong className="text-[14px]">用户 #{selected.userId}</strong>
            <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="关闭详情">
              <X className="size-4" />
            </Button>
          </div>
          <div className="flex flex-col gap-2 p-3 text-[12.5px] text-muted-foreground">
            <span>该用户当前没有活跃连接。</span>
            {sourcesPartialNodes.length > 0 && (
              <span className="text-warning">
                部分服务器未返回实时数据（{sourcesPartialNodes.length} 台），结果可能不完整。
              </span>
            )}
          </div>
        </aside>
      )
    }

    const knownIPs = user.sources.filter((s) => Boolean(s.ip)).length
    const ambigRoute = user.routes.find((r) => r.ambiguous)
    const ambigSrv = ambigRoute ? srvMap.get(ambigRoute.first_server_id) : undefined
    const primaryRoute = user.routes[0]
    const firstSrv = primaryRoute ? srvMap.get(primaryRoute.first_server_id) : undefined
    const landSrv = primaryRoute ? srvMap.get(primaryRoute.landing_server_id) : undefined
    const viaLabel =
      user.via === 'direct'
        ? '直连落地'
        : user.via === 'ext_entry'
          ? '经外部入口'
          : user.via === 'mixed'
            ? '混合接入'
            : '经中转接入'

    const subtitle =
      user.routes.length > 1
        ? `共 ${user.routes.length} 条接入路径（${viaLabel}）`
        : ambigRoute && ambigSrv
          ? `经 ${ambigSrv.name} 中转，入口不确定`
          : firstSrv && landSrv && firstSrv.id !== landSrv.id
            ? `首跳 ${firstSrv.name} → 落地 ${landSrv.name}`
            : landSrv
              ? `落地 ${landSrv.name}`
              : viaLabel

    return (
      <aside
        aria-label="用户详情面板"
        data-testid="topology-detail-panel"
        style={{ maxHeight: `${maxHeightPx}px` }}
        className={panelBaseCls}
      >
        <div className="flex items-start justify-between gap-2 border-b border-border px-3 py-2.5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5 text-[14px] font-semibold text-foreground">
              <span className="truncate">{user.username}</span>
              <Badge variant="teal" className="px-1.5 py-0 text-[11px]">
                在线用户
              </Badge>
            </div>
            <div className="tabular-mono mt-0.5 text-[11.5px] text-muted-foreground">
              {subtitle}
            </div>
          </div>
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="关闭详情">
            <X className="size-4" />
          </Button>
        </div>

        <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto p-3 text-[12.5px]">
          {ambigRoute && (
            <div className="rounded-[6px] border border-border bg-muted px-2.5 py-2 text-[12px] text-muted-foreground">
              {ambigSrv
                ? `经 ${ambigSrv.name} 中转，入口不确定；无法确认具体入口与转发规则，因此不高亮特定链路。`
                : '经中转接入且入口不确定，不高亮特定链路。'}
            </div>
          )}

          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">活跃连接（落地）</div>
              <div className="tabular-mono mt-0.5 font-semibold text-foreground">
                {user.connections.toLocaleString('en-US')}
              </div>
            </div>
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">当前速率</div>
              <div className="tabular-mono mt-0.5 font-semibold text-foreground">
                {fmtBpsFull(user.bps)}
              </div>
            </div>
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">已知来源 IP 数</div>
              <div className="tabular-mono mt-0.5 font-semibold text-foreground">
                {knownIPs > 0 ? knownIPs : '未知'}
              </div>
            </div>
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">接入方式</div>
              <div className="mt-0.5 font-semibold text-foreground">{viaLabel}</div>
            </div>
          </div>

          {user.routes.length > 1 && (
            <div data-testid="user-routes-list">
              <div className="mb-1.5 text-[12px] font-semibold text-foreground-secondary">
                接入路径明细（{user.routes.length}）
              </div>
              <div className="flex flex-col gap-1.5">
                {user.routes.map((r, idx) => {
                  const fs = srvMap.get(r.first_server_id)
                  const ls = srvMap.get(r.landing_server_id)
                  const fsName = fs ? fs.name : `服务器 #${r.first_server_id}`
                  const lsName = ls ? ls.name : `服务器 #${r.landing_server_id}`
                  const extLink = r.link_ids[0]?.startsWith('ext:') ? r.link_ids[0] : null
                  const extObj = extLink ? extMap.get(Number(extLink.slice(4))) : undefined
                  const routeDesc = r.ambiguous
                    ? `经 ${fsName} 中转（入口不确定）→ ${lsName}`
                    : extObj
                      ? `${extObj.name} → ${fsName}${fsName !== lsName ? ` → ${lsName}` : ''}`
                      : r.first_server_id === r.landing_server_id
                        ? `直连 ${lsName}`
                        : `${fsName} → ${lsName}`
                  return (
                    <div
                      key={`${r.first_server_id}-${r.landing_server_id}-${idx}`}
                      className="flex flex-col gap-0.5 rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-[12px]"
                    >
                      <div className="font-medium text-foreground">{routeDesc}</div>
                      <div className="tabular-mono flex items-center justify-between text-[11.5px] text-muted-foreground">
                        <span>{r.connections.toLocaleString('en-US')} 连接</span>
                        <span>{fmtBpsFull(r.bps)}</span>
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          )}

          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-foreground-secondary">
              来源 IP 明细（{user.sources.length}）
            </div>
            <div className="flex flex-col gap-1.5">
              {user.sources.map((src, idx) => {
                const subNames = src.sub_node_ids
                  .map((id) => pathMap.get(id)?.name ?? `订阅节点 #${id}`)
                  .join('、')

                if (src.kind === 'recent') {
                  return (
                    <div
                      key={`${src.ip ?? 'recent'}-${idx}`}
                      className="flex flex-col gap-1 rounded-[6px] border border-border bg-muted px-2.5 py-2"
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="tabular-mono font-semibold text-foreground">
                          {src.ip ?? '—'}
                        </span>
                        <Badge variant="teal" className="px-1.5 py-0 text-[10.5px]">
                          最近来源 · {fmtRelativeTime(src.last_seen_at)}
                        </Badge>
                      </div>
                      <div className="inline-flex items-center gap-1.5 text-[11.5px] text-muted-foreground">
                        <CountryFlagIcon code={src.country_code} />
                        <span>
                          {src.region || src.country_code || '未知'}
                          {src.isp ? ` · ${src.isp}` : ''}
                        </span>
                      </div>
                      <div className="text-[11.5px] text-muted-foreground">
                        独立端口反查（仅建连记录，不显示实时连接数与速率）
                        {subNames ? ` · ${subNames}` : ''}
                      </div>
                    </div>
                  )
                }

                if (src.kind === 'unknown_relay' || src.kind === 'hidden_ext') {
                  return (
                    <div
                      key={`${src.kind}-${idx}`}
                      className="flex flex-col gap-1 rounded-[6px] border border-border bg-muted px-2.5 py-2"
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <strong className="font-semibold text-foreground">
                          {src.kind === 'hidden_ext'
                            ? '经外部入口，来源 IP 不可见'
                            : '经中转，来源 IP 未知'}
                        </strong>
                        <Badge className="px-1.5 py-0 text-[10.5px]">
                          {src.kind === 'hidden_ext' ? '未知（经外部入口）' : '未知（经中转）'}
                        </Badge>
                      </div>
                      <div className="tabular-mono text-[11.5px] text-muted-foreground">
                        {src.connections != null ? `${src.connections} 连接` : '—'}
                        {src.bps != null ? ` · ${fmtBpsFull(src.bps)}` : ''}
                        {src.first_start ? ` · 最早 ${fmtRelativeTime(src.first_start)}` : ''}
                      </div>
                      {subNames && (
                        <div className="text-[11.5px] text-muted-foreground">订阅节点：{subNames}</div>
                      )}
                    </div>
                  )
                }

                return (
                  <div
                    key={`${src.ip ?? 'live'}-${idx}`}
                    className="flex flex-col gap-1 rounded-[6px] border border-border bg-muted px-2.5 py-2"
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="tabular-mono font-semibold text-foreground">
                        {src.ip ?? '—'}
                      </span>
                      <span className="tabular-mono text-[11.5px] text-foreground">
                        {fmtBpsFull(src.bps)}
                      </span>
                    </div>
                    <div className="inline-flex flex-wrap items-center gap-1 text-[11.5px] text-muted-foreground">
                      <CountryFlagIcon code={src.country_code} />
                      <span>
                        {src.region || src.country_code || '未知'}
                        {src.isp ? ` · ${src.isp}` : ''}
                      </span>
                      {src.connections != null && <span>· {src.connections} 连接</span>}
                      {src.first_start && <span>· 最早 {fmtRelativeTime(src.first_start)}</span>}
                    </div>
                    {subNames && (
                      <div className="text-[11.5px] text-muted-foreground">订阅节点：{subNames}</div>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-t border-border bg-muted px-3 py-2">
          <Link
            to="/users/$userId"
            params={{ userId: String(user.user_id) }}
            className="inline-flex h-7 items-center gap-1 rounded-[6px] bg-primary px-2.5 text-[12px] font-medium text-primary-foreground no-underline hover:bg-primary-hover"
          >
            <span>查看用户</span>
            <ExternalLink className="size-3" />
          </Link>
          <Link
            to="/connections"
            search={{ user: String(user.user_id) } as never}
            className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2.5 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
          >
            <span>查看连接</span>
            <ExternalLink className="size-3" />
          </Link>
        </div>
      </aside>
    )
  }

  // =========================================================================
  // 2. External Entry Detail
  // =========================================================================
  if (selected.kind === 'ext') {
    const ext = extMap.get(selected.extEntryId)
    if (!ext) return null
    const targetSrv = srvMap.get(ext.target_server_id)
    return (
      <aside
        aria-label="外部入口详情面板"
        data-testid="topology-detail-panel"
        style={{ maxHeight: `${maxHeightPx}px` }}
        className={panelBaseCls}
      >
        <div className="flex items-start justify-between gap-2 border-b border-border px-3 py-2.5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5 text-[14px] font-semibold text-foreground">
              <span className="truncate">{ext.name}</span>
              <Badge className="px-1.5 py-0 text-[11px]">外部 · 无 Agent</Badge>
            </div>
            <div className="tabular-mono mt-0.5 text-[11.5px] text-muted-foreground">
              {ext.host}:{ext.port}
            </div>
          </div>
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="关闭详情">
            <X className="size-4" />
          </Button>
        </div>

        <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto p-3 text-[12.5px]">
          <div className="rounded-[6px] border border-border bg-muted px-2.5 py-2 text-[12px] text-foreground-secondary">
            外部服务器没有 Agent，无法检测其在线状态、CPU/内存或独立统计速率，流量与目标服务器合并统计。
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">外部地址:端口</div>
              <div className="tabular-mono mt-0.5 font-semibold text-foreground">
                {ext.host}:{ext.port}
              </div>
            </div>
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">检测状态</div>
              <div className="mt-0.5 font-semibold text-foreground">未检测（无 Agent）</div>
            </div>
          </div>

          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-foreground-secondary">指向目标</div>
            <button
              type="button"
              onClick={() => onSelectServer(ext.target_server_id)}
              className="flex w-full items-center justify-between rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-left text-[12px] hover:bg-accent cursor-pointer"
            >
              <span>
                → {targetSrv ? targetSrv.name : `服务器 #${ext.target_server_id}`}:{ext.target_port}
              </span>
              <Badge className="px-1.5 py-0 text-[10.5px]">未检测</Badge>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-t border-border bg-muted px-3 py-2">
          <Link
            to="/nodes/$nodeId"
            params={{ nodeId: String(ext.target_server_id) }}
            className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2.5 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
          >
            <span>查看目标服务器</span>
            <ExternalLink className="size-3" />
          </Link>
        </div>
      </aside>
    )
  }

  // =========================================================================
  // 3. Server Detail
  // =========================================================================
  if (selected.kind === 'server') {
    const srv = srvMap.get(selected.serverId)
    if (!srv) return null
    const relLinks = allLinks.filter(
      (l) => l.from.server_id === srv.id || l.to.server_id === srv.id,
    )

    return (
      <aside
        aria-label="服务器详情面板"
        data-testid="topology-detail-panel"
        style={{ maxHeight: `${maxHeightPx}px` }}
        className={panelBaseCls}
      >
        <div className="flex items-start justify-between gap-2 border-b border-border px-3 py-2.5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5 text-[14px] font-semibold text-foreground">
              <CountryFlagIcon code={srv.country_code} />
              <span className="truncate">{srv.name}</span>
              <Badge variant={srv.online ? 'success' : 'destructive'} className="px-1.5 py-0 text-[11px]">
                {srv.online ? '在线' : '离线'}
              </Badge>
            </div>
            <div className="tabular-mono mt-0.5 text-[11.5px] text-muted-foreground">
              {srv.address}
              {srv.agent_version ? ` · Agent ${srv.agent_version}` : ''}
            </div>
          </div>
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="关闭详情">
            <X className="size-4" />
          </Button>
        </div>

        <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto p-3 text-[12.5px]">
          {srv.alerts.length > 0 && (
            <div className="rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-2 text-[12px] text-warning">
              <strong>服务器告警：</strong>
              {srv.alerts.map((a) => a.text).join('；')}
            </div>
          )}

          {!srv.can_probe && srv.online && (
            <div className="rounded-[6px] border border-border bg-muted px-2.5 py-1.5 text-[12px] text-muted-foreground">
              当前 Agent 版本不支持「立即检测」，建议前往服务器详情升级 Agent。
            </div>
          )}

          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">CPU / 内存</div>
              <div className="tabular-mono mt-0.5 font-semibold text-foreground">
                {srv.online && (srv.cpu_percent != null || srv.mem_percent != null)
                  ? `${srv.cpu_percent != null ? `${Math.round(srv.cpu_percent)}%` : '—'} / ${srv.mem_percent != null ? `${Math.round(srv.mem_percent)}%` : '—'}`
                  : '—'}
              </div>
            </div>
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">实时速率 ↑/↓</div>
              <div className="tabular-mono mt-0.5 text-[11.5px] font-semibold text-foreground">
                {srv.online && (srv.up_bps != null || srv.down_bps != null)
                  ? `↑${fmtBpsFull(srv.up_bps)} / ↓${fmtBpsFull(srv.down_bps)}`
                  : '—'}
              </div>
            </div>
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">活跃连接</div>
              <div className="tabular-mono mt-0.5 font-semibold text-foreground">
                {srv.online && srv.connections != null
                  ? srv.connections.toLocaleString('en-US')
                  : '—'}
              </div>
            </div>
            <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
              <div className="text-[11px] text-muted-foreground">最后心跳</div>
              <div className="tabular-mono mt-0.5 font-semibold text-foreground">
                {fmtRelativeTime(srv.last_seen)}
              </div>
            </div>
          </div>

          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-foreground-secondary">
              关联链路（{relLinks.length}）
            </div>
            <div className="flex flex-col gap-1.5">
              {relLinks.length === 0 ? (
                <div className="rounded-[6px] border border-border bg-muted px-2.5 py-2 text-[12px] text-muted-foreground">
                  无转发链路（独立直连服务器）
                </div>
              ) : (
                relLinks.map((l) => (
                  <button
                    key={l.id}
                    type="button"
                    onClick={() => onSelectLink(l)}
                    className="flex w-full items-center justify-between gap-2 rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-left text-[12px] hover:bg-accent cursor-pointer"
                  >
                    <span className="truncate text-foreground">
                      {l.from.server_id === srv.id ? '出 → ' : '入 ← '}
                      {l.name}
                    </span>
                    <LinkStatusBadge status={l.status} reason={l.reason} compact />
                  </button>
                ))
              )}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-t border-border bg-muted px-3 py-2">
          <Link
            to="/nodes/$nodeId"
            params={{ nodeId: String(srv.id) }}
            className="inline-flex h-7 items-center gap-1 rounded-[6px] bg-primary px-2.5 text-[12px] font-medium text-primary-foreground no-underline hover:bg-primary-hover"
          >
            <span>查看服务器</span>
            <ExternalLink className="size-3" />
          </Link>
          <Link
            to="/connections"
            search={{ node: String(srv.id) } as never}
            className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2.5 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
          >
            <span>查看连接</span>
            <ExternalLink className="size-3" />
          </Link>
        </div>
      </aside>
    )
  }

  // =========================================================================
  // 4. Edge / Standalone Link Detail (supports selected.kind === 'edge' | 'link')
  // =========================================================================
  const edge =
    selected.kind === 'edge'
      ? allMergedEdges.find((e) => e.key === selected.edgeKey)
      : undefined
  const baseLink =
    selected.kind === 'edge'
      ? edge?.links.find((l) => l.id === selected.activeLinkId) ??
        edge?.primary ??
        allLinks.find((l) => l.id === selected.activeLinkId)
      : allLinks.find((l) => l.id === selected.linkId)

  const matchedDetail = resolveMatchedLinkDetail(linkDetailQ.data, activeLinkId)
  const isDetailPending =
    Boolean(activeLinkId) && !matchedDetail && (linkDetailQ.isFetching || linkDetailQ.isLoading)
  const link = matchedDetail?.link ?? baseLink

  // Combine current link + backend sibling_links (which excludes current link) in stable order
  const sameDirLinks: TopologyLink[] = (() => {
    if (!link) return []
    const byId = new Map<string, TopologyLink>()
    byId.set(link.id, link)
    if (matchedDetail?.sibling_links && matchedDetail.sibling_links.length > 0) {
      for (const s of matchedDetail.sibling_links) byId.set(s.id, s)
    } else if (edge) {
      for (const s of edge.links) {
        if (!byId.has(s.id)) byId.set(s.id, s)
      }
    }
    return [...byId.values()].sort(
      (a, b) => STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status] || a.id.localeCompare(b.id),
    )
  })()

  if (!link) return null

  const originSrv = link.from.server_id != null ? srvMap.get(link.from.server_id) : undefined
  const targetSrv = link.to.server_id != null ? srvMap.get(link.to.server_id) : undefined
  const isExt = link.kind === 'ext_entry'
  const isUdpOnly = link.network === 'udp'
  const isOriginOffline = originSrv != null && !originSrv.online
  const isTargetOffline = targetSrv != null && !targetSrv.online
  const isOldAgent = originSrv != null && originSrv.online && !originSrv.can_probe

  let probeDisabledReason = ''
  if (isExt) probeDisabledReason = '外部服务器没有 Agent，无法检测'
  else if (isOriginOffline) probeDisabledReason = '起点服务器离线，无法检测'
  else if (isOldAgent) probeDisabledReason = '起点服务器 Agent 版本过低，请先升级 Agent'
  else if (isUdpOnly) probeDisabledReason = '纯 UDP 规则不支持建连检测'
  else if (!link.enabled) probeDisabledReason = '该规则已停用'

  const reasonText = getReasonText(link)
  const advice = isExt
    ? '外部服务器没有 Agent，无法检测该跳连通性；请检查外部机器的转发规则与目标端口放行情况。'
    : link.status === 'down' && isTargetOffline && targetSrv
      ? `目标服务器 ${targetSrv.name} 当前离线，请先检查该服务器及其 Agent。`
      : getErrorAdvice(link.reason)

  const isNeutralStatus = link.status === 'unknown' || link.status === 'disabled'
  const infoBoxTitle = isNeutralStatus
    ? reasonText
      ? `状态说明：${reasonText}`
      : '状态说明'
    : reasonText
      ? `${link.status === 'down' ? '故障原因' : '降级原因'}：${reasonText}`
      : '排查建议'

  const historyRows: TopologyProbeResultRow[] = matchedDetail
    ? historyRange === '24h'
      ? matchedDetail.probe_series?.['24h'] ?? []
      : matchedDetail.probe_series?.['1h'] ?? []
    : []
  const topConns = matchedDetail?.connections ?? []
  const affectedUsers = matchedDetail?.users ?? []
  const affectedSubNodes = matchedDetail
    ? matchedDetail.sub_nodes ?? []
    : link.sub_node_ids.map((id) => ({
        id,
        name: pathMap.get(id)?.name ?? `订阅节点 #${id}`,
        kind: 'relay',
        visible: true,
      }))

  const fwdId = parseNumericId(link.id, 'fwd:')
  const outId = parseNumericId(link.id, 'out:')
  const activeFeedback = probeFeedback?.linkId === link.id ? probeFeedback : null

  const handleProbeNow = async () => {
    setProbeFeedback(null)
    try {
      const res = await probeMut.mutateAsync(link.id)
      const okTargets = res.targets.filter((t) => t.ok).length
      const summaryText =
        res.status === 'ok' || res.status === 'degraded'
          ? `检测完成：${okTargets}/${res.targets.length} 目标可达，延迟 ${fmtLatencyMs(res.latency_ms, true)}`
          : `检测完成：${res.reason_text || getTargetErrorText(res.reason) || '目标不可达'}`
      setProbeFeedback({
        linkId: link.id,
        kind: res.status === 'down' ? 'err' : 'ok',
        text: summaryText,
        result: res,
      })
      if (res.status === 'down') toast.error(summaryText)
      else toast.success(summaryText)
    } catch (err) {
      if (err instanceof ApiError && (err.status === 429 || err.code === 'rate_limited')) {
        const msg = err.message || '检测过于频繁，请 5 秒后再试'
        setProbeFeedback({ linkId: link.id, kind: 'rate_limited', text: msg })
        toast.warning(msg)
      } else {
        const msg = err instanceof Error ? err.message : '立即检测失败'
        setProbeFeedback({ linkId: link.id, kind: 'err', text: msg })
        toast.error(msg)
      }
    }
  }

  const handleCopyDiagnostic = async () => {
    const rawLines = [
      `链路：${link.name} (${link.id})`,
      `路径：${formatLinkOrigin(link, srvMap, extMap)} → ${formatLinkTarget(link, srvMap)}`,
      ...(targetSrv ? [`目标服务器：${targetSrv.name}（${targetSrv.online ? '在线' : '离线'}）`] : []),
      `状态：${getLinkStatusLabel(link.status, link.reason)}${reasonText ? ` (${reasonText}${link.reason ? ` / ${link.reason}` : ''})` : ''}`,
      `延迟/丢包/抖动：${fmtLatencyMs(link.latency_ms)} / ${link.loss_percent != null ? `${link.loss_percent}%` : '—'} / ${fmtLatencyMs(link.jitter_ms)}`,
      `目标：${link.targets.map((t) => `${t.addr}=${t.ok === true ? 'OK' : t.ok === false ? getTargetErrorText(t.error) : '未检测'}`).join(', ')}`,
      `关联订阅节点：${affectedSubNodes.map((s) => s.name).join('、') || '无'}`,
      ...(affectedUsers.length > 0
        ? [`关联用户：${affectedUsers.map((u) => u.username).join('、')}`]
        : []),
    ].join('\n')

    const usernames = affectedUsers.map((u) => u.username)
    const finalText = maskDiagnosticText(rawLines, maskDiag, usernames)
    const copied = await copyText(finalText)
    if (copied) {
      toast.success(maskDiag ? '已复制脱敏诊断信息' : '已复制完整诊断信息')
    } else {
      toast.error('复制失败，请检查浏览器剪贴板权限')
    }
  }

  return (
    <aside
      aria-label="链路详情面板"
      data-testid="topology-detail-panel"
      style={{ maxHeight: `${maxHeightPx}px` }}
      className={panelBaseCls}
    >
      <div className="flex items-start justify-between gap-2 border-b border-border px-3 py-2.5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5 text-[14px] font-semibold text-foreground">
            <span className="truncate">{link.name}</span>
            <LinkStatusBadge status={link.status} reason={link.reason} compact />
          </div>
          <div className="tabular-mono mt-0.5 text-[11.5px] text-muted-foreground">
            {formatLinkOrigin(link, srvMap, extMap)} → {formatLinkTarget(link, srvMap)}
          </div>
        </div>
        <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="关闭详情">
          <X className="size-4" />
        </Button>
      </div>

      <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto p-3 text-[12.5px]">
        {sameDirLinks.length > 1 && (
          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-foreground-secondary">
              合并规则（{sameDirLinks.length} 条）
            </div>
            <div className="flex flex-col gap-1">
              {sameDirLinks.map((rl) => (
                <button
                  key={rl.id}
                  type="button"
                  onClick={() =>
                    selected.kind === 'edge'
                      ? onPickEdgeRule(selected.edgeKey, rl.id)
                      : onSelectLink(rl)
                  }
                  className={cn(
                    'flex w-full items-center justify-between gap-2 rounded-[6px] border px-2 py-1.5 text-left text-[12px] transition-colors cursor-pointer',
                    rl.id === link.id
                      ? 'border-primary bg-primary-soft font-medium text-primary-ink'
                      : 'border-border bg-card text-foreground hover:bg-accent',
                  )}
                >
                  <span className="truncate">
                    {rl.kind === 'chain_outbound'
                      ? rl.from.outbound_name || '链式出站'
                      : rl.from.port != null
                        ? `:${rl.from.port}`
                        : rl.id}{' '}
                    · {rl.name}
                  </span>
                  <LinkStatusBadge status={rl.status} reason={rl.reason} compact />
                </button>
              ))}
            </div>
          </div>
        )}

        {activeFeedback && (
          <div
            role="status"
            data-testid="probe-feedback"
            className={cn(
              'rounded-[6px] border px-2.5 py-2 text-[12px]',
              activeFeedback.kind === 'ok' &&
                'border-success-border bg-success-soft text-success',
              activeFeedback.kind === 'rate_limited' &&
                'border-warning-border bg-warning-soft text-warning',
              activeFeedback.kind === 'err' &&
                'border-destructive-border bg-destructive-soft text-destructive',
            )}
          >
            {activeFeedback.text}
          </div>
        )}

        {(advice || reasonText) && (
          <div
            className={cn(
              'rounded-[6px] border px-2.5 py-2 text-[12px] leading-relaxed text-foreground-secondary',
              link.status === 'down'
                ? 'border-destructive-border bg-destructive-soft'
                : link.status === 'degraded'
                  ? 'border-warning-border bg-warning-soft'
                  : 'border-border bg-muted',
            )}
          >
            <strong className="font-semibold text-foreground">{infoBoxTitle}</strong>
            {advice && <div className="mt-0.5">{advice}</div>}
          </div>
        )}

        <div className="grid grid-cols-2 gap-2">
          <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
            <div className="text-[11px] text-muted-foreground">类型 / 协议</div>
            <div className="mt-0.5 font-semibold text-foreground">
              {KIND_LABELS[link.kind]} · {NETWORK_LABELS[link.network]}
            </div>
          </div>
          <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
            <div className="text-[11px] text-muted-foreground">负载方式</div>
            <div className="mt-0.5 font-semibold text-foreground">
              {formatBalance(link.balance)}
            </div>
          </div>
          <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
            <div className="text-[11px] text-muted-foreground">
              {link.kind === 'chain_outbound' ? '出站 / 出口 IP' : '监听 / 出口 IP'}
            </div>
            <div className="tabular-mono mt-0.5 text-[11.5px] font-semibold text-foreground">
              {link.kind === 'chain_outbound'
                ? `${link.from.outbound_name || '—'} / ${link.egress_ip || '自动'}`
                : `${link.listen_ip || '0.0.0.0'} / ${link.egress_ip || '自动'}`}
            </div>
          </div>
          <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
            <div className="text-[11px] text-muted-foreground">
              延迟 / 丢包
              {link.metric_source === 'manual' ? '（手动检测）' : ''}
            </div>
            <div className="tabular-mono mt-0.5 font-semibold text-foreground">
              {fmtLatencyMs(link.latency_ms, true)} /{' '}
              {link.loss_percent != null ? `${link.loss_percent.toFixed(1)}%` : '—'}
            </div>
          </div>
          <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
            <div className="text-[11px] text-muted-foreground">当前速率 ↑/↓</div>
            <div className="tabular-mono mt-0.5 text-[11.5px] font-semibold text-foreground">
              {isExt
                ? '与目标合并统计'
                : link.up_bps == null && link.down_bps == null
                  ? '—'
                  : `↑${fmtBpsFull(link.up_bps)} / ↓${fmtBpsFull(link.down_bps)}`}
            </div>
          </div>
          <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
            <div className="text-[11px] text-muted-foreground">关联订阅节点 / 用户</div>
            <div className="tabular-mono mt-0.5 font-semibold text-foreground">
              {affectedSubNodes.length} 节点 / {link.user_count} 用户
            </div>
          </div>
        </div>

        <div>
          <div className="mb-1.5 flex items-center justify-between text-[12px] font-semibold text-foreground-secondary">
            <span>目标健康情况（{link.targets.length}）</span>
            <span className="tabular-mono text-[11px] font-normal text-muted-foreground">
              {fmtRelativeTime(link.checked_at)}
            </span>
          </div>
          <div className="flex flex-col gap-1">
            {link.targets.map((t) => (
              <div
                key={t.addr}
                className="flex items-center justify-between gap-2 rounded-[6px] border border-border bg-card px-2 py-1.5 text-[12px]"
              >
                <span className="tabular-mono truncate text-foreground">{t.addr}</span>
                <Badge
                  variant={
                    isExt || t.ok == null ? 'default' : t.ok ? 'success' : 'destructive'
                  }
                  className="px-1.5 py-0 text-[11px]"
                  title={t.error ? `原始错误：${t.error}` : undefined}
                >
                  {isExt || t.ok == null
                    ? '未检测'
                    : t.ok
                      ? t.latency_ms != null
                        ? fmtLatencyMs(t.latency_ms, true)
                        : '正常'
                      : getTargetErrorText(t.error) || '失败'}
                </Badge>
              </div>
            ))}
          </div>
        </div>

        <div>
          <div className="mb-1 flex items-center justify-between text-[12px] font-semibold text-foreground-secondary">
            <span>TCPing 延迟走势</span>
            <div className="inline-flex rounded-[5px] border border-border bg-muted p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setHistoryRange('1h')}
                className={cn(
                  'rounded-[3px] px-1.5 py-0.5 cursor-pointer',
                  historyRange === '1h'
                    ? 'bg-card font-semibold text-primary-ink'
                    : 'text-muted-foreground',
                )}
              >
                1小时
              </button>
              <button
                type="button"
                onClick={() => setHistoryRange('24h')}
                className={cn(
                  'rounded-[3px] px-1.5 py-0.5 cursor-pointer',
                  historyRange === '24h'
                    ? 'bg-card font-semibold text-primary-ink'
                    : 'text-muted-foreground',
                )}
              >
                24小时
              </button>
            </div>
          </div>
          <div className="rounded-[6px] border border-border bg-muted px-2 py-1.5">
            {isDetailPending ? (
              <Skeleton className="h-[46px] w-full" data-testid="link-detail-loading" />
            ) : historyRows.length >= 2 ? (
              <ProbeSparkline rows={historyRows} status={link.status} />
            ) : (
              <div className="text-[12px] text-muted-foreground">
                {isExt
                  ? '外部入口无历史探测数据。'
                  : link.metric_source === 'manual'
                    ? '当前延迟来自「手动检测」（无丢包与历史曲线），配置 TCPing 探测后可查看走势。'
                    : link.metric_source === 'probe'
                      ? '暂无历史采样数据。'
                      : '当前仅转发健康检查或出站探测（无丢包与历史曲线），配置 TCPing 探测后可查看走势。'}
              </div>
            )}
          </div>
        </div>

        {isDetailPending ? (
          <div className="flex flex-col gap-1.5" data-testid="link-detail-conns-loading">
            <div className="text-[12px] font-semibold text-foreground-secondary">
              加载链路连接与关联信息中…
            </div>
            <Skeleton className="h-7 w-full" />
            <Skeleton className="h-7 w-full" />
          </div>
        ) : (
          topConns.length > 0 && (
            <div>
              <div className="mb-1.5 text-[12px] font-semibold text-foreground-secondary">
                当前活跃连接（前 {topConns.length} 条）
              </div>
              <div className="flex flex-col gap-1">
                {topConns.slice(0, 10).map((c) => (
                  <div
                    key={c.id}
                    className="tabular-mono flex items-center justify-between gap-2 rounded-[6px] border border-border bg-card px-2 py-1 text-[11.5px]"
                  >
                    <span className="truncate text-foreground" title={`${c.source || '—'} → ${c.dest}`}>
                      {c.source ? `${c.source} → ` : ''}
                      {c.dest}
                    </span>
                    <span className="shrink-0 text-muted-foreground">
                      {fmtBytes((c.up ?? 0) + (c.down ?? 0))}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )
        )}

        {!isDetailPending && affectedSubNodes.length > 0 && (
          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-foreground-secondary">
              关联订阅节点（{affectedSubNodes.length}）
            </div>
            <div className="flex flex-wrap gap-1">
              {affectedSubNodes.map((sn) => (
                <Badge key={sn.id} className="px-1.5 py-0.5 text-[11px]">
                  <StatusDot variant={linkStatusDotVariant(link.status)} />
                  <span>{sn.name}</span>
                </Badge>
              ))}
            </div>
          </div>
        )}

        <label
          htmlFor="topo-mask-diag"
          className="inline-flex items-center gap-2 pt-0.5 text-[12px] text-foreground-secondary cursor-pointer select-none"
        >
          <Checkbox id="topo-mask-diag" checked={maskDiag} onChange={setMaskDiag} />
          <span>复制诊断信息时默认脱敏用户名与 IP</span>
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-1.5 border-t border-border bg-muted px-3 py-2">
        <Button
          variant="default"
          size="xs"
          data-testid="btn-probe-now"
          disabled={Boolean(probeDisabledReason) || probeMut.isPending}
          title={probeDisabledReason || '向起点服务器下发一次实时 TCP 建连检测'}
          onClick={() => void handleProbeNow()}
        >
          {probeMut.isPending ? (
            <Loader2 className="size-3.5 animate-spin" />
          ) : (
            <Play className="size-3" />
          )}
          <span>{probeMut.isPending ? '检测中…' : '立即检测'}</span>
        </Button>

        {fwdId != null && (
          <Link
            to="/forwards/$forwardId"
            params={{ forwardId: String(fwdId) }}
            className="inline-flex h-[26px] items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
          >
            <span>查看配置</span>
          </Link>
        )}
        {outId != null && (
          <Link
            to="/routing"
            search={{ tab: 'outbounds' }}
            className="inline-flex h-[26px] items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
          >
            <span>查看出站</span>
          </Link>
        )}
        {link.to.inbound_id != null && (
          <Link
            to="/inbounds/$inboundId"
            params={{ inboundId: String(link.to.inbound_id) }}
            className="inline-flex h-[26px] items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
          >
            <span>查看入站</span>
          </Link>
        )}

        <Button variant="outline" size="xs" onClick={() => void handleCopyDiagnostic()}>
          <Copy className="size-3" />
          <span>复制诊断信息</span>
        </Button>

        {probeDisabledReason && (
          <div className="w-full text-[11px] text-muted-foreground" data-testid="probe-disabled-hint">
            {probeDisabledReason}
          </div>
        )}
      </div>
    </aside>
  )
}
