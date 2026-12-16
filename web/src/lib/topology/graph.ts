import type {
  TopologyExtEntry,
  TopologyLink,
  TopologyLinkDetailResponse,
  TopologyLinkKind,
  TopologyLinkNetwork,
  TopologyLinkStatus,
  TopologyPath,
  TopologyServer,
  TopologySourceUser,
} from '../../api/topology'
import type {
  ExtEntriesByServer,
  LayoutEdgeGeom,
  LayoutLabelBox,
  LayoutNodeRect,
  LayoutPoint,
  MergedTopologyEdge,
  ResolvedEdgeDisplay,
  TopologyColumn,
  TopologyFilterState,
  TopologyGraphLayout,
  TopologyLayoutOptions,
  TopologyRegionGroup,
} from './types'

export const MIN_READABLE_SCALE = 0.96

export function linkStatusStrokeVar(status: TopologyLinkStatus): string {
  if (status === 'down') return 'var(--destructive)'
  if (status === 'degraded') return 'var(--warning)'
  if (status === 'ok') return 'var(--success)'
  if (status === 'disabled') return 'var(--border-strong)'
  return 'var(--muted-subtle)'
}

export const STATUS_PRIORITY: Record<TopologyLinkStatus, number> = {
  down: 0,
  degraded: 1,
  ok: 2,
  unknown: 3,
  disabled: 4,
}

export const STATUS_LABELS: Record<TopologyLinkStatus, string> = {
  ok: '正常',
  degraded: '质量下降',
  down: '故障',
  unknown: '未检测',
  disabled: '已停用',
}

export function getLinkStatusLabel(
  status: TopologyLinkStatus,
  reason?: string | null,
): string {
  if (status === 'degraded') {
    if (reason === 'high_latency') return '延迟高'
    if (reason === 'packet_loss') return '丢包'
    if (reason === 'partial_failure') return '部分故障'
    return '质量下降'
  }
  return STATUS_LABELS[status]
}

export const KIND_LABELS: Record<TopologyLinkKind, string> = {
  relay: '入站中转',
  forward: '端口转发',
  chain_outbound: '链式出站',
  ext_entry: '外部入口',
}

export const NETWORK_LABELS: Record<TopologyLinkNetwork, string> = {
  tcp: 'TCP',
  udp: 'UDP',
  tcp_udp: 'TCP/UDP',
}

export function formatBalance(balance: string | null | undefined): string {
  if (!balance) return '—'
  if (balance === 'round_robin') return '轮询'
  if (balance === 'weighted') return '按权重'
  return balance
}

// 对齐后端 topology_build.go probeErrorChinese
export const ERROR_CODE_TEXT: Record<string, string> = {
  timeout: '连接超时',
  refused: '目标拒绝连接',
  dns: '域名解析失败',
  unreachable: '目标网络不可达',
  connect: '连接建立失败',
  source_offline: '上游服务器离线',
  source_disabled: '上游服务器已停用',
  partial_failure: '部分目标不可达',
  high_latency: '链路延迟偏高',
  packet_loss: '链路存在丢包',
  disabled: '规则已停用',
  needs_reentry: '需要重新选择目标',
  no_assigned_ports: '暂无可检测端口',
  no_probe: '未开启健康检查且无匹配的 TCPing 探测',
  health_stale: '健康检查结果已过期',
  ext_no_agent: '外部服务器没有 Agent，无法检测',
}

export const ERROR_ADVICE: Record<string, string> = {
  refused:
    '目标端口未监听或已被目标服务器防火墙拦截。请检查目标入站是否已启用、端口是否一致，以及目标服务器端口防护规则。',
  timeout:
    '建连超时，可能是跨境线路阻断、防火墙静默丢包或出口 IP 不可达。建议尝试更换出口 IP 或切换备用中转。',
  dns: '起点服务器无法解析目标域名，请检查目标域名拼写与起点服务器 DNS 配置。',
  unreachable: '目标网络不可达，请检查目标地址、路由表或 IPv6 连通性。',
  connect: 'TCP 建连失败，请检查目标地址、端口及中间链路连通性。',
  source_offline: '起点服务器当前已离线，请检查服务器电源、网络与 Agent 服务运行状态。',
  source_disabled: '起点服务器当前已停用，请在服务器列表重新启用该服务器。',
  partial_failure: '该规则配置了多个目标，其中部分目标当前不可达，请检查下方目标健康明细。',
  high_latency: '链路仍可连通但延迟偏高，建议查看 TCPing 走势或更换出口/中转路线。',
  packet_loss: '链路存在丢包，建议查看 TCPing 丢包走势并排查线路拥塞或切换中转。',
  needs_reentry: '目标配置已失效或被删除，请编辑该规则并重新选择目标。',
  no_assigned_ports: '当前没有已分配用户端口可供检测，分配用户后将自动开始探测。',
  no_probe: '开启转发的健康检查，或添加同一目标的 TCPing。',
  health_stale: '健康检查结果已超过 3 个检查周期未更新，请检查起点服务器心跳状态或点击「立即检测」。',
}

export function getReasonText(link: Pick<TopologyLink, 'reason' | 'reason_text'>): string {
  if (link.reason_text && link.reason_text.trim()) return link.reason_text.trim()
  if (link.reason && Object.prototype.hasOwnProperty.call(ERROR_CODE_TEXT, link.reason)) {
    return ERROR_CODE_TEXT[link.reason]
  }
  return link.reason ?? ''
}

export function getTargetErrorText(error: string | null): string {
  if (!error) return ''
  return Object.prototype.hasOwnProperty.call(ERROR_CODE_TEXT, error)
    ? ERROR_CODE_TEXT[error]
    : error
}

export function getErrorAdvice(reason: string | null | undefined): string {
  if (!reason) return ''
  return Object.prototype.hasOwnProperty.call(ERROR_ADVICE, reason)
    ? ERROR_ADVICE[reason]
    : ''
}

export function fmtLatencyMs(ms: number | null | undefined, spaced = false): string {
  if (ms == null || !Number.isFinite(ms)) return '—'
  if (ms < 1) return spaced ? '<1 ms' : '<1ms'
  return spaced ? `${Math.round(ms)} ms` : `${Math.round(ms)}ms`
}

export function fmtBpsShort(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps) || bps < 0) return '—'
  if (bps === 0) return '0'
  if (bps >= 1024 ** 3) return `${(bps / 1024 ** 3).toFixed(1)}G`
  if (bps >= 1024 ** 2) return `${(bps / 1024 ** 2).toFixed(1)}M`
  if (bps >= 1024) return `${Math.round(bps / 1024)}K`
  return `${Math.round(bps)}B`
}

export function fmtBpsFull(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps) || bps < 0) return '—'
  if (bps === 0) return '0 B/s'
  if (bps >= 1024 ** 3) return `${(bps / 1024 ** 3).toFixed(2)} GiB/s`
  if (bps >= 1024 ** 2) return `${(bps / 1024 ** 2).toFixed(1)} MiB/s`
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KiB/s`
  return `${Math.round(bps)} B/s`
}

export function fmtRelativeTime(
  unixSec: number | null | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): string {
  if (unixSec == null || !Number.isFinite(unixSec) || unixSec <= 0) return '—'
  const diffSec = Math.max(0, Math.floor(nowSec - unixSec))
  if (diffSec < 5) return '刚刚'
  if (diffSec < 60) return `${diffSec} 秒前`
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`
  return `${Math.floor(diffSec / 86400)} 天前`
}

export function formatLinkOrigin(
  link: TopologyLink,
  srvMap: Map<number, TopologyServer>,
  extMap: Map<number, TopologyExtEntry>,
): string {
  if (link.kind === 'ext_entry' && link.from.ext_entry_id != null) {
    const ext = extMap.get(link.from.ext_entry_id)
    const name = ext ? ext.name : `外部入口 #${link.from.ext_entry_id}`
    return link.from.port != null ? `${name}:${link.from.port}` : name
  }
  const srv = link.from.server_id != null ? srvMap.get(link.from.server_id) : undefined
  const srvName = srv
    ? srv.name
    : link.from.server_id != null
      ? `服务器 #${link.from.server_id}`
      : '全局出站'
  if (link.kind === 'chain_outbound') {
    const outName = link.from.outbound_name || '链式出站'
    return `${srvName} · ${outName}`
  }
  return link.from.port != null ? `${srvName}:${link.from.port}` : srvName
}

export function formatLinkTarget(link: TopologyLink, srvMap: Map<number, TopologyServer>): string {
  const srv = link.to.server_id != null ? srvMap.get(link.to.server_id) : undefined
  const base = srv ? srv.name : link.to.host || '未知目标'
  return link.to.port != null ? `${base}:${link.to.port}` : base
}

// =============================================================================
// Label width measurement & semantic fitting (NEVER splits numbers like "1…s"!)
// =============================================================================

export function estimateLabelPx(text: string, bold = false): number {
  let px = 0
  const scale = bold ? 1.05 : 1.0
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0
    if (code >= 0x2e80) {
      px += 11.4 * scale
    } else if (ch === '·' || ch === ' ') {
      px += 5.4 * scale
    } else {
      px += 6.9 * scale
    }
  }
  return px
}

function truncateTextTail(
  text: string,
  maxPx: number,
  bold: boolean,
  measure: (t: string, b: boolean) => number,
): string {
  if (measure(text, bold) <= maxPx) return text
  const chars = [...text]
  while (chars.length > 2) {
    chars.pop()
    const cand = `${chars.join('')}…`
    if (measure(cand, bold) <= maxPx) return cand
  }
  return `${chars.join('')}…`
}

export function fitLabelText(
  text: string,
  maxPx: number,
  bold = false,
  measureFn?: (t: string, b: boolean) => number,
): string {
  const measure = measureFn ?? estimateLabelPx
  if (measure(text, bold) <= maxPx) return text

  // Never split digits in the middle: drop secondary " · " segments from the right first,
  // preserving prefix + primary metric; only truncate non-numeric prefix text if still too wide.
  const parts = text.split(' · ')
  if (parts.length > 1) {
    // Try dropping trailing secondary segments one by one (e.g. rate -> latency)
    for (let keep = parts.length - 1; keep >= 2; keep--) {
      const cand = parts.slice(0, keep).join(' · ')
      if (measure(cand, bold) <= maxPx) return cand
    }
    // Try truncating the name/prefix part (parts[0]) while keeping the important tail (parts[last]) intact!
    const tail = ` · ${parts[parts.length - 1]}`
    const tailW = measure(tail, bold)
    if (tailW < maxPx - 24) {
      const headBudget = maxPx - tailW
      const trimmedHead = truncateTextTail(parts[0], headBudget, bold, measure)
      return `${trimmedHead}${tail}`
    }
    if (measure(parts[0], bold) <= maxPx) return parts[0]
  }

  return truncateTextTail(text, maxPx, bold, measure)
}

export function formatSingleLinkLabel(link: TopologyLink): string {
  if (link.kind === 'ext_entry') {
    const fp = link.from.port != null ? `:${link.from.port}` : ''
    const tp = link.to.port != null ? `:${link.to.port}` : ''
    return `${fp}→${tp} · 未检测`
  }
  if (link.kind === 'chain_outbound') {
    const tag = link.from.outbound_name ? `出站：${link.from.outbound_name}` : '链式出站'
    if (link.status === 'down') return `${tag} · ${getReasonText(link) || '故障'}`
    if (link.status === 'unknown') return `${tag} · 未检测`
    if (link.status === 'disabled') return `${tag} · 已停用`
    return link.latency_ms != null ? `${tag} · ${fmtLatencyMs(link.latency_ms)}` : `${tag} · 正常`
  }
  const portPrefix = link.from.port != null ? `:${link.from.port}` : link.name
  if (link.status === 'down') return `${portPrefix} · ${getReasonText(link) || '故障'}`
  if (link.status === 'disabled') return `${portPrefix} · 已停用`
  if (link.status === 'unknown') return `${portPrefix} · 未检测`
  const parts = [portPrefix]
  if (link.latency_ms != null) parts.push(fmtLatencyMs(link.latency_ms))
  if (link.loss_percent != null && link.loss_percent > 0) {
    parts.push(`${link.loss_percent.toFixed(1)}%丢包`)
  } else if (link.up_bps != null || link.down_bps != null) {
    const sum = (link.up_bps ?? 0) + (link.down_bps ?? 0)
    if (sum > 0) parts.push(fmtBpsShort(sum))
  }
  if (parts.length === 1) {
    parts.push(getLinkStatusLabel(link.status, link.reason))
  }
  return parts.join(' · ')
}

export function formatMergedEdgeLabel(edge: Pick<MergedTopologyEdge, 'links' | 'primary'>): string {
  const n = edge.links.length
  if (n <= 1) return formatSingleLinkLabel(edge.primary)
  const downCnt = edge.links.filter((l) => l.status === 'down').length
  const degCnt = edge.links.filter((l) => l.status === 'degraded').length
  if (downCnt === n) return `${n} 条规则 · ${getReasonText(edge.primary) || '全部故障'}`
  if (downCnt > 0) return `${n} 条规则 · ${downCnt} 条故障`
  if (degCnt === n) {
    return `${n} 条规则 · ${edge.primary.latency_ms != null ? fmtLatencyMs(edge.primary.latency_ms) : '质量下降'}`
  }
  if (degCnt > 0) return `${n} 条规则 · ${degCnt} 条质量下降`
  if (edge.primary.status === 'ok') {
    return `${n} 条规则 · ${edge.primary.latency_ms != null ? fmtLatencyMs(edge.primary.latency_ms) : '正常'}`
  }
  if (edge.primary.status === 'disabled') return `${n} 条规则 · 已停用`
  return `${n} 条规则 · 未检测`
}

// =============================================================================
// Filtering & Merging
// =============================================================================

export function filterTopologyLinks(
  links: TopologyLink[],
  servers: TopologyServer[],
  extEntries: TopologyExtEntry[],
  paths: TopologyPath[],
  filters: TopologyFilterState,
): TopologyLink[] {
  const srvMap = new Map(servers.map((s) => [s.id, s]))
  const extMap = new Map(extEntries.map((x) => [x.id, x]))
  const pathMap = new Map(paths.map((p) => [p.sub_node_id, p]))

  let traceLinkIds: Set<string> | null = null
  if (filters.traceSubNodeId != null) {
    const p = pathMap.get(filters.traceSubNodeId)
    traceLinkIds = new Set(
      (p?.hops ?? []).map((h) => h.link_id).filter((id): id is string => Boolean(id)),
    )
  }

  const q = filters.search.trim().toLowerCase()

  return links.filter((l) => {
    if (traceLinkIds && !traceLinkIds.has(l.id)) return false
    if (filters.onlyAbnormal && l.status !== 'down' && l.status !== 'degraded') return false
    if (filters.status !== 'all' && l.status !== filters.status) return false
    if (filters.kind !== 'all' && l.kind !== filters.kind) return false
    if (q) {
      const fromSrv = l.from.server_id != null ? srvMap.get(l.from.server_id) : undefined
      const fromExt = l.from.ext_entry_id != null ? extMap.get(l.from.ext_entry_id) : undefined
      const toSrv = l.to.server_id != null ? srvMap.get(l.to.server_id) : undefined
      const subNames = l.sub_node_ids
        .map((id) => pathMap.get(id)?.name ?? '')
        .join(' ')
      const hay = [
        l.name,
        l.id,
        fromSrv?.name,
        fromSrv?.address,
        fromExt?.name,
        fromExt?.host,
        toSrv?.name,
        toSrv?.address,
        l.to.host,
        l.from.port != null ? String(l.from.port) : '',
        l.to.port != null ? String(l.to.port) : '',
        l.from.outbound_name,
        getReasonText(l),
        subNames,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
}

export function mergeTopologyLinks(links: TopologyLink[]): MergedTopologyEdge[] {
  const byKey = new Map<string, TopologyLink[]>()
  for (const l of links) {
    if (l.kind === 'ext_entry' || l.from.server_id == null || l.to.server_id == null) continue
    const key = `${l.from.server_id}->${l.to.server_id}`
    const arr = byKey.get(key)
    if (arr) arr.push(l)
    else byKey.set(key, [l])
  }

  const edges: MergedTopologyEdge[] = []
  for (const [key, group] of byKey.entries()) {
    const sorted = [...group].sort(
      (a, b) => STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status] || a.id.localeCompare(b.id),
    )
    const primary = sorted[0]
    let totalUp: number | null = null
    let totalDown: number | null = null
    let totalConns: number | null = null
    for (const l of sorted) {
      if (l.up_bps != null) totalUp = (totalUp ?? 0) + l.up_bps
      if (l.down_bps != null) totalDown = (totalDown ?? 0) + l.down_bps
      if (l.connections != null) totalConns = (totalConns ?? 0) + l.connections
    }
    const totalBps =
      totalUp != null || totalDown != null ? (totalUp ?? 0) + (totalDown ?? 0) : null
    edges.push({
      key,
      fromServerId: primary.from.server_id!,
      toServerId: primary.to.server_id!,
      links: sorted,
      primary,
      status: primary.status,
      totalUpBps: totalUp,
      totalDownBps: totalDown,
      totalBps,
      totalConns,
    })
  }
  edges.sort((a, b) => STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status] || a.key.localeCompare(b.key))
  return edges
}

export function groupExternalTargetLinks(links: TopologyLink[]): Map<number, TopologyLink[]> {
  const m = new Map<number, TopologyLink[]>()
  for (const l of links) {
    if (l.kind === 'ext_entry' || l.from.server_id == null || l.to.server_id != null) continue
    const list = m.get(l.from.server_id) ?? []
    list.push(l)
    m.set(l.from.server_id, list)
  }
  m.forEach((list) =>
    list.sort((a, b) => STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status] || a.id.localeCompare(b.id)),
  )
  return m
}

// =============================================================================
// Cycle-safe Topological Column Layering
// =============================================================================

export interface ComputeColumnsOptions {
  allLinks?: TopologyLink[]
  extEntries?: TopologyExtEntry[]
  extTargetLinksByServer?: Map<number, TopologyLink[]>
  tracePath?: TopologyPath | null
  hasFilter?: boolean
}

export function computeTopologyColumns(
  servers: TopologyServer[],
  visibleEdges: MergedTopologyEdge[],
  options: ComputeColumnsOptions = {},
): { columns: TopologyColumn[]; standaloneServers: TopologyServer[] } {
  const {
    allLinks,
    extEntries = [],
    extTargetLinksByServer = new Map<number, TopologyLink[]>(),
    tracePath = null,
    hasFilter = false,
  } = options

  const srvMap = new Map(servers.map((s) => [s.id, s]))

  // 1. Determine truly standalone servers using ALL links + ALL extEntries (never filtered/folded!)
  const hasAnyRelationIds = new Set<number>()
  if (allLinks) {
    for (const l of allLinks) {
      if (l.from.server_id != null) hasAnyRelationIds.add(l.from.server_id)
      if (l.to.server_id != null) hasAnyRelationIds.add(l.to.server_id)
    }
  } else {
    for (const e of visibleEdges) {
      hasAnyRelationIds.add(e.fromServerId)
      hasAnyRelationIds.add(e.toServerId)
    }
    extTargetLinksByServer.forEach((list, sid) => {
      if (list.length > 0) hasAnyRelationIds.add(sid)
    })
  }
  for (const x of extEntries) {
    hasAnyRelationIds.add(x.target_server_id)
  }

  // Standalone servers only shown when not filtering/tracing (and truly have zero links/extEntries)
  const standaloneServers =
    hasFilter || tracePath
      ? []
      : servers.filter((s) => !hasAnyRelationIds.has(s.id))

  // 2. Determine which servers belong on the graph canvas:
  //    - endpoints of visibleEdges
  //    - hops of tracePath
  //    - servers with attached extEntries (when not filtered out)
  //    - servers with visible external-target links (to.server_id == null)
  const canvasSrvIds = new Set<number>()
  for (const e of visibleEdges) {
    if (srvMap.has(e.fromServerId)) canvasSrvIds.add(e.fromServerId)
    if (srvMap.has(e.toServerId)) canvasSrvIds.add(e.toServerId)
  }
  if (tracePath) {
    for (const hop of tracePath.hops) {
      if (hop.server_id != null && srvMap.has(hop.server_id)) {
        canvasSrvIds.add(hop.server_id)
      }
    }
  }
  if (!hasFilter && !tracePath) {
    for (const x of extEntries) {
      if (srvMap.has(x.target_server_id)) canvasSrvIds.add(x.target_server_id)
    }
  }
  extTargetLinksByServer.forEach((list, sid) => {
    if (list.length > 0 && srvMap.has(sid)) canvasSrvIds.add(sid)
  })

  const visServers = servers.filter((s) => canvasSrvIds.has(s.id))
  if (visServers.length === 0) {
    return { columns: [], standaloneServers }
  }

  const visIds = new Set(visServers.map((s) => s.id))
  const adj = new Map<number, number[]>()
  const inDeg = new Map<number, number>()
  const outDeg = new Map<number, number>()
  const depth = new Map<number, number>()

  for (const s of visServers) {
    adj.set(s.id, [])
    inDeg.set(s.id, 0)
    outDeg.set(s.id, 0)
    depth.set(s.id, 0)
  }
  for (const e of visibleEdges) {
    if (e.fromServerId === e.toServerId) continue
    if (visIds.has(e.fromServerId) && visIds.has(e.toServerId)) {
      adj.get(e.fromServerId)!.push(e.toServerId)
      inDeg.set(e.toServerId, (inDeg.get(e.toServerId) ?? 0) + 1)
      outDeg.set(e.fromServerId, (outDeg.get(e.fromServerId) ?? 0) + 1)
    }
  }

  // Kahn's topological sort with deterministic cycle breaking
  const processed = new Set<number>()
  const queue: number[] = []
  for (const s of visServers) {
    if ((inDeg.get(s.id) ?? 0) === 0) queue.push(s.id)
  }

  while (processed.size < visServers.length) {
    if (queue.length === 0) {
      let pick: TopologyServer | null = null
      for (const s of visServers) {
        if (processed.has(s.id)) continue
        if (
          !pick ||
          (s.depth ?? 0) < (pick.depth ?? 0) ||
          ((s.depth ?? 0) === (pick.depth ?? 0) &&
            (inDeg.get(s.id) ?? 0) < (inDeg.get(pick.id) ?? 0))
        ) {
          pick = s
        }
      }
      if (!pick) break
      queue.push(pick.id)
    }

    const u = queue.shift()!
    if (processed.has(u)) continue
    processed.add(u)
    const du = depth.get(u) ?? 0
    for (const v of adj.get(u) ?? []) {
      if (processed.has(v)) continue
      depth.set(v, Math.max(depth.get(v) ?? 0, du + 1))
      const nextDeg = (inDeg.get(v) ?? 1) - 1
      inDeg.set(v, nextDeg)
      if (nextDeg <= 0) queue.push(v)
    }
  }

  // Place degree-0 direct landing servers (only ext_entry, no server-to-server edges) in the landing column when multi-tier
  const maxDepth = Math.max(0, ...depth.values())
  if (maxDepth > 0) {
    for (const s of visServers) {
      const deg = (inDeg.get(s.id) ?? 0) + (outDeg.get(s.id) ?? 0)
      if (deg === 0 && (s.role === 'landing' || s.role === 'standalone')) {
        depth.set(s.id, maxDepth)
      }
    }
  }

  const columns: TopologyColumn[] = []
  for (let t = 0; t <= maxDepth; t++) {
    const colServers = visServers.filter((s) => (depth.get(s.id) ?? 0) === t)
    if (colServers.length === 0) continue
    const title =
      maxDepth === 0
        ? '服务器'
        : t === 0
          ? '入口服务器'
          : t === maxDepth
            ? '落地服务器'
            : '中转服务器'
    columns.push({
      key: `tier-${t}`,
      tier: t,
      title,
      servers: colServers,
      x: 0,
      w: 0,
      headerY: 12,
      minY: 38,
      maxY: 92,
    })
  }

  return { columns, standaloneServers }
}

// =============================================================================
// Graph Geometry & Smart Label Placement
// =============================================================================

export function segIntersectsRect(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  r: { x: number; y: number; w: number; h: number },
): boolean {
  if (
    Math.max(x1, x2) < r.x ||
    Math.min(x1, x2) > r.x + r.w ||
    Math.max(y1, y2) < r.y ||
    Math.min(y1, y2) > r.y + r.h
  ) {
    return false
  }
  for (let i = 0; i <= 12; i++) {
    const t = i / 12
    const px = x1 + (x2 - x1) * t
    const py = y1 + (y2 - y1) * t
    if (px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h) return true
  }
  return false
}

function pointAtFrac(pts: LayoutPoint[], frac: number): LayoutPoint {
  let tot = 0
  const lens = [0]
  for (let i = 1; i < pts.length; i++) {
    tot += Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y)
    lens.push(tot)
  }
  const target = tot * frac
  for (let i = 1; i < pts.length; i++) {
    if (lens[i] >= target || i === pts.length - 1) {
      const seg = lens[i] - lens[i - 1] || 1
      const f = (target - lens[i - 1]) / seg
      return {
        x: pts[i - 1].x + (pts[i].x - pts[i - 1].x) * f,
        y: pts[i - 1].y + (pts[i].y - pts[i - 1].y) * f,
      }
    }
  }
  return pts[0] ?? { x: 0, y: 0 }
}

export function layoutTopologyGraph(
  columnsInput: TopologyColumn[],
  visibleEdges: MergedTopologyEdge[],
  extByTargetSrv: ExtEntriesByServer,
  srvErrCounts: Map<number, number>,
  srvWarnCounts: Map<number, number>,
  options: TopologyLayoutOptions = {},
): TopologyGraphLayout {
  const columns = columnsInput.map((c) => ({ ...c }))
  const nodeRects = new Map<number, LayoutNodeRect>()
  const cardW = columns.length <= 3 ? 236 : 198
  const gutter = columns.length <= 3 ? 190 : 114
  const gapY = 12
  const startX = 16
  const headerY = 12
  const startY = 38
  const measureFn = options.measureTextPx ?? estimateLabelPx
  const extTargetLinksByServer = options.extTargetLinksByServer ?? new Map<number, TopologyLink[]>()

  let curX = startX
  columns.forEach((col, cIdx) => {
    let y = startY
    col.x = curX
    col.w = cardW
    col.headerY = headerY
    for (const s of col.servers) {
      const extList = extByTargetSrv.get(s.id) ?? []
      const extRows = Math.min(2, extList.length) + (extList.length > 2 ? 1 : 0)
      const extTargetList = extTargetLinksByServer.get(s.id) ?? []
      const hasExtTargetRow = extTargetList.length > 0
      const hasExtra =
        (s.alerts && s.alerts.length > 0) ||
        !s.online ||
        (srvErrCounts.get(s.id) ?? 0) > 0 ||
        (srvWarnCounts.get(s.id) ?? 0) > 0 ||
        Boolean(options.showSources)
      const h =
        (hasExtra ? 106 : 84) +
        (extRows > 0 ? extRows * 25 + 6 : 0) +
        (hasExtTargetRow ? 26 : 0)
      nodeRects.set(s.id, {
        serverId: s.id,
        server: s,
        colIdx: cIdx,
        x: curX,
        y,
        w: cardW,
        h,
        cx: curX + cardW / 2,
        cy: y + h / 2,
      })
      y += h + gapY
    }
    col.minY = startY
    col.maxY = Math.max(startY + 54, y - gapY)
    curX += cardW + gutter
  })

  const maxColH = Math.max(110, ...columns.map((c) => c.maxY - startY))
  for (const col of columns) {
    const h = col.maxY - startY
    if (h < maxColH - 20) {
      const shift = Math.round((maxColH - h) / 2)
      for (const s of col.servers) {
        const r = nodeRects.get(s.id)
        if (r) {
          r.y += shift
          r.cy += shift
        }
      }
      col.minY += shift
      col.maxY += shift
    }
  }

  const outMap = new Map<number, MergedTopologyEdge[]>()
  const inMap = new Map<number, MergedTopologyEdge[]>()
  for (const e of visibleEdges) {
    if (!nodeRects.has(e.fromServerId) || !nodeRects.has(e.toServerId)) continue
    const o = outMap.get(e.fromServerId) ?? []
    o.push(e)
    outMap.set(e.fromServerId, o)
    const i = inMap.get(e.toServerId) ?? []
    i.push(e)
    inMap.set(e.toServerId, i)
  }
  outMap.forEach((list) =>
    list.sort((a, b) => (nodeRects.get(a.toServerId)?.cy ?? 0) - (nodeRects.get(b.toServerId)?.cy ?? 0)),
  )
  inMap.forEach((list) =>
    list.sort((a, b) => (nodeRects.get(a.fromServerId)?.cy ?? 0) - (nodeRects.get(b.fromServerId)?.cy ?? 0)),
  )

  const anchorY = (rect: LayoutNodeRect, list: MergedTopologyEdge[] | undefined, edge: MergedTopologyEdge) => {
    const n = list?.length ?? 0
    if (n <= 1) return rect.cy
    const idx = list!.indexOf(edge)
    const pad = 16
    return rect.y + pad + ((rect.h - pad * 2) * idx) / (n - 1)
  }

  const globalMaxY = Math.max(...columns.map((c) => c.maxY), 150)
  let botLane = 0

  const rawEdges: Array<{
    edge: MergedTopologyEdge
    pts: LayoutPoint[]
    isSkip: boolean
    x1: number
    x2: number
  }> = []

  for (const e of visibleEdges) {
    const src = nodeRects.get(e.fromServerId)
    const dst = nodeRects.get(e.toServerId)
    if (!src || !dst) continue
    const x1 = src.x + src.w
    const y1 = anchorY(src, outMap.get(e.fromServerId), e)
    const x2 = dst.x
    const y2 = anchorY(dst, inMap.get(e.toServerId), e)
    const isSkip = dst.colIdx > src.colIdx + 1 || dst.colIdx <= src.colIdx
    let pts: LayoutPoint[]
    if (!isSkip && x2 > x1 + 20) {
      pts =
        Math.abs(y1 - y2) < 2
          ? [
              { x: x1, y: y1 },
              { x: x2, y: y2 },
            ]
          : [
              { x: x1, y: y1 },
              { x: x1 + 18, y: y1 },
              { x: x2 - 18, y: y2 },
              { x: x2, y: y2 },
            ]
    } else {
      const lane = botLane++
      const hy = globalMaxY + 16 + lane * 24
      const gx1 = x1 + 12 + (lane % 3) * 5
      const gx2 = x2 - 12 - (lane % 3) * 5
      pts = [
        { x: x1, y: y1 },
        { x: gx1, y: y1 },
        { x: gx1, y: hy },
        { x: gx2, y: hy },
        { x: gx2, y: y2 },
        { x: x2, y: y2 },
      ]
    }
    rawEdges.push({ edge: e, pts, isSkip, x1, x2 })
  }

  const allCardRects = [...nodeRects.values()]
  const placedLabels: LayoutLabelBox[] = []

  const edgeGeoms: LayoutEdgeGeom[] = rawEdges.map((re, myIdx) => {
    const e = re.edge
    const fullText = formatMergedEdgeLabel(e)
    const hasFaultIcon = e.status === 'down'
    const isBold = e.status === 'down' || e.status === 'degraded'
    const iconReserve = hasFaultIcon ? 22 : 10
    const maxPillW = gutter - 4
    const maxTextW = Math.max(48, maxPillW - iconReserve - 12)
    const displayText = fitLabelText(fullText, maxTextW, isBold, measureFn)
    const measuredW = measureFn(displayText, isBold)
    const lw = Math.min(maxPillW, Math.max(64, Math.ceil(measuredW + iconReserve + 16)))
    const lh = 22

    const hitsCardsOrLabels = (rx: number, ry: number) => {
      for (const c of allCardRects) {
        if (rx < c.x + c.w + 3 && rx + lw > c.x - 3 && ry < c.y + c.h + 3 && ry + lh > c.y - 3) {
          return true
        }
      }
      for (const pl of placedLabels) {
        if (rx < pl.x + pl.w + 3 && rx + lw > pl.x - 3 && ry < pl.y + pl.h + 3 && ry + lh > pl.y - 3) {
          return true
        }
      }
      return false
    }

    const otherEdgeHitCount = (rx: number, ry: number) => {
      const box = { x: rx - 2, y: ry - 2, w: lw + 4, h: lh + 4 }
      let cnt = 0
      for (let oi = 0; oi < rawEdges.length; oi++) {
        if (oi === myIdx) continue
        const opts = rawEdges[oi].pts
        for (let k = 1; k < opts.length; k++) {
          if (segIntersectsRect(opts[k - 1].x, opts[k - 1].y, opts[k].x, opts[k].y, box)) {
            cnt++
            break
          }
        }
      }
      return cnt
    }

    const fracs = re.isSkip ? [0.5, 0.42, 0.58, 0.35, 0.65] : [0.5, 0.36, 0.64, 0.28, 0.72]
    let chosen: LayoutLabelBox | null = null
    let bestScore = Infinity

    for (const f of fracs) {
      const pt = pointAtFrac(re.pts, f)
      let rx = pt.x - lw / 2
      if (!re.isSkip) rx = Math.max(re.x1 + 2, Math.min(re.x2 - lw - 2, rx))
      const ry = pt.y - lh / 2
      if (hitsCardsOrLabels(rx, ry)) continue
      const oh = otherEdgeHitCount(rx, ry)
      const score = oh * 100 + Math.abs(f - 0.5) * 10
      if (score < bestScore) {
        bestScore = score
        chosen = { x: rx, y: ry, w: lw, h: lh, text: displayText, fullText, leader: null }
      }
      if (oh === 0) break
    }

    if (!chosen || bestScore >= 100) {
      const anchor = pointAtFrac(re.pts, 0.5)
      for (const dy of [-24, 24, -46, 46, -68, 68]) {
        let rx = anchor.x - lw / 2
        if (!re.isSkip) rx = Math.max(re.x1 + 2, Math.min(re.x2 - lw - 2, rx))
        const ry = anchor.y + dy - lh / 2
        if (hitsCardsOrLabels(rx, ry)) continue
        const oh = otherEdgeHitCount(rx, ry)
        const score = oh * 100 + Math.abs(dy) * 0.5 + 15
        if (score < bestScore) {
          bestScore = score
          chosen = {
            x: rx,
            y: ry,
            w: lw,
            h: lh,
            text: displayText,
            fullText,
            leader: { x1: anchor.x, y1: anchor.y, x2: rx + lw / 2, y2: ry + lh / 2 },
          }
        }
        if (oh === 0) break
      }
    }

    if (!chosen) {
      const anchor = pointAtFrac(re.pts, 0.5)
      let rx = anchor.x - lw / 2
      if (!re.isSkip) rx = Math.max(re.x1 + 2, Math.min(re.x2 - lw - 2, rx))
      chosen = { x: rx, y: anchor.y - lh / 2, w: lw, h: lh, text: displayText, fullText, leader: null }
    }

    placedLabels.push(chosen)
    return { edge: e, pts: re.pts, isSkip: re.isSkip, labelBox: chosen }
  })

  const maxX = Math.max(360, curX - gutter + 20)
  const maxY = Math.max(
    140,
    globalMaxY + (botLane > 0 ? 22 + botLane * 24 : 18),
    ...placedLabels.map((l) => l.y + l.h + 14),
  )

  return { columns, nodeRects, edgeGeoms, bounds: { maxX, maxY }, cardW, gutter }
}

// =============================================================================
// User-selected / Hovered Edge Display Override
// =============================================================================

export function resolveUserEdgeDisplay(
  eg: LayoutEdgeGeom,
  activeUser: TopologySourceUser | null,
  gutter: number,
  measureFn?: (t: string, b: boolean) => number,
): ResolvedEdgeDisplay {
  const e = eg.edge
  if (!activeUser) {
    return { status: e.status, labelBox: eg.labelBox, isUserRelated: true }
  }

  const userLinkIds = new Set<string>()
  for (const r of activeUser.routes) {
    if (r.ambiguous) continue
    for (const lid of r.link_ids) userLinkIds.add(lid)
  }

  const matchedLinks = e.links.filter((l) => userLinkIds.has(l.id))
  const isUserRelated = matchedLinks.length > 0
  if (!isUserRelated) {
    return { status: e.status, labelBox: eg.labelBox, isUserRelated: false }
  }

  let effStatus: TopologyLinkStatus = e.status
  let effFullText = eg.labelBox.fullText
  if (matchedLinks.length === 1) {
    effStatus = matchedLinks[0].status
    effFullText = formatSingleLinkLabel(matchedLinks[0])
  } else if (matchedLinks.length > 1) {
    const sorted = [...matchedLinks].sort((a, b) => STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status])
    effStatus = sorted[0].status
    effFullText = formatMergedEdgeLabel({ links: sorted, primary: sorted[0] })
  }

  const measure = measureFn ?? estimateLabelPx
  const hasFault = effStatus === 'down'
  const isBold = effStatus === 'down' || effStatus === 'degraded'
  const iconRes = hasFault ? 22 : 10
  const maxPW = Math.max(eg.labelBox.w, gutter - 4)
  const maxTW = Math.max(48, maxPW - iconRes - 12)
  const effText = fitLabelText(effFullText, maxTW, isBold, measure)
  const mW = measure(effText, isBold)
  const newW = Math.min(maxPW, Math.max(64, Math.ceil(mW + iconRes + 16)))
  const cx = eg.labelBox.x + eg.labelBox.w / 2

  return {
    status: effStatus,
    labelBox: {
      ...eg.labelBox,
      x: cx - newW / 2,
      w: newW,
      text: effText,
      fullText: effFullText,
    },
    isUserRelated: true,
  }
}

// =============================================================================
// Region Aggregation (Strictly Conserving Connections & BPS; Handles Multi-Region!)
// =============================================================================

function resolveSourceRegion(s: TopologySourceUser['sources'][number]): {
  key: string
  cc: string
  label: string
} {
  if (s.kind === 'unknown_relay') {
    return { key: ':未知（经中转）', cc: '', label: '未知（经中转）' }
  }
  if (s.kind === 'hidden_ext') {
    return { key: ':未知（经外部入口）', cc: '', label: '未知（经外部入口）' }
  }
  const label = s.region || s.country_code || '未知地区'
  const cc = s.country_code || ''
  return { key: `${cc}:${label}`, cc, label }
}

export function aggregateSourcesByRegion(users: TopologySourceUser[]): TopologyRegionGroup[] {
  const byKey = new Map<string, TopologyRegionGroup>()

  const addBucket = (
    key: string,
    countryCode: string,
    regionLabel: string,
    conns: number,
    bps: number | null,
    userId: number,
  ) => {
    const cur = byKey.get(key)
    if (!cur) {
      byKey.set(key, {
        key,
        countryCode,
        regionLabel,
        connections: conns,
        bps,
        userIds: [userId],
      })
      return
    }
    cur.connections += conns
    if (bps != null) cur.bps = (cur.bps ?? 0) + bps
    if (!cur.userIds.includes(userId)) cur.userIds.push(userId)
  }

  for (const u of users) {
    const hasPerSourceConns =
      u.sources.length > 0 && u.sources.every((s) => s.connections != null && s.connections >= 0)
    const srcConnSum = hasPerSourceConns
      ? u.sources.reduce((acc, s) => acc + (s.connections ?? 0), 0)
      : 0

    if (hasPerSourceConns && srcConnSum === u.connections) {
      for (const s of u.sources) {
        const reg = resolveSourceRegion(s)
        addBucket(reg.key, reg.cc, reg.label, s.connections ?? 0, s.bps, u.user_id)
      }
    } else if (u.sources.length > 0) {
      // Cannot split by connection count: check whether all sources share the same region
      const distinct = new Map<string, { key: string; cc: string; label: string }>()
      for (const s of u.sources) {
        const reg = resolveSourceRegion(s)
        distinct.set(reg.key, reg)
      }
      if (distinct.size === 1) {
        const only = [...distinct.values()][0]
        addBucket(only.key, only.cc, only.label, u.connections, u.bps, u.user_id)
      } else {
        addBucket(':多个地区（无法拆分）', '', '多个地区（无法拆分）', u.connections, u.bps, u.user_id)
      }
    } else {
      const label =
        u.via === 'ext_entry'
          ? '未知（经外部入口）'
          : u.via === 'direct'
            ? '未知地区'
            : '未知（经中转）'
      addBucket(`:${label}`, '', label, u.connections, u.bps, u.user_id)
    }
  }

  return [...byKey.values()].sort((a, b) => (b.bps ?? -1) - (a.bps ?? -1) || b.connections - a.connections)
}

// =============================================================================
// Diagnostic Masking (Default Masks IPs & Usernames)
// =============================================================================

const IPV4_RE = /\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g
const IPV6_RE = /\b([0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}):[0-9a-fA-F:]+\b/g

export function maskDiagnosticText(
  text: string,
  maskSensitive: boolean,
  usernames: string[] = [],
): string {
  if (!maskSensitive) return text
  let out = text
    .replace(IPV4_RE, '$1.$2.***.***')
    .replace(IPV6_RE, '$1::***')
  for (const raw of usernames) {
    const name = raw.trim()
    if (!name) continue
    const masked = name.length <= 2 ? '***' : `${name.slice(0, 2)}***`
    out = out.split(name).join(masked)
  }
  return out
}

// =============================================================================
// Link Detail Matching (Prevents Stale keepPreviousData Bleeding Across Links)
// =============================================================================

export function resolveMatchedLinkDetail(
  detail: TopologyLinkDetailResponse | undefined,
  activeLinkId: string | null,
): TopologyLinkDetailResponse | null {
  if (!detail || !activeLinkId) return null
  return detail.link?.id === activeLinkId ? detail : null
}
