import { ApiError } from '@/api/http'
import type { Forward, ForwardChainHop, Inbound, RelayInboundSummary } from '@/api/types'
import { getProtocolMeta, isPortRangeInbound as isPortRangeProtocol } from '@/lib/protocols'

/** 将中转相关错误码统一翻译为中文提示 */
export function formatRelayApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    switch (err.code) {
      case 'relay_unsupported':
        return err.message || '该入站暂不支持创建转发'
      case 'relay_locked':
        return '转发的目标与负载均衡由落地入站锁定，无法手动修改'
      case 'relay_port_conflict':
        return err.message || '端口范围调整后与转发服务器上的已有端口冲突，请先调整对应转发的起始端口'
      case 'forward_chain_too_long':
        return '转发链路总跳数不能超过 5 跳'
      case 'forward_chain_cycle':
        return '所选目标会形成循环引用，请选择其它转发或入站'
      case 'forward_in_use':
        return formatForwardDeleteError(err)
      case 'port_conflict':
        return err.message || '监听端口与该服务器上的其他入站或转发冲突'
      case 'no_free_port':
        return '该中转服务器已无可用连续空闲端口，请手动指定起始端口或释放已有端口'
      default:
        return err.message || fallback
    }
  }
  return err instanceof Error ? err.message : fallback
}

/** 判断入站是否为端口范围类（Snell / SS2022 ChaCha20 每用户端口） */
export function isPortRangeInbound(ib: Pick<Inbound, 'protocol' | 'settings'> | null | undefined): boolean {
  if (!ib) return false
  return isPortRangeProtocol(ib.protocol, ib.settings)
}

export interface InboundPortRange {
  start: number
  end: number
  span: number
}

/** 提取端口范围类入站的 [start, end] 与跨度；单端口入站返回 null */
export function getInboundPortRange(
  ib: Pick<Inbound, 'protocol' | 'settings'> | null | undefined,
): InboundPortRange | null {
  if (!isPortRangeInbound(ib)) return null
  const start = typeof ib?.settings?.port_range_start === 'number' ? ib.settings.port_range_start : 0
  const end = typeof ib?.settings?.port_range_end === 'number' ? ib.settings.port_range_end : 0
  if (start <= 0 || end < start) return null
  return { start, end, span: end - start + 1 }
}

export const FORWARD_HEALTH_ERROR_ZH: Record<string, string> = {
  timeout: '连接超时',
  refused: '连接被拒绝',
  dns: 'DNS 解析失败',
  unreachable: '网络不可达',
  connect: '建连失败',
}

export function formatPortRange(port: number, portEnd?: number | null): string {
  if (portEnd && portEnd > port) {
    return `${port}–${portEnd}`
  }
  return String(port)
}

export function formatForwardListen(
  listen: string,
  port: number,
  portEnd?: number | null,
  publicPort?: number | null,
): string {
  const ip = listen || '::'
  const host = ip.includes(':') && !ip.startsWith('[') ? `[${ip}]` : ip
  const listenRange = formatPortRange(port, portEnd)
  if (publicPort && publicPort > 0 && publicPort !== port) {
    const span = portEnd && portEnd > port ? portEnd - port + 1 : 1
    const pubRange = span > 1 ? formatPortRange(publicPort, publicPort + span - 1) : String(publicPort)
    return `${pubRange} → ${host}:${listenRange}`
  }
  return `${host}:${listenRange}`
}

export function formatForwardNetwork(network: string): string {
  if (network === 'tcp+udp' || network === 'tcp_udp') return 'TCP+UDP'
  return network.toUpperCase()
}

export function normalizeRelayNetwork(network: string): 'tcp' | 'tcp_udp' | 'udp' {
  if (network === 'udp') return 'udp'
  if (network === 'tcp+udp' || network === 'tcp_udp') return 'tcp_udp'
  return 'tcp'
}

function formatRelayInboundLabel(ri: RelayInboundSummary): string {
  const protoLabel = getProtocolMeta(ri.protocol).label
  const baseName = ri.name?.trim() || `${ri.node_name} · ${protoLabel}`
  if (ri.port_range_start && ri.port_range_end && ri.port_range_end >= ri.port_range_start) {
    return `${baseName} (${ri.port_range_start}–${ri.port_range_end})`
  }
  if (ri.port > 0) {
    const portText = formatPortRange(ri.port, ri.port_end)
    return `${baseName} :${portText}`
  }
  return baseName
}

export interface DownstreamForwardRef {
  id: number
  name: string
  node_name?: string
}

/** 解析删除转发返回 409 forward_in_use 时的下游引用列表 */
export function parseForwardInUseDownstream(err: unknown): DownstreamForwardRef[] {
  if (!(err instanceof ApiError) || err.code !== 'forward_in_use') return []
  const d = err.data
  if (!d || typeof d !== 'object') return []
  const obj = d as Record<string, unknown>
  const errInner =
    obj.error && typeof obj.error === 'object' ? (obj.error as Record<string, unknown>) : null
  const errDetails =
    errInner?.details && typeof errInner.details === 'object'
      ? (errInner.details as Record<string, unknown>)
      : null
  const details =
    obj.details && typeof obj.details === 'object'
      ? (obj.details as Record<string, unknown>)
      : null
  const raw =
    errDetails?.downstreams ??
    errDetails?.downstream ??
    errDetails?.dependents ??
    errDetails?.forwards ??
    obj.downstreams ??
    obj.downstream ??
    obj.dependents ??
    obj.forwards ??
    obj.refs ??
    details?.downstreams ??
    details?.downstream ??
    details?.dependents ??
    details?.forwards ??
    details?.refs ??
    details?.items
  if (!Array.isArray(raw)) return []
  const out: DownstreamForwardRef[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    const id = typeof rec.id === 'number' ? rec.id : typeof rec.forward_id === 'number' ? rec.forward_id : 0
    const name = typeof rec.name === 'string' && rec.name.trim() ? rec.name.trim() : id > 0 ? `转发 #${id}` : ''
    const nodeName = typeof rec.node_name === 'string' ? rec.node_name.trim() : undefined
    if (name) {
      out.push({ id, name, ...(nodeName ? { node_name: nodeName } : {}) })
    }
  }
  return out
}

export function formatForwardDeleteError(err: unknown): string {
  if (err instanceof ApiError && err.code === 'forward_in_use') {
    const refs = parseForwardInUseDownstream(err)
    if (refs.length > 0) {
      const list = refs
        .map((r) => `${r.name}${r.node_name ? `（${r.node_name}）` : ''}${r.id > 0 ? ` #${r.id}` : ''}`)
        .join('、')
      return `无法删除：以下下游转发正在引用此转发（请先删除或修改目标）：${list}`
    }
    return err.message || '该转发正被下游转发引用，无法删除，请先删除或修改下游转发的目标'
  }
  return err instanceof Error ? err.message : '删除失败'
}

function isInboundChainHop(hop: ForwardChainHop): boolean {
  return Boolean(hop.inbound_id || (!hop.forward_id && (hop.protocol || hop.tag || hop.name)))
}

/** 返回转发的端口段跨度（单端口返回 0） */
export function getForwardPortSpan(fwd: Pick<Forward, 'port' | 'port_end'> | null | undefined): number {
  if (!fwd || !fwd.port_end || fwd.port_end <= fwd.port) return 0
  return fwd.port_end - fwd.port + 1
}

/** 获取转发链路中的转发跳数（1 = 直连落地入站，>=2 = 多层转发） */
export function getForwardHopCount(fwd: Forward): number {
  const hops = fwd.chain?.hops ?? []
  if (hops.length > 0) {
    const relayHops = hops.filter((h) => !isInboundChainHop(h))
    if (relayHops.length > 0) return relayHops.length
  }
  return fwd.relay_forward_id ? 2 : 1
}

/** 获取转发链最终落地入站 ID（如果已知） */
export function getForwardLandingInboundId(fwd: Forward): number | null {
  if (fwd.relay_inbound_id) return fwd.relay_inbound_id
  if (fwd.relay_inbound?.id) return fwd.relay_inbound.id
  if (fwd.chain?.inbound?.id) return fwd.chain.inbound.id
  const hops = fwd.chain?.hops ?? []
  for (let i = hops.length - 1; i >= 0; i--) {
    const hop = hops[i]
    if (hop.inbound_id) return hop.inbound_id
    if (isInboundChainHop(hop) && hop.id) return hop.id
  }
  return null
}

/** 格式化单跳节点（可选包含端口） */
function formatRelayHopSegment(hop: ForwardChainHop, includePort: boolean): string {
  const node = hop.node_name || (hop.node_id ? `服务器 #${hop.node_id}` : '—')
  if (includePort && hop.port > 0) {
    return `${node} :${formatPortRange(hop.port, hop.port_end)}`
  }
  return node
}

export interface ForwardChainSegment {
  text: string
  isLanding: boolean
  /** 负责探测该下游目标的转发规则 ID（第 0 段由本层转发探测，后续各段由上一跳转发探测） */
  probeForwardId?: number
}

function formatLandingHopLabel(hop: ForwardChainHop, chainInbound?: RelayInboundSummary | null): string {
  if (chainInbound) {
    return formatRelayInboundLabel(chainInbound)
  }
  const baseName =
    hop.name?.trim() ||
    (hop.protocol
      ? `${hop.node_name} · ${getProtocolMeta(hop.protocol).label}`
      : hop.tag?.trim() || hop.node_name || '落地入站')
  if (hop.port > 0) {
    return `${baseName} :${formatPortRange(hop.port, hop.port_end)}`
  }
  return baseName
}

/** 将转发的下游目标链路拆分为按跳分段的结构化列表（不含本层），便于按跳整体换行渲染 */
export function getForwardTargetChainSegments(
  fwd: Forward,
  options?: { includePorts?: boolean },
): ForwardChainSegment[] {
  const includePorts = options?.includePorts ?? false
  const hops = fwd.chain?.hops ?? []
  const chainInbound = fwd.chain?.inbound ?? fwd.relay_inbound
  if (hops.length > 0) {
    const segs: ForwardChainSegment[] = []
    let prevForwardId: number | undefined = fwd.id
    for (let i = 0; i < hops.length; i++) {
      const hop = hops[i]
      // 跳过代表本层自身的第 0 跳
      if (i === 0 && hop.forward_id === fwd.id) {
        prevForwardId = hop.forward_id
        continue
      }
      if (isInboundChainHop(hop)) {
        segs.push({
          text: formatLandingHopLabel(hop, chainInbound),
          isLanding: true,
          probeForwardId: prevForwardId,
        })
      } else {
        segs.push({
          text: formatRelayHopSegment(hop, includePorts),
          isLanding: false,
          probeForwardId: prevForwardId,
        })
        if (hop.forward_id) {
          prevForwardId = hop.forward_id
        }
      }
    }
    const lastHopIsInbound = hops.length > 0 && isInboundChainHop(hops[hops.length - 1])
    if (!lastHopIsInbound && chainInbound) {
      segs.push({
        text: formatRelayInboundLabel(chainInbound),
        isLanding: true,
        probeForwardId: prevForwardId,
      })
    }
    if (segs.length > 0) return segs
  }
  if (chainInbound) {
    return [{ text: formatRelayInboundLabel(chainInbound), isLanding: true, probeForwardId: fwd.id }]
  }
  if (fwd.relay_forward_id) {
    return [{ text: `转发 #${fwd.relay_forward_id}`, isLanding: false, probeForwardId: fwd.id }]
  }
  return []
}

/** 延迟阈值着色：<80ms 绿，80-200ms 黄，>200ms 红 */
export function getLatencyToneClass(ms: number): string {
  if (ms < 80) return 'text-success'
  if (ms <= 200) return 'text-warning'
  return 'text-destructive'
}

export function getLatencyBadgeVariant(ms: number): 'success' | 'warning' | 'destructive' {
  if (ms < 80) return 'success'
  if (ms <= 200) return 'warning'
  return 'destructive'
}

export interface TargetLatencyItem {
  addr: string
  ok: boolean
  latencyMs: number
  errorText: string
  checkedAt: number
  hasSample: boolean
}

/** 判断是否为纯 UDP 转发（Agent 侧纯 UDP 健康检查仅执行 DNS 解析，无端到端 RTT） */
export function isUdpOnlyForward(fwd: Pick<Forward, 'network'> | null | undefined): boolean {
  return fwd?.network === 'udp'
}

export interface SingleHopLatencySummary {
  kind: 'disabled' | 'no_users' | 'pending' | 'ok' | 'dns_only' | 'error'
  minMs?: number
  okCount: number
  totalCount: number
  errorText?: string
  checkedAt: number
  targets: TargetLatencyItem[]
}

/** 汇总单条转发规则自身健康检查的延迟状态 */
export function summarizeForwardOwnLatency(fwd: Forward): SingleHopLatencySummary {
  const targetAddrs =
    fwd.targets.length > 0
      ? fwd.targets.map((t) => t.addr)
      : fwd.health.map((h) => h.addr)
  const totalCount = targetAddrs.length
  if (!fwd.health_check) {
    return {
      kind: 'disabled',
      okCount: 0,
      totalCount,
      checkedAt: 0,
      targets: [],
    }
  }

  const hMap = new Map(fwd.health.map((h) => [h.addr, h]))
  const targets: TargetLatencyItem[] = []
  let okCount = 0
  let minMs = Number.POSITIVE_INFINITY
  let checkedAt = 0
  let firstError = ''
  let hasAnySample = false

  const effectiveAddrs = targetAddrs.length > 0 ? targetAddrs : fwd.health.map((h) => h.addr)
  for (const addr of effectiveAddrs) {
    const h = hMap.get(addr)
    if (!h) {
      targets.push({
        addr,
        ok: false,
        latencyMs: 0,
        errorText: '等待探测',
        checkedAt: 0,
        hasSample: false,
      })
      continue
    }
    hasAnySample = true
    if (h.checked_at > checkedAt) checkedAt = h.checked_at
    if (h.ok) {
      okCount += 1
      if (h.latency_ms < minMs) minMs = h.latency_ms
      targets.push({
        addr,
        ok: true,
        latencyMs: h.latency_ms,
        errorText: '',
        checkedAt: h.checked_at,
        hasSample: true,
      })
    } else {
      const errText = FORWARD_HEALTH_ERROR_ZH[h.error] || h.error || '异常'
      if (!firstError) firstError = errText
      targets.push({
        addr,
        ok: false,
        latencyMs: h.latency_ms,
        errorText: errText,
        checkedAt: h.checked_at,
        hasSample: true,
      })
    }
  }

  if (!hasAnySample) {
    if (fwd.no_assigned_users) {
      return {
        kind: 'no_users',
        okCount: 0,
        totalCount: effectiveAddrs.length,
        checkedAt: 0,
        targets,
      }
    }
    return {
      kind: 'pending',
      okCount: 0,
      totalCount: effectiveAddrs.length,
      checkedAt: 0,
      targets,
    }
  }
  if (okCount > 0) {
    if (isUdpOnlyForward(fwd)) {
      return {
        kind: 'dns_only',
        okCount,
        totalCount: effectiveAddrs.length,
        checkedAt,
        targets,
      }
    }
    return {
      kind: 'ok',
      minMs: Number.isFinite(minMs) ? minMs : 0,
      okCount,
      totalCount: effectiveAddrs.length,
      checkedAt,
      targets,
    }
  }
  return {
    kind: 'error',
    okCount: 0,
    totalCount: effectiveAddrs.length,
    errorText: firstError || '异常',
    checkedAt,
    targets,
  }
}

export interface ChainHopLatencyEntry {
  forwardId: number
  label: string
  forward?: Forward
  summary: SingleHopLatencySummary | null
}

export interface ForwardLatencySummary {
  isMultiHop: boolean
  kind: 'disabled' | 'partial_disabled' | 'no_users' | 'pending' | 'ok' | 'dns_only' | 'error'
  latencyMs?: number
  okCount: number
  totalCount: number
  errorText?: string
  checkedAt: number
  ownSummary: SingleHopLatencySummary
  hops: ChainHopLatencyEntry[]
}

/** 汇总单跳或多跳链路的延迟信息（多跳取各跳延迟之和并标注估算） */
export function summarizeForwardLatency(
  fwd: Forward,
  forwardMap?: Map<number, Forward>,
): ForwardLatencySummary {
  const ownSummary = summarizeForwardOwnLatency(fwd)
  const segments = getForwardTargetChainSegments(fwd)
  const hopCount = getForwardHopCount(fwd)

  if (hopCount <= 1 || segments.length <= 1) {
    return {
      isMultiHop: false,
      kind: ownSummary.kind,
      latencyMs: ownSummary.minMs,
      okCount: ownSummary.okCount,
      totalCount: ownSummary.totalCount,
      errorText: ownSummary.errorText,
      checkedAt: ownSummary.checkedAt,
      ownSummary,
      hops: [],
    }
  }

  const hops: ChainHopLatencyEntry[] = segments.map((seg, idx) => {
    const hopFwdId = seg.probeForwardId ?? (idx === 0 ? fwd.id : 0)
    const hopFwd = hopFwdId === fwd.id ? fwd : hopFwdId > 0 ? forwardMap?.get(hopFwdId) : undefined
    return {
      forwardId: hopFwdId,
      label: `→ ${seg.text}`,
      forward: hopFwd,
      summary: hopFwd ? summarizeForwardOwnLatency(hopFwd) : null,
    }
  })

  const allDisabled = hops.every((h) => !h.summary || h.summary.kind === 'disabled')
  if (allDisabled) {
    return {
      isMultiHop: true,
      kind: 'disabled',
      okCount: 0,
      totalCount: hops.length,
      checkedAt: 0,
      ownSummary,
      hops,
    }
  }

  const anyDisabled = hops.some((h) => !h.summary || h.summary.kind === 'disabled')
  let latestCheckedAt = 0
  for (const h of hops) {
    if (h.summary && h.summary.checkedAt > latestCheckedAt) {
      latestCheckedAt = h.summary.checkedAt
    }
  }

  if (anyDisabled) {
    return {
      isMultiHop: true,
      kind: 'partial_disabled',
      okCount: hops.filter((h) => h.summary?.kind === 'ok').length,
      totalCount: hops.length,
      checkedAt: latestCheckedAt,
      ownSummary,
      hops,
    }
  }

  const failedHop = hops.find((h) => h.summary?.kind === 'error')
  if (failedHop) {
    return {
      isMultiHop: true,
      kind: 'error',
      okCount: hops.filter((h) => h.summary?.kind === 'ok').length,
      totalCount: hops.length,
      errorText: failedHop.summary?.errorText || '异常',
      checkedAt: latestCheckedAt,
      ownSummary,
      hops,
    }
  }

  const anyNoUsers = hops.some((h) => h.summary?.kind === 'no_users')
  if (anyNoUsers) {
    return {
      isMultiHop: true,
      kind: 'no_users',
      okCount: hops.filter((h) => h.summary?.kind === 'ok' || h.summary?.kind === 'dns_only').length,
      totalCount: hops.length,
      checkedAt: latestCheckedAt,
      ownSummary,
      hops,
    }
  }

  const anyPending = hops.some((h) => h.summary?.kind === 'pending')
  if (anyPending) {
    return {
      isMultiHop: true,
      kind: 'pending',
      okCount: hops.filter((h) => h.summary?.kind === 'ok' || h.summary?.kind === 'dns_only').length,
      totalCount: hops.length,
      checkedAt: latestCheckedAt,
      ownSummary,
      hops,
    }
  }

  // 链路中任一跳为纯 UDP（仅 DNS 检查）时不参与端到端 RTT 求和
  const anyDnsOnly = hops.some((h) => h.summary?.kind === 'dns_only')
  if (anyDnsOnly) {
    return {
      isMultiHop: true,
      kind: 'dns_only',
      okCount: hops.filter((h) => h.summary?.kind === 'ok' || h.summary?.kind === 'dns_only').length,
      totalCount: hops.length,
      checkedAt: latestCheckedAt,
      ownSummary,
      hops,
    }
  }

  const totalMs = hops.reduce((sum, h) => sum + (h.summary?.minMs ?? 0), 0)
  return {
    isMultiHop: true,
    kind: 'ok',
    latencyMs: totalMs,
    okCount: hops.length,
    totalCount: hops.length,
    checkedAt: latestCheckedAt,
    ownSummary,
    hops,
  }
}

/** 格式化转发的下游目标链路（不含本层），用于「目标」列：如 `JP-Relay → 🇯🇵 Demo JP | Snell :30000` */
export function formatForwardTargetChain(
  fwd: Forward,
  options?: { includePorts?: boolean },
): string {
  const segs = getForwardTargetChainSegments(fwd, options)
  if (segs.length === 0) return '—'
  return segs.map((s) => s.text).join(' → ')
}

/** 格式化上游转发在下拉选择器中的完整链路标签：如 `JP-Relay :20001 → 🇯🇵 Demo JP | Snell` */
export function formatUpstreamForwardOptionLabel(fwd: Forward): string {
  const selfSeg = `${fwd.node_name} :${formatPortRange(fwd.port, fwd.port_end)}`
  const rest = formatForwardTargetChain(fwd, { includePorts: true })
  return rest && rest !== '—' ? `${selfSeg} → ${rest}` : `${fwd.name} (${selfSeg})`
}

/** 格式化完整路径（包含本层），用于入站详情页「转发」区域展示多层路径 */
export function formatForwardFullPath(fwd: Forward): string {
  const hops = fwd.chain?.hops ?? []
  const relayHops = hops.filter((h) => !isInboundChainHop(h))
  if (relayHops.length > 1) {
    return relayHops.map((h) => formatRelayHopSegment(h, true)).join(' → ')
  }
  if (fwd.relay_forward_id) {
    const rest = formatForwardTargetChain(fwd, { includePorts: true })
    return `${fwd.node_name} :${formatPortRange(fwd.port, fwd.port_end)} → ${rest}`
  }
  return `${fwd.node_name} :${formatPortRange(fwd.port, fwd.port_end)}`
}
