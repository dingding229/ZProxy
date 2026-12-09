import { ApiError } from '@/api/http'
import type { Forward, ForwardChainHop, Inbound, RelayInboundSummary } from '@/api/types'
import { getProtocolMeta, isPortRangeInbound as isPortRangeProtocol } from '@/lib/protocols'

/**
 * F1b（中转入口）后端已交付，默认开启；保留导出函数兼容已有调用方。
 */
export function isDevRelaysEnabled(): boolean {
  return true
}

/** 将 F1b 中转相关错误码统一翻译为中文提示 */
export function formatRelayApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    switch (err.code) {
      case 'relay_unsupported':
        return err.message || '该入站暂不支持创建转发'
      case 'relay_locked':
        return '转发的目标与负载均衡由落地入站锁定，无法手动修改'
      case 'relay_port_conflict':
        return err.message || '端口范围调整后与转发节点上的已有端口冲突，请先调整对应转发的起始端口'
      case 'forward_chain_too_long':
        return '转发链路总跳数不能超过 5 跳'
      case 'forward_chain_cycle':
        return '所选目标会形成循环引用，请选择其它转发或入站'
      case 'forward_in_use':
        return formatForwardDeleteError(err)
      case 'port_conflict':
        return err.message || '监听端口与该节点上的其他入站或转发冲突'
      case 'no_free_port':
        return '该中转节点已无可用连续空闲端口，请手动指定起始端口或释放已有端口'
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

/** 按 extensions.md §2.2 推导中转入口的传输协议 */
export function deriveRelayNetwork(
  ib: Pick<Inbound, 'protocol' | 'settings'> | null | undefined,
): 'tcp' | 'udp' | 'tcp+udp' {
  if (!ib) return 'tcp'
  if (ib.protocol === 'hysteria2') return 'udp'
  if (
    (ib.protocol === 'ss2022' || ib.protocol === 'shadowsocks' || ib.protocol === 'socks5') &&
    ib.settings?.udp !== false
  ) {
    return 'tcp+udp'
  }
  return 'tcp'
}

export const FORWARD_HEALTH_ERROR_ZH: Record<string, string> = {
  timeout: '连接超时',
  refused: '连接被拒绝',
  dns: 'DNS 解析失败',
  unreachable: '网络不可达',
  connect: '建连失败',
}

export const FORWARD_BALANCE_ZH: Record<string, string> = {
  roundrobin: '轮询',
  iphash: '按来源 IP',
  failover: '故障转移',
}

export function formatPortRange(port: number, portEnd?: number | null): string {
  if (portEnd && portEnd > port) {
    return `${port}–${portEnd}`
  }
  return String(port)
}

export function formatForwardListen(listen: string, port: number, portEnd?: number | null): string {
  const ip = listen || '::'
  const host = ip.includes(':') && !ip.startsWith('[') ? `[${ip}]` : ip
  return `${host}:${formatPortRange(port, portEnd)}`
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

export function formatRelayInboundLabel(ri: RelayInboundSummary): string {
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
  const node = hop.node_name || (hop.node_id ? `节点 #${hop.node_id}` : '—')
  if (includePort && hop.port > 0) {
    return `${node} :${formatPortRange(hop.port, hop.port_end)}`
  }
  return node
}

/** 格式化转发的下游目标链路（不含本层），用于「目标」列：如 `JP-Relay → 🇯🇵 V.PS JP | Snell` */
export function formatForwardTargetChain(
  fwd: Forward,
  options?: { includePorts?: boolean },
): string {
  const includePorts = options?.includePorts ?? false
  const hops = fwd.chain?.hops ?? []
  const chainInbound = fwd.chain?.inbound ?? fwd.relay_inbound
  if (hops.length > 0) {
    const parts: string[] = []
    for (let i = 0; i < hops.length; i++) {
      const hop = hops[i]
      // 跳过代表本层自身的第 0 跳
      if (i === 0 && hop.forward_id === fwd.id) continue
      if (isInboundChainHop(hop)) {
        const label =
          hop.name?.trim() ||
          (hop.protocol
            ? `${hop.node_name} · ${getProtocolMeta(hop.protocol).label}`
            : hop.tag?.trim() || hop.node_name || '落地入站')
        parts.push(label)
      } else {
        parts.push(formatRelayHopSegment(hop, includePorts))
      }
    }
    const lastHopIsInbound = hops.length > 0 && isInboundChainHop(hops[hops.length - 1])
    if (!lastHopIsInbound && chainInbound) {
      parts.push(formatRelayInboundLabel(chainInbound))
    }
    if (parts.length > 0) return parts.join(' → ')
  }
  if (chainInbound) {
    return formatRelayInboundLabel(chainInbound)
  }
  if (fwd.relay_forward_id) {
    return `转发 #${fwd.relay_forward_id}`
  }
  return '—'
}

/** 格式化上游转发在下拉选择器中的完整链路标签：如 `JP-Relay :20001 → 🇯🇵 V.PS JP | Snell` */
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

export function formatForwardBalance(balance: string, targetCount: number): string {
  if (targetCount <= 1) return '单目标'
  return FORWARD_BALANCE_ZH[balance] ?? balance
}
