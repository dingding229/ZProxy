import { ApiError } from '@/api/http'
import type { Inbound, RelayInboundSummary } from '@/api/types'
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
        return err.message || '该入站暂不支持创建中转入口'
      case 'relay_locked':
        return '中转入口的目标、协议与负载均衡由落地入站锁定，无法手动修改'
      case 'relay_port_conflict':
        return err.message || '端口范围调整后与中转节点上的已有端口冲突，请先调整对应中转入口的起始端口'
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

export function formatRelayInboundLabel(ri: RelayInboundSummary): string {
  const protoLabel = getProtocolMeta(ri.protocol).label
  if (ri.port_range_start && ri.port_range_end && ri.port_range_end >= ri.port_range_start) {
    return `${ri.node_name} · ${protoLabel} ${ri.port_range_start}–${ri.port_range_end}`
  }
  if (ri.port > 0) {
    const portText = formatPortRange(ri.port, ri.port_end)
    return `${ri.node_name} · ${protoLabel} :${portText}`
  }
  return `${ri.node_name} · ${protoLabel}${ri.tag ? ` (${ri.tag})` : ''}`
}

export function formatForwardBalance(balance: string, targetCount: number): string {
  if (targetCount <= 1) return '单目标'
  return FORWARD_BALANCE_ZH[balance] ?? balance
}
