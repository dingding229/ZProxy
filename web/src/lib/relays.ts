import { ApiError } from '@/api/http'
import type { Inbound } from '@/api/types'

export const DEV_RELAYS_STORAGE_KEY = 'zproxy_dev_relays'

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
        return '端口范围类入站（Snell / SS2022 ChaCha20）第一版不支持中转入口'
      case 'relay_locked':
        return '中转入口的目标、协议与负载均衡由落地入站锁定，无法手动修改'
      case 'port_conflict':
        return err.message || '监听端口与该节点上的其他入站或转发冲突'
      case 'no_free_port':
        return '该中转节点已无可用空闲端口，请手动指定端口或释放已有端口'
      default:
        return err.message || fallback
    }
  }
  return err instanceof Error ? err.message : fallback
}

/** 端口范围类入站（Snell / SS2022 ChaCha20）第一版不支持中转入口 */
export function isPortRangeInbound(ib: Pick<Inbound, 'protocol' | 'settings'> | null | undefined): boolean {
  if (!ib) return false
  if (ib.protocol === 'snell') return true
  if (ib.protocol === 'ss2022' && ib.settings?.method === '2022-blake3-chacha20-poly1305') {
    return true
  }
  return false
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

export function formatForwardListen(listen: string, port: number): string {
  const ip = listen || '::'
  const host = ip.includes(':') && !ip.startsWith('[') ? `[${ip}]` : ip
  return `${host}:${port}`
}

export function formatForwardBalance(balance: string, targetCount: number): string {
  if (targetCount <= 1) return '单目标'
  return FORWARD_BALANCE_ZH[balance] ?? balance
}
