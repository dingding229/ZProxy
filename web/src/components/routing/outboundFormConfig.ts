import { Globe, Link2, Network, Server, Shield, Sparkles, Upload } from 'lucide-react'
import type { OutboundItem } from '@/api/routing'
import type { SelectOption } from '@/components/ui/select'
import type { CreateMode } from './outboundDirty'

/** 从出站配置提取规范的 IPv4 / IPv6 出口源地址（兼容旧单字段 send_through）。 */
export function resolveOutboundEgressPair(item: Pick<OutboundItem, 'settings'>): {
  v4: string
  v6: string
} {
  const s = item.settings ?? {}
  let v4 = (s.send_through_v4 ?? '').trim()
  let v6 = (s.send_through_v6 ?? '').trim()
  const legacy = (s.send_through ?? '').trim()
  if (legacy) {
    if (legacy.includes(':')) {
      if (!v6) v6 = legacy
    } else {
      if (!v4) v4 = legacy
    }
  }
  return { v4, v6 }
}

/** 格式化出站的 V4/V6 出口摘要，用于出站列表与路由方案出站选择器展示。 */
export function formatOutboundEgressSummary(item: Pick<OutboundItem, 'settings'>): string {
  const { v4, v6 } = resolveOutboundEgressPair(item)
  const parts: string[] = []
  if (v4) parts.push(`IPv4 ${v4}`)
  if (v6) parts.push(`IPv6 ${v6}`)
  return parts.join(' · ')
}

export type { CreateMode }

export const MODE_CARDS: Array<{
  id: CreateMode
  title: string
  desc: string
  icon: typeof Shield
  recommended?: boolean
}> = [
  {
    id: 'warp_auto',
    title: 'WARP（每服务器自动注册）',
    desc: '全局可用，各服务器按需自动注册独立 WARP 账户',
    icon: Sparkles,
    recommended: true,
  },
  {
    id: 'warp_import',
    title: 'WARP 手动导入',
    desc: '导入已有 WARP 密钥与 Reserved（绑定单服务器）',
    icon: Upload,
  },
  {
    id: 'wireguard',
    title: '自建 WireGuard',
    desc: '连接自建 WG 出口服务器（绑定单服务器）',
    icon: Shield,
  },
  {
    id: 'socks5',
    title: 'SOCKS5 代理',
    desc: '全局或单服务器转发至上游 SOCKS5',
    icon: Network,
  },
  {
    id: 'http',
    title: 'HTTP 代理',
    desc: '支持明文或 HTTPS 上游代理',
    icon: Globe,
  },
  {
    id: 'node',
    title: '服务器链式转发',
    desc: '将流量链式转发至面板内另一落地入站',
    icon: Link2,
  },
  {
    id: 'direct',
    title: '自定义直连',
    desc: '分别指定 IPv4 / IPv6 出口源地址或域名策略',
    icon: Server,
  },
]

export const DOMAIN_STRATEGIES: SelectOption[] = [
  { value: '', label: '默认（不指定）' },
  { value: 'prefer_v4', label: '优先 IPv4（prefer_v4）' },
  { value: 'prefer_v6', label: '优先 IPv6（prefer_v6）' },
  { value: 'ipv4_only', label: '仅 IPv4（ipv4_only）' },
  { value: 'ipv6_only', label: '仅 IPv6（ipv6_only）' },
]

export function normalizeDomainStrategy(raw?: string): string {
  const s = (raw ?? '').trim()
  if (!s || s === 'AsIs' || s === 'as_is') return ''
  if (s === 'UseIPv4' || s === 'prefer_v4') return 'prefer_v4'
  if (s === 'UseIPv6' || s === 'prefer_v6') return 'prefer_v6'
  if (s === 'ipv4_only' || s === 'ipv6_only') return s
  return ''
}

export function parseReserved(raw: string): number[] | undefined {
  const s = raw.trim()
  if (!s) return undefined
  const parts = s
    .split(/[,\s]+/)
    .filter(Boolean)
    .map((x) => Number(x))
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error('Reserved 必须为 3 个 0-255 之间的整数，例如：12, 34, 56')
  }
  return parts
}

export function parseAddressList(raw: string): string[] {
  return raw
    .split(/[,\n]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}
