import type { CertInfo, CertRef } from '@/api/types'

export const PROTOCOL_IDS = [
  'vless',
  'vless_reality',
  'trojan',
  'vmess',
  'shadowsocks',
  'ss2022',
  'hysteria2',
  'anytls',
  'snell',
  'socks5',
] as const
export type ProtocolId = (typeof PROTOCOL_IDS)[number]

export const TRANSPORT_IDS = ['tcp', 'ws', 'grpc', 'xhttp'] as const
export type TransportId = (typeof TRANSPORT_IDS)[number]

export interface TransportMeta {
  id: TransportId
  label: string
  available: boolean
}

export const TRANSPORTS: Record<TransportId, TransportMeta> = {
  tcp: { id: 'tcp', label: 'TCP', available: true },
  ws: { id: 'ws', label: 'WebSocket', available: true },
  grpc: { id: 'grpc', label: 'gRPC', available: true },
  xhttp: { id: 'xhttp', label: 'XHTTP', available: true },
}

export const SECURITY_IDS = ['none', 'tls', 'reality'] as const
export type SecurityId = (typeof SECURITY_IDS)[number]

export const SECURITY_LABELS: Record<SecurityId, string> = {
  none: '无（明文）',
  tls: 'TLS',
  reality: 'REALITY',
}

export interface ProtocolCapabilities {
  /** 可选传输层；空数组表示该协议不展示传输层选择 */
  transports: readonly TransportId[]
  /** 给定传输层下允许的安全层；空数组表示该协议不展示安全层选择 */
  securitiesFor: (transport: TransportId) => readonly SecurityId[]
  defaultTransport?: TransportId
  defaultSecurity?: SecurityId
}

export interface ProtocolMeta {
  id: ProtocolId
  label: string
  color: string
  available: boolean
  /** 已废弃的兼容协议（迁移完成前保留） */
  deprecated?: boolean
  capabilities: ProtocolCapabilities
}

const NO_LAYERS: ProtocolCapabilities = {
  transports: [],
  securitiesFor: () => [],
}

export const PROTOCOLS: Record<ProtocolId, ProtocolMeta> = {
  vless: {
    id: 'vless',
    label: 'VLESS',
    color: '#0d7a6e',
    available: true,
    capabilities: {
      transports: ['tcp', 'ws', 'grpc', 'xhttp'],
      securitiesFor: (t) => (t === 'ws' ? ['none', 'tls'] : ['none', 'tls', 'reality']),
      defaultTransport: 'tcp',
      defaultSecurity: 'reality',
    },
  },
  vless_reality: {
    id: 'vless_reality',
    label: 'VLESS + REALITY',
    color: '#0d7a6e',
    available: false,
    deprecated: true,
    capabilities: {
      transports: ['tcp'],
      securitiesFor: () => ['reality'],
      defaultTransport: 'tcp',
      defaultSecurity: 'reality',
    },
  },
  trojan: {
    id: 'trojan',
    label: 'Trojan',
    color: '#0284c7',
    available: true,
    capabilities: {
      transports: ['tcp', 'grpc'],
      securitiesFor: () => ['tls', 'reality'],
      defaultTransport: 'tcp',
      defaultSecurity: 'tls',
    },
  },
  vmess: {
    id: 'vmess',
    label: 'VMess',
    color: '#4f46e5',
    available: true,
    capabilities: {
      transports: ['tcp', 'ws'],
      securitiesFor: () => ['none', 'tls'],
      defaultTransport: 'tcp',
      defaultSecurity: 'tls',
    },
  },
  shadowsocks: {
    id: 'shadowsocks',
    label: 'Shadowsocks',
    color: '#0891b2',
    available: true,
    capabilities: NO_LAYERS,
  },
  ss2022: {
    id: 'ss2022',
    label: 'SS2022',
    color: '#2563eb',
    available: true,
    capabilities: NO_LAYERS,
  },
  hysteria2: {
    id: 'hysteria2',
    label: 'Hysteria2',
    color: '#db2777',
    available: true,
    capabilities: {
      transports: [],
      securitiesFor: () => ['tls'],
      defaultSecurity: 'tls',
    },
  },
  anytls: {
    id: 'anytls',
    label: 'AnyTLS',
    color: '#7c3aed',
    available: true,
    capabilities: {
      transports: ['tcp'],
      securitiesFor: () => ['tls', 'reality'],
      defaultTransport: 'tcp',
      defaultSecurity: 'tls',
    },
  },
  snell: {
    id: 'snell',
    label: 'Snell',
    color: '#d97706',
    available: true,
    capabilities: NO_LAYERS,
  },
  socks5: {
    id: 'socks5',
    label: 'Socks5',
    color: '#475467',
    available: true,
    capabilities: NO_LAYERS,
  },
}

export const PROTOCOL_LIST: ProtocolMeta[] = [
  PROTOCOLS.vless,
  PROTOCOLS.trojan,
  PROTOCOLS.vmess,
  PROTOCOLS.shadowsocks,
  PROTOCOLS.ss2022,
  PROTOCOLS.anytls,
  PROTOCOLS.hysteria2,
  PROTOCOLS.snell,
  PROTOCOLS.socks5,
]

const PROTOCOL_TAG_SLUGS: Record<string, string> = {
  vless: 'vless',
  trojan: 'trojan',
  vmess: 'vmess',
  shadowsocks: 'ss',
  ss2022: 'ss2022',
  hysteria2: 'hy2',
  anytls: 'anytls',
  snell: 'snell',
  socks5: 'socks5',
}

/**
 * 按与后端 internal/master/server/inbound_tag.go 一致的规则生成默认入站标识：
 * `<节点简写>-<协议简写>-<端口>`（节点名转小写去非 [a-z0-9] 取前 8 位；总长不超过 32）。
 */
export function generateInboundTag(
  nodeName: string,
  protocol: ProtocolId,
  security: SecurityId | '',
  port?: number | string,
): string {
  const nodeSlug =
    nodeName
      .toLowerCase()
      .replace(/[^a-z0-9]/g, '')
      .slice(0, 8) || 'node'
  const protoSlug =
    protocol === 'vless' && security === 'reality'
      ? 'reality'
      : PROTOCOL_TAG_SLUGS[protocol] || protocol.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 8) || 'in'
  const pNum = typeof port === 'number' ? port : Number(String(port ?? '').trim())
  const base = Number.isInteger(pNum) && pNum > 0 ? `${nodeSlug}-${protoSlug}-${pNum}` : `${nodeSlug}-${protoSlug}`
  return base.slice(0, 32).replace(/-+$/, '')
}

export function isDevProtocolsEnabled(): boolean {
  return typeof window !== 'undefined' && window.localStorage.getItem('zproxy_dev_protocols') === '1'
}

export function isProtocolAvailable(protocol: ProtocolId): boolean {
  return Boolean(PROTOCOLS[protocol]?.available) || isDevProtocolsEnabled()
}

export interface ResolvedProtocolLayers {
  transport: TransportId | ''
  security: SecurityId | ''
  transports: readonly TransportId[]
  securities: readonly SecurityId[]
  showTransportSelector: boolean
  showSecuritySelector: boolean
}

/** 根据协议能力矩阵校验并补全合法的传输层与安全层默认值 */
export function resolveProtocolLayers(
  protocol: ProtocolId,
  transport?: TransportId | '',
  security?: SecurityId | '',
): ResolvedProtocolLayers {
  const cap = PROTOCOLS[protocol]?.capabilities ?? NO_LAYERS
  const transports = cap.transports
  if (transports.length === 0) {
    const securities = cap.securitiesFor('tcp')
    const resolvedSecurity: SecurityId | '' =
      securities.length === 0
        ? ''
        : security && securities.includes(security)
          ? security
          : (cap.defaultSecurity && securities.includes(cap.defaultSecurity)
              ? cap.defaultSecurity
              : securities[0])
    return {
      transport: '',
      security: resolvedSecurity,
      transports: [],
      securities,
      showTransportSelector: false,
      showSecuritySelector: securities.length > 1,
    }
  }
  const resolvedTransport: TransportId =
    transport && transports.includes(transport) && TRANSPORTS[transport]?.available
      ? transport
      : (cap.defaultTransport ?? transports[0])
  const securities = cap.securitiesFor(resolvedTransport)
  const resolvedSecurity: SecurityId | '' =
    securities.length === 0
      ? ''
      : security && securities.includes(security)
        ? security
        : (cap.defaultSecurity && securities.includes(cap.defaultSecurity)
            ? cap.defaultSecurity
            : securities[0])
  return {
    transport: resolvedTransport,
    security: resolvedSecurity,
    transports,
    securities,
    showTransportSelector: transports.length > 1,
    showSecuritySelector: securities.length > 1,
  }
}

export function getProtocolMeta(protocol: string): ProtocolMeta {
  if (protocol in PROTOCOLS) {
    return PROTOCOLS[protocol as ProtocolId]
  }
  return {
    id: 'socks5',
    label: protocol,
    color: '#475467',
    available: false,
    capabilities: NO_LAYERS,
  }
}

export function getInboundDisplayName(
  ib: { name?: string | null; tag?: string | null } | null | undefined,
): string {
  const n = ib?.name?.trim()
  if (n) return n
  return ib?.tag?.trim() || '—'
}

/** 将 ISO 3166-1 alpha-2 国家代码转换为区域指示符国旗 emoji（例如 JP -> 🇯🇵） */
export function countryCodeToFlag(code?: string | null): string {
  const c = (code ?? '').trim().toUpperCase()
  if (!/^[A-Z]{2}$/.test(c)) return ''
  return String.fromCodePoint(0x1f1e6 + (c.charCodeAt(0) - 65), 0x1f1e6 + (c.charCodeAt(1) - 65))
}

/** 与后端及订阅保持一致的协议显示名（如 VLESS Reality / Hysteria2 / SS2022 / Snell） */
export function getInboundProtocolDisplayName(
  protocol: string,
  security?: string,
): string {
  switch (protocol) {
    case 'vless_reality':
      return 'VLESS Reality'
    case 'vless':
      return security === 'reality' ? 'VLESS Reality' : 'VLESS'
    case 'trojan':
      return 'Trojan'
    case 'vmess':
      return 'VMess'
    case 'ss2022':
      return 'SS2022'
    case 'shadowsocks':
      return 'Shadowsocks'
    case 'hysteria2':
      return 'Hysteria2'
    case 'anytls':
      return 'AnyTLS'
    case 'snell':
      return 'Snell'
    case 'socks5':
      return 'SOCKS5'
    default:
      return getProtocolMeta(protocol).label
  }
}

/** 前端预览自动生成的入站名称（规则：<国旗> <节点名称> | <协议显示名>，以后端返回为准） */
export function formatInboundAutoNamePreview(params: {
  nodeName?: string
  countryCode?: string
  protocol: string
  security?: string
}): string {
  const protoName = getInboundProtocolDisplayName(params.protocol, params.security)
  const node = (params.nodeName ?? '').trim() || '节点'
  const flag = countryCodeToFlag(params.countryCode)
  return flag ? `${flag} ${node} | ${protoName}` : `${node} | ${protoName}`
}

export function isPortRangeInbound(
  protocol: string,
  settings?: Record<string, unknown>,
): boolean {
  if (protocol === 'snell') return true
  if (protocol === 'ss2022' && settings?.method === '2022-blake3-chacha20-poly1305') return true
  return false
}

export function formatInboundListen(
  listen: string,
  port: number,
  protocol: string,
  settings?: Record<string, unknown>,
): { primary: string; sub: string } {
  if (isPortRangeInbound(protocol, settings)) {
    const start = typeof settings?.port_range_start === 'number' ? settings.port_range_start : 0
    const end = typeof settings?.port_range_end === 'number' ? settings.port_range_end : 0
    if (start > 0 && end >= start) {
      return { primary: `${start}–${end}`, sub: '按用户分配' }
    }
    return { primary: '按用户分配', sub: '独立端口' }
  }
  const allAddr = !listen || listen === '::' || listen === '0.0.0.0'
  return {
    primary: `:${port}`,
    sub: allAddr ? '全部地址' : listen,
  }
}

export function formatCertDate(unixSec: number): string {
  if (!unixSec || !Number.isFinite(unixSec)) return '—'
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

export function isCertExpiringSoon(notAfterUnix: number, days = 30): boolean {
  if (!notAfterUnix) return false
  const nowSec = Math.floor(Date.now() / 1000)
  return notAfterUnix - nowSec <= days * 86400
}

/** 返回入站传输层与安全层的简短标签（例如「WS · TLS」「gRPC · REALITY」「Vision」） */
export function getInboundLayerTags(
  protocol: string,
  settings: Record<string, unknown> | undefined,
): string[] {
  const s = settings ?? {}
  const tags: string[] = []

  if (protocol === 'vless' || protocol === 'trojan' || protocol === 'vmess') {
    const tr = (s.transport as Record<string, unknown> | undefined) ?? {}
    const sec = (s.security as Record<string, unknown> | undefined) ?? {}
    const tType = typeof tr.type === 'string' ? tr.type : 'tcp'
    const sType = typeof sec.type === 'string' ? sec.type : protocol === 'vless' ? 'reality' : 'tls'
    const tLabel =
      tType === 'ws' ? 'WS' : tType === 'grpc' ? 'gRPC' : tType === 'xhttp' ? 'XHTTP' : 'TCP'
    const sLabel = sType === 'reality' ? 'REALITY' : sType === 'tls' ? 'TLS' : 'None'
    tags.push(`${tLabel} · ${sLabel}`)
    if (protocol === 'vless' && s.flow === 'xtls-rprx-vision') {
      tags.push('Vision')
    }
    if (
      protocol === 'vless' &&
      typeof s.decryption === 'string' &&
      s.decryption !== '' &&
      s.decryption !== 'none'
    ) {
      tags.push('ENC')
    }
    return tags
  }

  if (protocol === 'vless_reality') {
    tags.push('TCP · REALITY')
    if (s.flow === 'xtls-rprx-vision') tags.push('Vision')
    return tags
  }

  if (protocol === 'anytls') {
    const sec = s.security === 'reality' ? 'REALITY' : 'TLS'
    tags.push(sec)
    return tags
  }

  if (protocol === 'hysteria2') {
    tags.push('QUIC · TLS')
    if (typeof s.obfs_password === 'string' && s.obfs_password.length > 0) {
      tags.push('Salamander')
    }
    return tags
  }

  return tags
}

export function summarizeInboundSettings(
  protocol: string,
  settings: Record<string, unknown> | undefined,
  certInfo?: CertInfo | null,
  certRef?: CertRef | null,
): string {
  const s = settings ?? {}
  if (protocol === 'vless_reality') {
    const dest = typeof s.dest === 'string' ? s.dest.replace(/:443$/, '') : ''
    return dest ? `回落 ${dest}` : 'Reality'
  }
  if (protocol === 'vless' || protocol === 'trojan' || protocol === 'vmess') {
    const sec = (s.security as Record<string, unknown> | undefined) ?? {}
    const tr = (s.transport as Record<string, unknown> | undefined) ?? {}
    const parts: string[] = []
    if (sec.type === 'reality') {
      const r = (sec.reality as Record<string, unknown> | undefined) ?? {}
      const dest = typeof r.dest === 'string' ? r.dest.replace(/:443$/, '') : ''
      if (dest) parts.push(`回落 ${dest}`)
    } else if (sec.type === 'tls') {
      if (certRef) {
        parts.push(`证书库 ${certRef.name} · 到期 ${formatCertDate(certRef.not_after)}`)
      } else if (certInfo) {
        const cn = certInfo.subject_cn || certInfo.sans[0] || ''
        if (cn) parts.push(`${cn} · 到期 ${formatCertDate(certInfo.not_after)}`)
      }
    }
    if (tr.type === 'ws' && typeof tr.path === 'string' && tr.path) {
      parts.push(tr.path)
    } else if (tr.type === 'grpc' && typeof tr.service_name === 'string' && tr.service_name) {
      parts.push(tr.service_name)
    } else if (tr.type === 'xhttp') {
      if (typeof tr.path === 'string' && tr.path) parts.push(tr.path)
      if (typeof tr.mode === 'string' && tr.mode && tr.mode !== 'auto') parts.push(tr.mode)
    }
    return parts.join(' · ') || (s.udp === true ? 'UDP 开' : 'UDP 关')
  }
  if (protocol === 'shadowsocks') {
    const method = typeof s.method === 'string' ? s.method : 'aes-256-gcm'
    const udp = s.udp === true ? 'UDP 开' : 'UDP 关'
    const stls = (s.shadowtls as Record<string, unknown> | undefined)?.enabled === true ? ' · ShadowTLS v3' : ''
    return `${method} · ${udp}${stls}`
  }
  if (protocol === 'ss2022') {
    const method = typeof s.method === 'string' ? s.method : ''
    const shortMethod = method.includes('128')
      ? 'AES-128-GCM'
      : method.includes('256')
        ? 'AES-256-GCM'
        : method.includes('chacha20')
          ? 'ChaCha20（每用户端口）'
          : method || 'SS2022'
    const udp = s.udp === true ? 'UDP 开' : 'UDP 关'
    const stls = (s.shadowtls as Record<string, unknown> | undefined)?.enabled === true ? ' · ShadowTLS v3' : ''
    return `${shortMethod} · ${udp}${stls}`
  }
  if (protocol === 'hysteria2') {
    const parts: string[] = []
    if (certRef) {
      parts.push(`证书库 ${certRef.name} · 到期 ${formatCertDate(certRef.not_after)}`)
    } else if (certInfo) {
      const cn = certInfo.subject_cn || certInfo.sans[0] || 'TLS'
      parts.push(`${cn} · 到期 ${formatCertDate(certInfo.not_after)}`)
    }
    const hopS = typeof s.port_hop_start === 'number' ? s.port_hop_start : 0
    const hopE = typeof s.port_hop_end === 'number' ? s.port_hop_end : 0
    if (hopS > 0 && hopE >= hopS) parts.push(`跳跃 ${hopS}–${hopE}`)
    return parts.join(' · ') || 'QUIC 证书已配置'
  }
  if (protocol === 'anytls') {
    if (s.security === 'reality') {
      const r = (s.reality as Record<string, unknown> | undefined) ?? {}
      const dest = typeof r.dest === 'string' ? r.dest.replace(/:443$/, '') : ''
      return dest ? `回落 ${dest}` : 'Reality'
    }
    if (certRef) {
      return `证书库 ${certRef.name} · 到期 ${formatCertDate(certRef.not_after)}`
    }
    if (certInfo) {
      const cn = certInfo.subject_cn || certInfo.sans[0] || '未知域名'
      return `${cn} · 到期 ${formatCertDate(certInfo.not_after)}`
    }
    return 'TLS 证书已配置'
  }
  if (protocol === 'snell') {
    const ver = typeof s.version === 'number' ? `v${s.version}` : 'v6'
    const mode = s.version === 6 && typeof s.mode === 'string' && s.mode ? ` · ${s.mode}` : ''
    const obfs = typeof s.obfs === 'string' && s.obfs !== 'off' ? ` · ${s.obfs.toUpperCase()}` : ''
    const stls = (s.shadowtls as Record<string, unknown> | undefined)?.enabled === true ? ' · ShadowTLS v3' : ''
    return `${ver}${mode}${obfs}${stls}`
  }
  return s.udp === true ? 'UDP 已开启' : 'UDP 已关闭'
}
