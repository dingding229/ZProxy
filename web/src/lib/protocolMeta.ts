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

export const NO_LAYERS: ProtocolCapabilities = {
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
