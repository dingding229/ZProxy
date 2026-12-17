import type { ComponentType } from 'react'
import type { UseFormReturn, UseFormSetError } from 'react-hook-form'
import type { ApiError } from '@/api/http'
import type {
  CertInfo,
  Inbound,
  ShadowsocksMethod,
  SnellMode,
  SS2022Method,
} from '@/api/types'
import {
  resolveProtocolLayers,
  type ProtocolId,
  type SecurityId,
  type TransportId,
} from '@/lib/protocols'
import type { RandomPortNetwork } from '@/lib/inboundOrder'
import { DEFAULT_CREATE_ACCESS_LOG, DEFAULT_CREATE_SNELL_IPV6 } from './inboundDefaults'
import type { LivePortCheckState } from './useLivePortCheck'

export interface InboundFormValues {
  nodeId: number
  name: string
  tag: string
  protocol: ProtocolId
  transport: TransportId | ''
  security: SecurityId | ''
  listen: string
  port: string
  publicPort: string
  accessLog: boolean
  enabled: boolean
  socks5: {
    udp: boolean
    udpPort: string
    udpFallbackPortStart: string
    udpFallbackPortEnd: string
  }
  ss2022: {
    method: SS2022Method
    serverKey: string
    udp: boolean
    portRangeStart: string
    portRangeEnd: string
  }
  shadowsocks: {
    method: ShadowsocksMethod
    udp: boolean
  }
  vless: {
    flow: '' | 'xtls-rprx-vision'
    decryption: string
    udp: boolean
  }
  trojan: {
    udp: boolean
  }
  vmess: {
    udp: boolean
  }
  hysteria2: {
    obfsPassword: string
    upMbps: string
    downMbps: string
    ignoreClientBandwidth: boolean
    udp: boolean
    portHopStart: string
    portHopEnd: string
  }
  anytls: {
    paddingScheme: string
  }
  snell: {
    version: 4 | 5 | 6
    mode: SnellMode
    obfs: 'off' | 'http' | 'tls'
    ipv6: boolean
    portRangeStart: string
    portRangeEnd: string
  }
  transportConfig: {
    path: string
    host: string
    serviceName: string
    mode: string
    extra: string
  }
  tls: {
    certMode: 'library' | 'selfsigned' | 'paste'
    certId: number | null
    serverName: string
    selfSignedHost: string
    certDomains: string[]
    certPem: string
    keyPem: string
    alpn: string
    certInfo: CertInfo | null
  }
  reality: {
    mode: 'other' | 'self'
    certId: number | null
    dest: string
    serverNames: string
    shortIds: string
    privateKey: string
    publicKey: string
    decoyMode: 'default' | 'static' | 'proxy'
    decoyStaticDir: string
    decoyUpstream: string
  }
  xhttpSplit: {
    enabled: boolean
    downloadInboundId: number | null
    cdnHost: string
    cdnPort: string
    downloadHost: string
  }
  shadowtls: {
    enabled: boolean
    handshake: string
    strictMode: boolean
  }
}

export interface SectionContext {
  isEdit: boolean
}

export interface RandomRangeRequest {
  network: RandomPortNetwork
  startField: 'snell.portRangeStart' | 'ss2022.portRangeStart'
  endField: 'snell.portRangeEnd' | 'ss2022.portRangeEnd'
  defaultCount?: number
}

export interface SectionProps {
  form: UseFormReturn<InboundFormValues>
  isEdit: boolean
  nodeId?: number
  randomPortBusy?: boolean
  onRequestRandomRange?: (req: RandomRangeRequest) => void
  portCheck?: LivePortCheckState
}

export interface InboundSectionAdapter {
  parseFromInbound: (inbound: Inbound, target: InboundFormValues) => void
  validate: (
    values: InboundFormValues,
    ctx: SectionContext,
    setError: UseFormSetError<InboundFormValues>,
  ) => boolean
  serialize: (values: InboundFormValues, ctx: SectionContext) => Record<string, unknown>
  mapApiError: (err: ApiError, setError: UseFormSetError<InboundFormValues>) => boolean
}

export interface ProtocolAdapter extends InboundSectionAdapter {
  Component: ComponentType<SectionProps>
  /** 是否使用端口范围（隐藏公共端口输入框） */
  usesPortRange?: (values: InboundFormValues) => boolean
}

export interface TransportAdapter extends InboundSectionAdapter {
  id: TransportId
  label: string
  Component?: ComponentType<SectionProps>
}

export function createDefaultInboundFormValues(
  nodeId: number,
  defaultServerName = '',
  protocol: ProtocolId = 'vless',
): InboundFormValues {
  const layers = resolveProtocolLayers(protocol)
  return {
    nodeId,
    name: '',
    tag: '',
    protocol,
    transport: layers.transport,
    security: layers.security,
    listen: '::',
    port: '443',
    publicPort: '',
    accessLog: DEFAULT_CREATE_ACCESS_LOG,
    enabled: true,
    socks5: {
      udp: true,
      udpPort: '',
      udpFallbackPortStart: '',
      udpFallbackPortEnd: '',
    },
    ss2022: {
      method: '2022-blake3-aes-256-gcm',
      serverKey: '',
      udp: true,
      portRangeStart: '20000',
      portRangeEnd: '20100',
    },
    shadowsocks: {
      method: 'aes-256-gcm',
      udp: true,
    },
    vless: {
      flow: '',
      decryption: 'none',
      udp: true,
    },
    trojan: {
      udp: true,
    },
    vmess: {
      udp: true,
    },
    hysteria2: {
      obfsPassword: '',
      upMbps: '',
      downMbps: '',
      ignoreClientBandwidth: false,
      udp: true,
      portHopStart: '',
      portHopEnd: '',
    },
    anytls: {
      paddingScheme: '',
    },
    snell: {
      version: 6,
      mode: 'default',
      obfs: 'off',
      ipv6: DEFAULT_CREATE_SNELL_IPV6,
      portRangeStart: '30000',
      portRangeEnd: '30100',
    },
    transportConfig: {
      path: '/',
      host: '',
      serviceName: 'grpc',
      mode: 'auto',
      extra: '',
    },
    tls: {
      certMode: 'selfsigned',
      certId: null,
      serverName: '',
      selfSignedHost: defaultServerName,
      certDomains: [],
      certPem: '',
      keyPem: '',
      alpn: '',
      certInfo: null,
    },
    reality: {
      mode: 'other',
      certId: null,
      dest: 'www.microsoft.com:443',
      serverNames: 'www.microsoft.com',
      shortIds: '',
      privateKey: '',
      publicKey: '',
      decoyMode: 'default',
      decoyStaticDir: '',
      decoyUpstream: '',
    },
    xhttpSplit: {
      enabled: false,
      downloadInboundId: null,
      cdnHost: '',
      cdnPort: '443',
      downloadHost: '',
    },
    shadowtls: {
      enabled: false,
      handshake: 'www.microsoft.com:443',
      strictMode: false,
    },
  }
}
