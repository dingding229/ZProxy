import type { ApiError } from '@/api/http'
import type { UseFormSetError } from 'react-hook-form'
import type { ProtocolId, TransportId } from '@/lib/protocols'
import type { ShadowsocksMethod, SnellMode, SS2022Method } from '@/api/types'
import {
  mapSecurityApiError,
  parseNestedSecurity,
  realitySecurityAdapter,
  serializeNestedSecurity,
  tlsSecurityAdapter,
  validateSecurityLayer,
} from '../security/adapters'
import { parseNestedTransport, TRANSPORT_ADAPTERS } from '../transport'
import type { InboundFormValues, ProtocolAdapter } from '../types'
import { Socks5Section } from './Socks5Section'
import { Ss2022Section } from './Ss2022Section'
import { ShadowsocksSection } from './ShadowsocksSection'
import { VlessRealitySection } from './VlessRealitySection'
import { VlessSection } from './VlessSection'
import { TrojanSection } from './TrojanSection'
import { VmessSection } from './VmessSection'
import { Hysteria2Section } from './Hysteria2Section'
import { AnytlsSection } from './AnytlsSection'
import { SnellSection } from './SnellSection'

function validatePortRange(
  startStr: string,
  endStr: string,
  onStartErr: (msg: string) => void,
  onEndErr: (msg: string) => void,
): boolean {
  const s = Number(startStr)
  const e = Number(endStr)
  let ok = true
  if (!Number.isInteger(s) || s < 1 || s > 65535) {
    onStartErr('起始端口须为 1–65535 的整数')
    ok = false
  }
  if (!Number.isInteger(e) || e < 1 || e > 65535) {
    onEndErr('结束端口须为 1–65535 的整数')
    ok = false
  } else if (ok && e < s) {
    onEndErr('结束端口须大于等于起始端口')
    ok = false
  }
  return ok
}

function parseShadowTLS(s: Record<string, unknown>, target: InboundFormValues) {
  const stls = (s.shadowtls as Record<string, unknown> | undefined) ?? undefined
  target.shadowtls = {
    enabled: stls?.enabled === true,
    handshake:
      typeof stls?.handshake === 'string' && stls.handshake.trim()
        ? stls.handshake
        : 'www.microsoft.com:443',
    strictMode: stls?.strict_mode === true,
  }
}

function validateShadowTLS(
  values: InboundFormValues,
  setError: UseFormSetError<InboundFormValues>,
): boolean {
  if (!values.shadowtls.enabled) return true
  const hs = values.shadowtls.handshake.trim()
  if (!hs) {
    setError('shadowtls.handshake', { message: '请输入握手服务器地址（如 www.microsoft.com:443）' })
    return false
  }
  return true
}

function serializeShadowTLS(values: InboundFormValues): Record<string, unknown> {
  if (!values.shadowtls.enabled) return {}
  return {
    shadowtls: {
      enabled: true,
      version: 3,
      handshake: values.shadowtls.handshake.trim() || 'www.microsoft.com:443',
      strict_mode: values.shadowtls.strictMode,
    },
  }
}

function mapShadowTLSApiError(
  err: ApiError,
  setError: UseFormSetError<InboundFormValues>,
): boolean {
  const lower = (err.message || '').toLowerCase()
  if (lower.includes('shadowtls')) {
    setError('shadowtls.handshake', { message: err.message })
    return true
  }
  return false
}

const socks5Adapter: ProtocolAdapter = {
  Component: Socks5Section,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    target.socks5 = {
      udp: s.udp === true,
      udpPort: typeof s.udp_port === 'number' && s.udp_port > 0 ? String(s.udp_port) : '',
      udpFallbackPortStart:
        typeof s.udp_fallback_port_start === 'number' && s.udp_fallback_port_start > 0
          ? String(s.udp_fallback_port_start)
          : '',
      udpFallbackPortEnd:
        typeof s.udp_fallback_port_end === 'number' && s.udp_fallback_port_end > 0
          ? String(s.udp_fallback_port_end)
          : '',
    }
  },
  validate(values, _ctx, setError) {
    if (!values.socks5.udp) return true
    const rawUdpPort = values.socks5.udpPort.trim()
    let primaryUDP = Number(values.port)
    if (rawUdpPort !== '') {
      const up = Number(rawUdpPort)
      if (!Number.isInteger(up) || up < 1 || up > 65535) {
        setError('socks5.udpPort', { message: 'UDP 端口需为 1–65535 的整数' })
        return false
      }
      primaryUDP = up
    }
    const rawStart = values.socks5.udpFallbackPortStart.trim()
    const rawEnd = values.socks5.udpFallbackPortEnd.trim()
    if (rawStart !== '' || rawEnd !== '') {
      if (rawStart === '' || rawEnd === '') {
        setError(rawStart === '' ? 'socks5.udpFallbackPortStart' : 'socks5.udpFallbackPortEnd', {
          message: '请同时填写回退起始和结束端口',
        })
        return false
      }
      const fs = Number(rawStart)
      const fe = Number(rawEnd)
      if (!Number.isInteger(fs) || fs < 1024 || fs > 65535) {
        setError('socks5.udpFallbackPortStart', { message: '起始端口需在 1024–65535 之间' })
        return false
      }
      if (!Number.isInteger(fe) || fe < fs || fe > 65535) {
        setError('socks5.udpFallbackPortEnd', { message: '结束端口需大于等于起始端口且不超过 65535' })
        return false
      }
      if (fe - fs + 1 > 256) {
        setError('socks5.udpFallbackPortEnd', { message: '回退端口范围跨度不能超过 256 个端口' })
        return false
      }
      if (Number.isInteger(primaryUDP) && primaryUDP >= fs && primaryUDP <= fe) {
        setError('socks5.udpFallbackPortStart', { message: '回退端口范围不能包含主 UDP 端口' })
        return false
      }
    }
    return true
  },
  serialize(values) {
    if (!values.socks5.udp) {
      return { udp: false }
    }
    const up = Number(values.socks5.udpPort.trim())
    const fs = Number(values.socks5.udpFallbackPortStart.trim())
    const fe = Number(values.socks5.udpFallbackPortEnd.trim())
    return {
      udp: true,
      ...(Number.isInteger(up) && up > 0 ? { udp_port: up } : {}),
      ...(Number.isInteger(fs) && Number.isInteger(fe) && fs > 0 && fe >= fs
        ? { udp_fallback_port_start: fs, udp_fallback_port_end: fe }
        : {}),
    }
  },
  mapApiError(err, setError) {
    const lower = (err.message || '').toLowerCase()
    if (lower.includes('udp_port')) {
      setError('socks5.udpPort', { message: err.message })
      return true
    }
    if (lower.includes('udp_fallback_port')) {
      setError('socks5.udpFallbackPortStart', { message: err.message })
      return true
    }
    return false
  },
}

const ss2022Adapter: ProtocolAdapter = {
  Component: Ss2022Section,
  usesPortRange: (values) => values.ss2022.method === '2022-blake3-chacha20-poly1305',
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    const method: SS2022Method =
      s.method === '2022-blake3-aes-128-gcm' ||
      s.method === '2022-blake3-aes-256-gcm' ||
      s.method === '2022-blake3-chacha20-poly1305'
        ? s.method
        : '2022-blake3-aes-256-gcm'
    target.ss2022 = {
      method,
      serverKey: typeof s.server_key === 'string' ? s.server_key : '',
      udp: s.udp === true,
      portRangeStart: typeof s.port_range_start === 'number' && s.port_range_start > 0 ? String(s.port_range_start) : '20000',
      portRangeEnd: typeof s.port_range_end === 'number' && s.port_range_end > 0 ? String(s.port_range_end) : '20100',
    }
    parseShadowTLS(s, target)
  },
  validate(values, _ctx, setError) {
    if (!validateShadowTLS(values, setError)) return false
    if (values.ss2022.method === '2022-blake3-chacha20-poly1305') {
      return validatePortRange(
        values.ss2022.portRangeStart,
        values.ss2022.portRangeEnd,
        (message) => setError('ss2022.portRangeStart', { message }),
        (message) => setError('ss2022.portRangeEnd', { message }),
      )
    }
    const key = values.ss2022.serverKey.trim()
    if (!key) return true
    try {
      const decoded = atob(key)
      const wantLen = values.ss2022.method === '2022-blake3-aes-128-gcm' ? 16 : 32
      if (decoded.length !== wantLen) {
        setError('ss2022.serverKey', {
          message: `${values.ss2022.method} 密钥解码后须为 ${wantLen} 字节`,
        })
        return false
      }
      return true
    } catch {
      setError('ss2022.serverKey', { message: '服务端密钥须为合法的 Base64 字符串' })
      return false
    }
  },
  serialize(values) {
    const stlsPart = serializeShadowTLS(values)
    if (values.ss2022.method === '2022-blake3-chacha20-poly1305') {
      return {
        method: values.ss2022.method,
        udp: values.ss2022.udp,
        port_range_start: Number(values.ss2022.portRangeStart),
        port_range_end: Number(values.ss2022.portRangeEnd),
        ...stlsPart,
      }
    }
    const key = values.ss2022.serverKey.trim()
    return {
      method: values.ss2022.method,
      ...(key ? { server_key: key } : {}),
      udp: values.ss2022.udp,
      ...stlsPart,
    }
  },
  mapApiError(err, setError) {
    if (mapShadowTLSApiError(err, setError)) return true
    const msg = err.message || 'SS2022 配置无效'
    const lower = msg.toLowerCase()
    if (err.code === 'port_range_exhausted') {
      setError('ss2022.portRangeEnd', { message: '端口范围已用完，请扩大范围' })
      return true
    }
    if (err.code === 'method_not_supported') {
      setError('ss2022.method', { message: msg })
      return true
    }
    if (lower.includes('server_key')) {
      setError('ss2022.serverKey', { message: msg })
      return true
    }
    if (lower.includes('port_range')) {
      setError('ss2022.portRangeStart', { message: msg })
      return true
    }
    return false
  },
}

const shadowsocksAdapter: ProtocolAdapter = {
  Component: ShadowsocksSection,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    const method: ShadowsocksMethod =
      s.method === 'aes-128-gcm' || s.method === 'aes-256-gcm' || s.method === 'chacha20-ietf-poly1305'
        ? s.method
        : 'aes-256-gcm'
    target.shadowsocks = { method, udp: s.udp === true }
    parseShadowTLS(s, target)
  },
  validate(values, _ctx, setError) {
    return validateShadowTLS(values, setError)
  },
  serialize(values) {
    return {
      method: values.shadowsocks.method,
      udp: values.shadowsocks.udp,
      ...serializeShadowTLS(values),
    }
  },
  mapApiError(err, setError) {
    if (mapShadowTLSApiError(err, setError)) return true
    if (err.code === 'method_not_supported') {
      setError('shadowsocks.method', { message: err.message })
      return true
    }
    return false
  },
}

const vlessRealityAdapter: ProtocolAdapter = {
  Component: VlessRealitySection,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    target.vless = {
      flow: s.flow === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : '',
      decryption: 'none',
      udp: s.udp === true,
    }
    realitySecurityAdapter.parseFromInbound(inbound, target)
  },
  validate(values, ctx, setError) {
    return realitySecurityAdapter.validate(values, ctx, setError)
  },
  serialize(values, ctx) {
    return {
      flow: '',
      ...realitySecurityAdapter.serialize(values, ctx),
      udp: values.vless.udp,
    }
  },
  mapApiError(err, setError) {
    if (err.code === 'flow_not_supported') {
      setError('vless.flow', { message: err.message || 'Vision 将在后续版本支持' })
      return true
    }
    return realitySecurityAdapter.mapApiError(err, setError)
  },
}

const vlessAdapter: ProtocolAdapter = {
  Component: VlessSection,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    target.vless = {
      flow: s.flow === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : '',
      decryption: typeof s.decryption === 'string' && s.decryption ? s.decryption : 'none',
      udp: s.udp === true,
    }
    // 兼容旧 vless_reality 扁平格式与新嵌套格式
    if (s.transport && typeof s.transport === 'object') {
      parseNestedTransport(inbound, target, 'tcp')
      parseNestedSecurity(inbound, target, 'reality')
    } else {
      target.transport = 'tcp'
      target.security = 'reality'
      realitySecurityAdapter.parseFromInbound(inbound, target)
    }
  },
  validate(values, ctx, setError) {
    return validateSecurityLayer(values.security, values, ctx, setError)
  },
  serialize(values, ctx) {
    const tId = (values.transport || 'tcp') as TransportId
    const allowVision = tId === 'tcp' && (values.security === 'tls' || values.security === 'reality')
    const effectiveFlow = allowVision ? values.vless.flow : ''
    const allowEnc = (tId === 'tcp' || tId === 'xhttp') && values.security === 'none' && !effectiveFlow
    const cleanDecryption = values.vless.decryption.trim()
    const transportObj = TRANSPORT_ADAPTERS[tId]?.serialize(values, ctx) ?? { type: tId }
    const securityObj = serializeNestedSecurity(values.security, values, ctx)
    return {
      flow: effectiveFlow,
      decryption: allowEnc && cleanDecryption ? cleanDecryption : 'none',
      udp: values.vless.udp,
      transport: transportObj,
      security: securityObj,
    }
  },
  mapApiError(err, setError) {
    const lower = (err.message || '').toLowerCase()
    if (err.code === 'flow_not_supported' || lower.includes('flow')) {
      setError('vless.flow', { message: err.message })
      return true
    }
    if (lower.includes('decryption') || lower.includes('vless encryption')) {
      setError('vless.decryption', { message: err.message })
      return true
    }
    return mapSecurityApiError('tls', err, setError) || mapSecurityApiError('reality', err, setError)
  },
}

const trojanAdapter: ProtocolAdapter = {
  Component: TrojanSection,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    target.trojan = { udp: s.udp === true }
    parseNestedTransport(inbound, target, 'tcp')
    parseNestedSecurity(inbound, target, 'tls')
  },
  validate(values, ctx, setError) {
    return validateSecurityLayer(values.security, values, ctx, setError)
  },
  serialize(values, ctx) {
    const tId = (values.transport || 'tcp') as TransportId
    return {
      udp: values.trojan.udp,
      transport: TRANSPORT_ADAPTERS[tId]?.serialize(values, ctx) ?? { type: tId },
      security: serializeNestedSecurity(values.security || 'tls', values, ctx),
    }
  },
  mapApiError(err, setError) {
    return mapSecurityApiError('tls', err, setError) || mapSecurityApiError('reality', err, setError)
  },
}

const vmessAdapter: ProtocolAdapter = {
  Component: VmessSection,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    target.vmess = { udp: s.udp === true }
    parseNestedTransport(inbound, target, 'tcp')
    parseNestedSecurity(inbound, target, 'tls')
  },
  validate(values, ctx, setError) {
    return validateSecurityLayer(values.security, values, ctx, setError)
  },
  serialize(values, ctx) {
    const tId = (values.transport || 'tcp') as TransportId
    return {
      udp: values.vmess.udp,
      transport: TRANSPORT_ADAPTERS[tId]?.serialize(values, ctx) ?? { type: tId },
      security: serializeNestedSecurity(values.security || 'none', values, ctx),
    }
  },
  mapApiError(err, setError) {
    return mapSecurityApiError('tls', err, setError)
  },
}

const hysteria2Adapter: ProtocolAdapter = {
  Component: Hysteria2Section,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    tlsSecurityAdapter.parseFromInbound(inbound, target)
    target.hysteria2 = {
      obfsPassword: typeof s.obfs_password === 'string' ? s.obfs_password : '',
      upMbps: typeof s.up_mbps === 'number' && s.up_mbps > 0 ? String(s.up_mbps) : '',
      downMbps: typeof s.down_mbps === 'number' && s.down_mbps > 0 ? String(s.down_mbps) : '',
      ignoreClientBandwidth: s.ignore_client_bandwidth === true,
      udp: s.udp !== false,
      portHopStart: typeof s.port_hop_start === 'number' && s.port_hop_start > 0 ? String(s.port_hop_start) : '',
      portHopEnd: typeof s.port_hop_end === 'number' && s.port_hop_end > 0 ? String(s.port_hop_end) : '',
    }
  },
  validate(values, ctx, setError) {
    let ok = tlsSecurityAdapter.validate(values, ctx, setError)
    const h = values.hysteria2
    const obfs = h.obfsPassword.trim()
    if (obfs && new TextEncoder().encode(obfs).length < 4) {
      setError('hysteria2.obfsPassword', { message: 'Salamander 混淆密码非空时至少 4 字节' })
      ok = false
    }
    if (h.upMbps.trim() !== '') {
      const n = Number(h.upMbps)
      if (!Number.isInteger(n) || n < 0) {
        setError('hysteria2.upMbps', { message: '须为非负整数' })
        ok = false
      }
    }
    if (h.downMbps.trim() !== '') {
      const n = Number(h.downMbps)
      if (!Number.isInteger(n) || n < 0) {
        setError('hysteria2.downMbps', { message: '须为非负整数' })
        ok = false
      }
    }
    const hs = h.portHopStart.trim()
    const he = h.portHopEnd.trim()
    if (hs || he) {
      const hopOk = validatePortRange(
        hs,
        he,
        (message) => setError('hysteria2.portHopStart', { message }),
        (message) => setError('hysteria2.portHopEnd', { message }),
      )
      if (!hopOk) {
        ok = false
      } else {
        const hsNum = Number(hs)
        const heNum = Number(he)
        const listenPort = Number(values.port)
        if (hsNum < 1024) {
          setError('hysteria2.portHopStart', { message: '端口跳跃起始须 ≥ 1024' })
          ok = false
        } else if (Number.isInteger(listenPort) && listenPort >= hsNum && listenPort <= heNum) {
          setError('hysteria2.portHopStart', { message: '端口跳跃范围不能包含入站监听端口' })
          ok = false
        }
      }
    }
    return ok
  },
  serialize(values, ctx) {
    const h = values.hysteria2
    const obfs = h.obfsPassword.trim()
    const up = h.upMbps.trim() ? Number(h.upMbps) : 0
    const down = h.downMbps.trim() ? Number(h.downMbps) : 0
    const hs = h.portHopStart.trim() ? Number(h.portHopStart) : 0
    const he = h.portHopEnd.trim() ? Number(h.portHopEnd) : 0
    return {
      ...tlsSecurityAdapter.serialize(values, ctx),
      ...(obfs ? { obfs_password: obfs } : {}),
      ...(up > 0 ? { up_mbps: up } : {}),
      ...(down > 0 ? { down_mbps: down } : {}),
      ...(h.ignoreClientBandwidth ? { ignore_client_bandwidth: true } : {}),
      udp: h.udp,
      ...(hs > 0 && he >= hs ? { port_hop_start: hs, port_hop_end: he } : {}),
    }
  },
  mapApiError(err, setError) {
    const msg = err.message || 'Hysteria2 配置无效'
    const lower = msg.toLowerCase()
    if (lower.includes('obfs')) {
      setError('hysteria2.obfsPassword', { message: msg })
      return true
    }
    if (lower.includes('port_hop') || lower.includes('port hop')) {
      setError('hysteria2.portHopStart', { message: msg })
      return true
    }
    return tlsSecurityAdapter.mapApiError(err, setError)
  },
}

const anytlsAdapter: ProtocolAdapter = {
  Component: AnytlsSection,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    const sec = s.security === 'reality' ? 'reality' : 'tls'
    target.security = sec
    target.anytls = {
      paddingScheme: Array.isArray(s.padding_scheme) ? s.padding_scheme.map(String).join('\n') : '',
    }
    if (sec === 'reality') {
      realitySecurityAdapter.parseFromInbound(inbound, target)
    } else {
      tlsSecurityAdapter.parseFromInbound(inbound, target)
    }
  },
  validate(values, ctx, setError) {
    return validateSecurityLayer(values.security || 'tls', values, ctx, setError)
  },
  serialize(values, ctx) {
    const paddingLines = values.anytls.paddingScheme
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
    const paddingPart = paddingLines.length > 0 ? { padding_scheme: paddingLines } : {}
    if (values.security === 'reality') {
      return {
        security: 'reality',
        ...(values.reality.mode === 'self' && values.reality.certId
          ? { cert_id: values.reality.certId }
          : {}),
        reality: realitySecurityAdapter.serialize(values, ctx),
        ...paddingPart,
      }
    }
    // 兼容旧 M5 后端：security=tls 时省略 security 字段（后端空值等同 tls）
    return {
      ...tlsSecurityAdapter.serialize(values, ctx),
      ...paddingPart,
    }
  },
  mapApiError(err, setError) {
    const msg = err.message || 'AnyTLS 配置无效'
    if (msg.toLowerCase().includes('padding')) {
      setError('anytls.paddingScheme', { message: msg })
      return true
    }
    return mapSecurityApiError('tls', err, setError) || mapSecurityApiError('reality', err, setError)
  },
}

const snellAdapter: ProtocolAdapter = {
  Component: SnellSection,
  usesPortRange: () => true,
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    const ver = s.version === 4 || s.version === 5 || s.version === 6 ? s.version : 6
    const mode: SnellMode =
      s.mode === 'unshaped' || s.mode === 'unsafe-raw' ? s.mode : 'default'
    const obfs = s.obfs === 'http' || s.obfs === 'tls' ? s.obfs : 'off'
    target.snell = {
      version: ver,
      mode,
      obfs,
      ipv6: s.ipv6 === true,
      portRangeStart: typeof s.port_range_start === 'number' && s.port_range_start > 0 ? String(s.port_range_start) : '30000',
      portRangeEnd: typeof s.port_range_end === 'number' && s.port_range_end > 0 ? String(s.port_range_end) : '30100',
    }
    parseShadowTLS(s, target)
  },
  validate(values, _ctx, setError) {
    if (!validateShadowTLS(values, setError)) return false
    return validatePortRange(
      values.snell.portRangeStart,
      values.snell.portRangeEnd,
      (message) => setError('snell.portRangeStart', { message }),
      (message) => setError('snell.portRangeEnd', { message }),
    )
  },
  serialize(values) {
    const sn = values.snell
    return {
      version: sn.version,
      obfs: values.shadowtls.enabled ? 'off' : sn.obfs,
      ipv6: sn.ipv6,
      ...(sn.version === 6 ? { mode: sn.mode } : {}),
      port_range_start: Number(sn.portRangeStart),
      port_range_end: Number(sn.portRangeEnd),
      ...serializeShadowTLS(values),
    }
  },
  mapApiError(err, setError) {
    if (mapShadowTLSApiError(err, setError)) return true
    if (err.code === 'port_range_exhausted') {
      setError('snell.portRangeEnd', { message: '端口范围已用完，请扩大范围' })
      return true
    }
    const lower = (err.message || '').toLowerCase()
    if (lower.includes('port_range')) {
      setError('snell.portRangeStart', { message: err.message })
      return true
    }
    return false
  },
}

export const PROTOCOL_ADAPTERS: Partial<Record<ProtocolId, ProtocolAdapter>> = {
  socks5: socks5Adapter,
  ss2022: ss2022Adapter,
  shadowsocks: shadowsocksAdapter,
  vless_reality: vlessRealityAdapter,
  vless: vlessAdapter,
  trojan: trojanAdapter,
  vmess: vmessAdapter,
  hysteria2: hysteria2Adapter,
  anytls: anytlsAdapter,
  snell: snellAdapter,
}
