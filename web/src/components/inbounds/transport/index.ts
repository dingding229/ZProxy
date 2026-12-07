import type { Inbound } from '@/api/types'
import type { TransportId } from '@/lib/protocols'
import type { InboundFormValues, TransportAdapter } from '../types'
import { WsTransportSection } from './WsTransportSection'
import { GrpcTransportSection } from './GrpcTransportSection'
import { XhttpTransportSection } from './XhttpTransportSection'

const tcpTransportAdapter: TransportAdapter = {
  id: 'tcp',
  label: 'TCP',
  parseFromInbound() {},
  validate() {
    return true
  },
  serialize() {
    return { type: 'tcp' }
  },
  mapApiError() {
    return false
  },
}

const wsTransportAdapter: TransportAdapter = {
  id: 'ws',
  label: 'WebSocket',
  Component: WsTransportSection,
  parseFromInbound(inbound, target) {
    const tr = (inbound.settings?.transport as Record<string, unknown> | undefined) ?? {}
    target.transportConfig.path = typeof tr.path === 'string' ? tr.path : '/'
    target.transportConfig.host = typeof tr.host === 'string' ? tr.host : ''
  },
  validate(values, _ctx, setError) {
    const p = values.transportConfig.path.trim()
    if (p && !p.startsWith('/')) {
      setError('transportConfig.path', { message: '路径须以 / 开头' })
      return false
    }
    return true
  },
  serialize(values) {
    const path = values.transportConfig.path.trim() || '/'
    const host = values.transportConfig.host.trim()
    return {
      type: 'ws',
      path,
      ...(host ? { host } : {}),
    }
  },
  mapApiError(err, setError) {
    const lower = (err.message || '').toLowerCase()
    if (lower.includes('path')) {
      setError('transportConfig.path', { message: err.message })
      return true
    }
    if (lower.includes('host')) {
      setError('transportConfig.host', { message: err.message })
      return true
    }
    return false
  },
}

const grpcTransportAdapter: TransportAdapter = {
  id: 'grpc',
  label: 'gRPC',
  Component: GrpcTransportSection,
  parseFromInbound(inbound, target) {
    const tr = (inbound.settings?.transport as Record<string, unknown> | undefined) ?? {}
    target.transportConfig.serviceName = typeof tr.service_name === 'string' ? tr.service_name : ''
  },
  validate(values, _ctx, setError) {
    if (!values.transportConfig.serviceName.trim()) {
      setError('transportConfig.serviceName', { message: '请输入 gRPC service_name' })
      return false
    }
    return true
  },
  serialize(values) {
    return {
      type: 'grpc',
      service_name: values.transportConfig.serviceName.trim(),
    }
  },
  mapApiError(err, setError) {
    if ((err.message || '').toLowerCase().includes('service_name')) {
      setError('transportConfig.serviceName', { message: err.message })
      return true
    }
    return false
  },
}

const xhttpTransportAdapter: TransportAdapter = {
  id: 'xhttp',
  label: 'XHTTP',
  Component: XhttpTransportSection,
  parseFromInbound(inbound, target) {
    const tr = (inbound.settings?.transport as Record<string, unknown> | undefined) ?? {}
    target.transportConfig.path = typeof tr.path === 'string' ? tr.path : '/'
    target.transportConfig.host = typeof tr.host === 'string' ? tr.host : ''
    target.transportConfig.mode = typeof tr.mode === 'string' ? tr.mode : 'auto'
    if (tr.extra && typeof tr.extra === 'object' && !Array.isArray(tr.extra)) {
      target.transportConfig.extra = JSON.stringify(tr.extra, null, 2)
    } else {
      target.transportConfig.extra = ''
    }
  },
  validate(values, _ctx, setError) {
    let ok = true
    const p = values.transportConfig.path.trim()
    if (p && !p.startsWith('/')) {
      setError('transportConfig.path', { message: '路径须以 / 开头' })
      ok = false
    }
    const rawExtra = values.transportConfig.extra.trim()
    if (rawExtra) {
      try {
        const parsed: unknown = JSON.parse(rawExtra)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setError('transportConfig.extra', { message: 'extra 须为合法的 JSON 对象（不能为数组或原始值）' })
          ok = false
        } else {
          const keys = Object.keys(parsed as Record<string, unknown>)
          if (keys.some((k) => k.toLowerCase() === 'downloadsettings')) {
            setError('transportConfig.extra', { message: 'extra 不可包含 downloadSettings，请使用上下行分离配置' })
            ok = false
          }
        }
      } catch {
        setError('transportConfig.extra', { message: 'extra JSON 格式无效' })
        ok = false
      }
    }
    return ok
  },
  serialize(values) {
    const path = values.transportConfig.path.trim() || '/'
    const host = values.transportConfig.host.trim()
    const rawExtra = values.transportConfig.extra.trim()
    let extraObj: Record<string, unknown> | undefined
    if (rawExtra) {
      try {
        const parsed: unknown = JSON.parse(rawExtra)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          extraObj = parsed as Record<string, unknown>
        }
      } catch {
        // validated before serialize
      }
    }
    return {
      type: 'xhttp',
      path,
      ...(host ? { host } : {}),
      mode: values.transportConfig.mode || 'auto',
      ...(extraObj ? { extra: extraObj } : {}),
    }
  },
  mapApiError(err, setError) {
    const lower = (err.message || '').toLowerCase()
    if (lower.includes('downloadsettings') || lower.includes('extra')) {
      setError('transportConfig.extra', { message: err.message })
      return true
    }
    if (lower.includes('path')) {
      setError('transportConfig.path', { message: err.message })
      return true
    }
    if (lower.includes('host')) {
      setError('transportConfig.host', { message: err.message })
      return true
    }
    if (lower.includes('mode')) {
      setError('transportConfig.mode', { message: err.message })
      return true
    }
    return false
  },
}

export const TRANSPORT_ADAPTERS: Record<TransportId, TransportAdapter> = {
  tcp: tcpTransportAdapter,
  ws: wsTransportAdapter,
  grpc: grpcTransportAdapter,
  xhttp: xhttpTransportAdapter,
}

export function parseNestedTransport(
  inbound: Inbound,
  target: InboundFormValues,
  fallback: TransportId = 'tcp',
) {
  const tr = inbound.settings?.transport as Record<string, unknown> | undefined
  const tType = (typeof tr?.type === 'string' ? tr.type : fallback) as TransportId
  target.transport = tType
  TRANSPORT_ADAPTERS[tType]?.parseFromInbound(inbound, target)
}
