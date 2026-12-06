import type { Inbound } from '@/api/types'
import type { TransportId } from '@/lib/protocols'
import type { InboundFormValues, TransportAdapter } from '../types'
import { WsTransportSection } from './WsTransportSection'
import { GrpcTransportSection } from './GrpcTransportSection'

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
  parseFromInbound(inbound, target) {
    const tr = (inbound.settings?.transport as Record<string, unknown> | undefined) ?? {}
    target.transportConfig.path = typeof tr.path === 'string' ? tr.path : '/'
    target.transportConfig.host = typeof tr.host === 'string' ? tr.host : ''
    target.transportConfig.mode = typeof tr.mode === 'string' ? tr.mode : 'auto'
  },
  validate(_values, _ctx, setError) {
    setError('root', { message: 'XHTTP 将在 X2 版本支持' })
    return false
  },
  serialize(values) {
    const path = values.transportConfig.path.trim() || '/'
    const host = values.transportConfig.host.trim()
    return {
      type: 'xhttp',
      path,
      ...(host ? { host } : {}),
      mode: values.transportConfig.mode || 'auto',
    }
  },
  mapApiError() {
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
