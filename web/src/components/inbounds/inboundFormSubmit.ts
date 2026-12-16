import type { UseFormSetError } from 'react-hook-form'
import type { Inbound } from '@/api/types'
import { ApiError } from '@/api/http'
import type { ProtocolId } from '@/lib/protocols'
import { PROTOCOL_ADAPTERS } from './protocol'
import { TRANSPORT_ADAPTERS } from './transport'
import { resolveEditAccessLog } from './inboundDefaults'
import { createDefaultInboundFormValues, type InboundFormValues } from './types'

const TAG_RE = /^[a-z0-9-]{1,32}$/

export interface InboundPayload {
  tag: string
  name: string
  protocol: ProtocolId
  listen: string
  port: number
  public_port: number
  settings: Record<string, unknown>
  access_log: boolean
  enabled: boolean
  xhttp_split?: {
    download_inbound_id: number
    cdn_host: string
    cdn_port: number
    download_host?: string
  } | null
}

export function buildInboundFormFromDetail(d: Inbound): InboundFormValues {
  const proto = d.protocol as ProtocolId
  const next = createDefaultInboundFormValues(d.node_id, '', proto)
  next.name = d.name ?? ''
  next.tag = d.tag
  next.listen = d.listen || '::'
  next.port = String(d.port)
  next.publicPort = d.public_port && d.public_port > 0 ? String(d.public_port) : ''
  next.accessLog = resolveEditAccessLog(d.access_log)
  next.enabled = d.enabled
  if (d.xhttp_split) {
    next.xhttpSplit = {
      enabled: true,
      downloadInboundId: d.xhttp_split.download_inbound_id,
      cdnHost: d.xhttp_split.cdn_host,
      cdnPort: String(d.xhttp_split.cdn_port),
      downloadHost: d.xhttp_split.download_host ?? '',
    }
  }
  PROTOCOL_ADAPTERS[proto]?.parseFromInbound(d, next)
  return next
}

export function validateAndBuildInboundPayload(
  vals: InboundFormValues,
  opts: {
    isEdit: boolean
    hasExistingXhttpSplit: boolean
    setError: UseFormSetError<InboundFormValues>
  },
): InboundPayload | null {
  const { isEdit, hasExistingXhttpSplit, setError } = opts
  const ctx = { isEdit }
  let valid = true

  if (!isEdit && (!vals.nodeId || vals.nodeId <= 0)) {
    setError('nodeId', { message: '请选择所属服务器' })
    valid = false
  }
  const cleanName = vals.name.trim()
  if (Array.from(cleanName).length > 64) {
    setError('name', { message: '名称最长 64 个字符' })
    valid = false
  }
  const cleanTag = vals.tag.trim()
  if (cleanTag && !TAG_RE.test(cleanTag)) {
    setError('tag', { message: '仅支持小写字母、数字和短横线（1–32 位）' })
    valid = false
  } else if (isEdit && !cleanTag) {
    setError('tag', { message: '入站标识不能为空' })
    valid = false
  }

  const adapter = PROTOCOL_ADAPTERS[vals.protocol]
  const isRange = adapter?.usesPortRange?.(vals) ?? false
  const portNum = isRange ? 0 : Number(vals.port)
  if (!isRange && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535)) {
    setError('port', { message: '端口须为 1–65535 的整数' })
    valid = false
  }
  const pubRaw = vals.publicPort.trim()
  const publicPortNum = pubRaw === '' ? 0 : Number(pubRaw)
  if (!Number.isInteger(publicPortNum) || publicPortNum < 0 || publicPortNum > 65535) {
    setError('publicPort', { message: '对外端口须为 0（同监听端口）或 1–65535 的整数' })
    valid = false
  }

  if (!adapter) {
    setError('protocol', { message: '该协议暂未开放' })
    valid = false
  } else if (!adapter.validate(vals, ctx, setError)) {
    valid = false
  }
  if (vals.transport && !TRANSPORT_ADAPTERS[vals.transport]?.validate(vals, ctx, setError)) {
    valid = false
  }

  const allowXhttpSplit =
    vals.protocol === 'vless' && vals.transport === 'xhttp' && vals.security === 'none'
  if (allowXhttpSplit && vals.xhttpSplit.enabled) {
    if (!vals.xhttpSplit.downloadInboundId || vals.xhttpSplit.downloadInboundId <= 0) {
      setError('xhttpSplit.downloadInboundId', { message: '请选择同服务器的下行 REALITY 入站' })
      valid = false
    }
    if (!vals.xhttpSplit.cdnHost.trim()) {
      setError('xhttpSplit.cdnHost', { message: '请填写 CDN 域名或 IP' })
      valid = false
    }
    const cdnPortNum = Number(vals.xhttpSplit.cdnPort)
    if (!Number.isInteger(cdnPortNum) || cdnPortNum < 1 || cdnPortNum > 65535) {
      setError('xhttpSplit.cdnPort', { message: 'CDN 端口须为 1–65535 的整数' })
      valid = false
    }
  }
  if (!valid || !adapter) return null

  let xhttpSplitPayload: InboundPayload['xhttp_split']
  if (allowXhttpSplit && vals.xhttpSplit.enabled && vals.xhttpSplit.downloadInboundId) {
    const dlHost = vals.xhttpSplit.downloadHost.trim()
    xhttpSplitPayload = {
      download_inbound_id: vals.xhttpSplit.downloadInboundId,
      cdn_host: vals.xhttpSplit.cdnHost.trim(),
      cdn_port: Number(vals.xhttpSplit.cdnPort),
      ...(dlHost ? { download_host: dlHost } : {}),
    }
  } else if (isEdit && hasExistingXhttpSplit) {
    xhttpSplitPayload = null
  }

  const payload: InboundPayload = {
    tag: cleanTag,
    name: cleanName,
    protocol: vals.protocol,
    listen: vals.listen.trim() || '::',
    port: portNum,
    public_port: publicPortNum,
    settings: adapter.serialize(vals, ctx),
    access_log: vals.accessLog,
    enabled: vals.enabled,
    ...(xhttpSplitPayload !== undefined ? { xhttp_split: xhttpSplitPayload } : {}),
  }

  return payload
}

export function mapInboundApiError(
  err: ApiError,
  vals: InboundFormValues,
  setError: UseFormSetError<InboundFormValues>,
) {
  const adapter = PROTOCOL_ADAPTERS[vals.protocol]
  const mappedByProto = adapter?.mapApiError(err, setError) ?? false
  const mappedByTransport =
    !mappedByProto && vals.transport
      ? (TRANSPORT_ADAPTERS[vals.transport]?.mapApiError(err, setError) ?? false)
      : false
  if (mappedByProto || mappedByTransport) return

  const msg = err.message || '提交失败'
  const lower = msg.toLowerCase()
  if (err.code === 'protocol_not_supported') {
    setError('protocol', { message: msg })
  } else if (err.code === 'port_conflict' || err.code === 'port_in_use') {
    if (adapter?.usesPortRange?.(vals)) {
      if (vals.protocol === 'snell') {
        setError('snell.portRangeStart', { message: msg })
      } else {
        setError('ss2022.portRangeStart', { message: msg })
      }
    } else {
      setError('port', { message: msg || '监听端口与该服务器上的其他入站或转发冲突' })
    }
  } else if (err.code === 'port_range_exhausted') {
    setError('root', { message: '端口范围已用完，请扩大范围' })
  } else if (lower.includes('download_inbound')) {
    setError('xhttpSplit.downloadInboundId', { message: msg })
  } else if (lower.includes('cdn_host')) {
    setError('xhttpSplit.cdnHost', { message: msg })
  } else if (lower.includes('cdn_port')) {
    setError('xhttpSplit.cdnPort', { message: msg })
  } else if (lower.includes('download_host')) {
    setError('xhttpSplit.downloadHost', { message: msg })
  } else if (lower.includes('tag')) {
    setError('tag', { message: msg })
  } else {
    setError('root', { message: msg })
  }
}
