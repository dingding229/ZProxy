import type { UseFormSetError } from 'react-hook-form'
import type { Inbound } from '@/api/types'
import { ApiError } from '@/api/http'
import { PROTOCOLS, isDevProtocolsEnabled, type ProtocolId } from '@/lib/protocols'
import { PROTOCOL_ADAPTERS } from './protocol'
import { TRANSPORT_ADAPTERS } from './transport'
import { createDefaultInboundFormValues, type InboundFormValues } from './types'

const TAG_RE = /^[a-z0-9-]{1,32}$/

export interface InboundPayload {
  tag: string
  name: string
  protocol: ProtocolId
  listen: string
  port: number
  settings: Record<string, unknown>
  access_log: boolean
  all_users: boolean
  user_ids: number[]
  enabled: boolean
  xhttp_split?: {
    download_inbound_id: number
    cdn_host: string
    cdn_port: number
    download_host?: string
  } | null
}

export function buildInboundFormFromDetail(d: Inbound): InboundFormValues {
  const proto: ProtocolId =
    d.protocol === 'vless_reality' ? 'vless' : (d.protocol as ProtocolId)
  const next = createDefaultInboundFormValues(d.node_id, '', proto)
  next.name = d.name ?? ''
  next.tag = d.tag
  next.listen = d.listen || '::'
  next.port = String(d.port)
  next.allUsers = d.all_users
  next.userIds = d.user_ids ?? []
  next.accessLog = d.access_log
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
    setError('nodeId', { message: '请选择所属节点' })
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
  if (!vals.allUsers && vals.userIds.length === 0) {
    setError('userIds', { message: '指定用户模式下至少选择 1 名用户' })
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
      setError('xhttpSplit.downloadInboundId', { message: '请选择同节点的下行 REALITY 入站' })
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
    settings: adapter.serialize(vals, ctx),
    access_log: vals.accessLog,
    all_users: vals.allUsers,
    user_ids: vals.allUsers ? [] : vals.userIds,
    enabled: vals.enabled,
    ...(xhttpSplitPayload !== undefined ? { xhttp_split: xhttpSplitPayload } : {}),
  }

  if (isDevProtocolsEnabled() && !PROTOCOLS[vals.protocol]?.available) {
    console.info('[zproxy_dev_protocols] serialized payload summary:', {
      tag: payload.tag,
      protocol: payload.protocol,
      port: payload.port,
      settingsKeys: Object.keys(payload.settings),
    })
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
  if (err.code === 'protocol_deprecated') {
    setError('protocol', {
      message: '旧版 VLESS + REALITY 协议已退役，请改用 VLESS（TCP + REALITY）',
    })
  } else if (err.code === 'protocol_not_supported') {
    setError('protocol', { message: msg })
  } else if (err.code === 'port_conflict') {
    setError('port', { message: msg || '监听端口与该节点上的其他入站或转发冲突' })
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
