import { useEffect, useMemo, useRef } from 'react'
import { useForm } from 'react-hook-form'
import { RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useCreateInbound, useInbound, useUpdateInbound } from '@/api/inbounds'
import { ApiError } from '@/api/http'
import {
  formatInboundAutoNamePreview,
  generateInboundTag,
  getInboundDisplayName,
  isDevProtocolsEnabled,
  isProtocolAvailable,
  PROTOCOL_LIST,
  PROTOCOLS,
  resolveProtocolLayers,
  SECURITY_LABELS,
  TRANSPORTS,
  type ProtocolId,
  type SecurityId,
  type TransportId,
} from '@/lib/protocols'
import { useIpGeo } from '@/lib/ipgeo'
import { Dialog } from '@/components/ui/dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { SwitchRow } from './SwitchRow'
import { PROTOCOL_ADAPTERS } from './protocol'
import { TRANSPORT_ADAPTERS } from './transport'
import { createDefaultInboundFormValues, type InboundFormValues } from './types'

const TAG_RE = /^[a-z0-9-]{1,32}$/

export function InboundFormDialog({
  open,
  onOpenChange,
  editId,
  defaultNodeId,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  editId: number | null
  defaultNodeId?: number
}) {
  const isEdit = editId !== null
  const { data: nodes = [] } = useNodes()
  const { data: usersRes } = useUsers()
  const users = useMemo(() => usersRes?.users ?? [], [usersRes?.users])
  const detailQ = useInbound(editId ?? 0, { enabled: open && isEdit })

  const form = useForm<InboundFormValues>({
    defaultValues: createDefaultInboundFormValues(defaultNodeId ?? nodes[0]?.id ?? 0),
  })

  const values = form.watch()
  const {
    nodeId,
    name,
    tag,
    protocol,
    transport,
    security,
    listen,
    port,
    allUsers,
    userIds,
    accessLog,
    enabled,
  } = values
  const errors = form.formState.errors

  const createMut = useCreateInbound(nodeId)
  const updateMut = useUpdateInbound(editId ?? 0)
  const initKeyRef = useRef<string | null>(null)
  const tagTouchedRef = useRef(false)

  const userNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const u of users) m.set(u.id, u.name)
    return m
  }, [users])

  useEffect(() => {
    if (!open) {
      initKeyRef.current = null
      return
    }
    if (!isEdit) {
      const key = `create:${defaultNodeId ?? 'auto'}`
      if (initKeyRef.current === key) return
      initKeyRef.current = key
      tagTouchedRef.current = false
      const initNodeId = defaultNodeId ?? nodes[0]?.id ?? 0
      const initNode = nodes.find((n) => n.id === initNodeId)
      const defaults = createDefaultInboundFormValues(initNodeId, initNode?.address ?? '')
      defaults.tag = generateInboundTag(initNode?.name ?? '', defaults.protocol, defaults.security, defaults.port)
      form.reset(defaults)
    } else if (detailQ.data) {
      const d = detailQ.data
      const key = `edit:${d.id}:${d.updated_at}`
      if (initKeyRef.current === key) return
      initKeyRef.current = key
      tagTouchedRef.current = true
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
      form.reset(next)
    }
  }, [open, isEdit, detailQ.data, defaultNodeId, nodes, form])

  const layers = resolveProtocolLayers(protocol, transport, security)
  const activeAdapter = PROTOCOL_ADAPTERS[protocol]
  const ActiveProtocolSection = activeAdapter?.Component
  const activeTransportAdapter = layers.transport ? TRANSPORT_ADAPTERS[layers.transport] : undefined
  const ActiveTransportSection = activeTransportAdapter?.Component
  const usesPortRange = activeAdapter?.usesPortRange?.(values) ?? false

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === nodeId),
    [nodes, nodeId],
  )
  const selectedNodeName = selectedNode?.name ?? ''
  const selectedNodeIp =
    selectedNode?.reported_ipv4 ||
    selectedNode?.reported_ipv6 ||
    selectedNode?.address ||
    ''
  const { data: selectedNodeGeo } = useIpGeo(open ? selectedNodeIp : null)
  const autoNamePreview = useMemo(
    () =>
      formatInboundAutoNamePreview({
        nodeName: selectedNodeName,
        countryCode: selectedNode?.effective_country_code || selectedNodeGeo?.country,
        protocol,
        security: layers.security,
      }),
    [selectedNodeName, selectedNode?.effective_country_code, selectedNodeGeo?.country, protocol, layers.security],
  )
  const effectivePortForTag = usesPortRange
    ? protocol === 'snell'
      ? values.snell.portRangeStart
      : values.ss2022.portRangeStart
    : port

  useEffect(() => {
    if (!open || isEdit || tagTouchedRef.current) return
    const autoTag = generateInboundTag(selectedNodeName, protocol, layers.security, effectivePortForTag)
    if (form.getValues('tag') !== autoTag) {
      form.setValue('tag', autoTag)
    }
  }, [open, isEdit, selectedNodeName, protocol, layers.security, effectivePortForTag, form])

  const userPortEntries = useMemo(() => {
    const raw = detailQ.data?.user_ports
    if (!raw?.length) return [] as Array<{ label: string; port: number }>
    return raw.map((item) => ({
      label: item.user_name || userNameMap.get(item.user_id) || `用户 #${item.user_id}`,
      port: item.port,
    }))
  }, [detailQ.data?.user_ports, userNameMap])

  const handleProtocolChange = (nextProto: ProtocolId) => {
    const resolved = resolveProtocolLayers(nextProto)
    form.setValue('protocol', nextProto)
    form.setValue('transport', resolved.transport)
    form.setValue('security', resolved.security)
    form.clearErrors()
  }

  const handleTransportChange = (nextTransport: TransportId) => {
    const resolved = resolveProtocolLayers(protocol, nextTransport, security)
    form.setValue('transport', resolved.transport)
    form.setValue('security', resolved.security)
    form.clearErrors()
  }

  const handleSecurityChange = (nextSecurity: SecurityId) => {
    form.setValue('security', nextSecurity)
    form.clearErrors()
  }

  const toggleUser = (uid: number) => {
    const next = userIds.includes(uid) ? userIds.filter((id) => id !== uid) : [...userIds, uid]
    form.setValue('userIds', next)
  }

  const onSubmit = async (vals: InboundFormValues) => {
    form.clearErrors()
    const ctx = { isEdit }
    let valid = true

    if (!isEdit && (!vals.nodeId || vals.nodeId <= 0)) {
      form.setError('nodeId', { message: '请选择所属节点' })
      valid = false
    }
    const cleanName = vals.name.trim()
    if (Array.from(cleanName).length > 64) {
      form.setError('name', { message: '名称最长 64 个字符' })
      valid = false
    }
    const cleanTag = vals.tag.trim()
    if (cleanTag && !TAG_RE.test(cleanTag)) {
      form.setError('tag', { message: '仅支持小写字母、数字和短横线（1–32 位）' })
      valid = false
    } else if (isEdit && !cleanTag) {
      form.setError('tag', { message: '入站标识不能为空' })
      valid = false
    }

    const adapter = PROTOCOL_ADAPTERS[vals.protocol]
    const isRange = adapter?.usesPortRange?.(vals) ?? false
    const portNum = isRange ? 0 : Number(vals.port)
    if (!isRange && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535)) {
      form.setError('port', { message: '端口须为 1–65535 的整数' })
      valid = false
    }
    if (!vals.allUsers && vals.userIds.length === 0) {
      form.setError('userIds', { message: '指定用户模式下至少选择 1 名用户' })
      valid = false
    }

    if (!adapter) {
      form.setError('protocol', { message: '该协议暂未开放' })
      valid = false
    } else if (!adapter.validate(vals, ctx, form.setError)) {
      valid = false
    }
    if (vals.transport && !TRANSPORT_ADAPTERS[vals.transport]?.validate(vals, ctx, form.setError)) {
      valid = false
    }

    const allowXhttpSplit =
      vals.protocol === 'vless' && vals.transport === 'xhttp' && vals.security === 'none'
    if (allowXhttpSplit && vals.xhttpSplit.enabled) {
      if (!vals.xhttpSplit.downloadInboundId || vals.xhttpSplit.downloadInboundId <= 0) {
        form.setError('xhttpSplit.downloadInboundId', { message: '请选择同节点的下行 REALITY 入站' })
        valid = false
      }
      if (!vals.xhttpSplit.cdnHost.trim()) {
        form.setError('xhttpSplit.cdnHost', { message: '请填写 CDN 域名或 IP' })
        valid = false
      }
      const cdnPortNum = Number(vals.xhttpSplit.cdnPort)
      if (!Number.isInteger(cdnPortNum) || cdnPortNum < 1 || cdnPortNum > 65535) {
        form.setError('xhttpSplit.cdnPort', { message: 'CDN 端口须为 1–65535 的整数' })
        valid = false
      }
    }
    if (!valid || !adapter) return

    let xhttpSplitPayload:
      | {
          download_inbound_id: number
          cdn_host: string
          cdn_port: number
          download_host?: string
        }
      | null
      | undefined
    if (allowXhttpSplit && vals.xhttpSplit.enabled && vals.xhttpSplit.downloadInboundId) {
      const dlHost = vals.xhttpSplit.downloadHost.trim()
      xhttpSplitPayload = {
        download_inbound_id: vals.xhttpSplit.downloadInboundId,
        cdn_host: vals.xhttpSplit.cdnHost.trim(),
        cdn_port: Number(vals.xhttpSplit.cdnPort),
        ...(dlHost ? { download_host: dlHost } : {}),
      }
    } else if (isEdit && detailQ.data?.xhttp_split) {
      xhttpSplitPayload = null
    }

    const payload = {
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
      console.info('[zproxy_dev_protocols] serialized payload:', payload)
    }

    try {
      let saved
      if (isEdit) {
        saved = await updateMut.mutateAsync(payload)
        toast.success(`入站「${getInboundDisplayName(saved)}」已更新并下发`)
      } else {
        saved = await createMut.mutateAsync(payload)
        toast.success(`入站「${getInboundDisplayName(saved)}」已创建并下发`)
      }
      if (saved.warnings && saved.warnings.length > 0) {
        toast.warning(saved.warnings.join('；'), { duration: 8000 })
      }
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError) {
        const mappedByProto = adapter.mapApiError(err, form.setError)
        const mappedByTransport =
          !mappedByProto && vals.transport
            ? (TRANSPORT_ADAPTERS[vals.transport]?.mapApiError(err, form.setError) ?? false)
            : false
        if (!mappedByProto && !mappedByTransport) {
          const msg = err.message || '提交失败'
          const lower = msg.toLowerCase()
          if (err.code === 'protocol_deprecated') {
            form.setError('protocol', {
              message: '旧版 VLESS + REALITY 协议已退役，请改用 VLESS（TCP + REALITY）',
            })
          } else if (err.code === 'protocol_not_supported') {
            form.setError('protocol', { message: msg })
          } else if (err.code === 'port_conflict') {
            form.setError('port', { message: msg || '监听端口与该节点上的其他入站或转发冲突' })
          } else if (err.code === 'port_range_exhausted') {
            form.setError('root', { message: '端口范围已用完，请扩大范围' })
          } else if (lower.includes('download_inbound')) {
            form.setError('xhttpSplit.downloadInboundId', { message: msg })
          } else if (lower.includes('cdn_host')) {
            form.setError('xhttpSplit.cdnHost', { message: msg })
          } else if (lower.includes('cdn_port')) {
            form.setError('xhttpSplit.cdnPort', { message: msg })
          } else if (lower.includes('download_host')) {
            form.setError('xhttpSplit.downloadHost', { message: msg })
          } else if (lower.includes('tag')) {
            form.setError('tag', { message: msg })
          } else {
            form.setError('root', { message: msg })
          }
        }
        toast.error(err.message)
      } else {
        toast.error('保存入站失败')
      }
    }
  }

  const submitting = createMut.isPending || updateMut.isPending
  const devEnabled = isDevProtocolsEnabled()

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      title={isEdit ? `编辑入站${detailQ.data ? ` · ${getInboundDisplayName(detailQ.data)}` : ''}` : '新建入站'}
      footer={
        <>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={submitting}>
            取消
          </Button>
          <Button
            variant="default"
            type="submit"
            form="inbound-form"
            disabled={submitting || (isEdit && detailQ.isLoading)}
          >
            {submitting ? '保存中...' : isEdit ? '保存并下发' : '创建并下发'}
          </Button>
        </>
      }
    >
      {isEdit && detailQ.isLoading ? (
        <div className="flex flex-col gap-3">
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-24 w-full" />
        </div>
      ) : (
        <form
          id="inbound-form"
          onSubmit={(e) => {
            e.preventDefault()
            void onSubmit(form.getValues())
          }}
          className="grid grid-cols-1 gap-3.5 sm:grid-cols-2"
        >
          {errors.root?.message && (
            <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive sm:col-span-2">
              {errors.root.message}
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <Label>所属节点</Label>
            <Select
              value={String(nodeId)}
              onChange={(v) => form.setValue('nodeId', Number(v))}
              disabled={isEdit}
              options={nodes.map((n) => ({ value: String(n.id), label: n.name }))}
              placeholder="选择节点"
              className="w-full"
            />
            {errors.nodeId?.message && <p className="text-[12px] text-destructive">{errors.nodeId.message}</p>}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-name">名称（可选）</Label>
            <Input
              id="ib-name"
              placeholder={autoNamePreview}
              value={name}
              maxLength={64}
              onChange={(e) => form.setValue('name', e.target.value)}
            />
            {errors.name?.message ? (
              <p className="text-[12px] text-destructive">{errors.name.message}</p>
            ) : (
              <span className="text-[11px] text-muted-foreground">
                留空自动生成（含国旗、节点名与协议）
              </span>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label>协议</Label>
            <Select
              value={protocol}
              onChange={(v) => handleProtocolChange(v as ProtocolId)}
              options={PROTOCOL_LIST.map((p) => {
                const avail = isProtocolAvailable(p.id)
                return {
                  value: p.id,
                  label: p.label,
                  dot: p.color,
                  disabled: !avail,
                  badge: !p.available ? (devEnabled ? '开发中' : '即将支持') : undefined,
                }
              })}
              className="w-full"
            />
            {errors.protocol?.message && (
              <p className="text-[12px] text-destructive">{errors.protocol.message}</p>
            )}
          </div>

          {layers.showTransportSelector && (
            <div className="flex flex-col gap-1.5">
              <Label>传输层</Label>
              <Select
                value={layers.transport}
                onChange={(v) => handleTransportChange(v as TransportId)}
                options={layers.transports.map((tid) => {
                  const meta = TRANSPORTS[tid]
                  return {
                    value: tid,
                    label: meta?.label ?? tid.toUpperCase(),
                    disabled: !meta?.available,
                    badge: meta?.available ? undefined : '即将支持',
                  }
                })}
                className="w-full"
              />
            </div>
          )}

          {layers.showSecuritySelector && (
            <div className="flex flex-col gap-1.5">
              <Label>安全层</Label>
              <Select
                value={layers.security}
                onChange={(v) => handleSecurityChange(v as SecurityId)}
                options={layers.securities.map((sid) => ({
                  value: sid,
                  label: SECURITY_LABELS[sid] ?? sid,
                }))}
                className="w-full"
              />
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-listen">监听地址</Label>
            <Input
              id="ib-listen"
              className="tabular-mono"
              value={listen}
              onChange={(e) => form.setValue('listen', e.target.value)}
              placeholder="::"
            />
            <span className="text-[12px] text-muted-foreground">留空或 :: 表示监听全部地址</span>
          </div>

          {!usesPortRange && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ib-port">端口</Label>
              <Input
                id="ib-port"
                type="number"
                className="tabular-mono"
                value={port}
                onChange={(e) => form.setValue('port', e.target.value)}
                min={1}
                max={65535}
              />
              {errors.port?.message ? (
                <p className="text-[12px] text-destructive">{errors.port.message}</p>
              ) : (
                <span className="text-[12px] text-muted-foreground">范围 1–65535</span>
              )}
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <Label>用户范围</Label>
            <Select
              value={allUsers ? 'all' : 'selected'}
              onChange={(v) => form.setValue('allUsers', v === 'all')}
              options={[
                { value: 'all', label: '全部启用用户' },
                { value: 'selected', label: '指定用户' },
              ]}
              className="w-full"
            />
          </div>

          {!allUsers && (
            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <Label>允许接入的用户</Label>
              <div className="flex flex-wrap gap-3 rounded-[6px] border border-border bg-muted px-3 py-2.5">
                {users.length === 0 ? (
                  <span className="text-[12px] text-muted-foreground">暂无用户，请先创建用户</span>
                ) : (
                  users.map((u) => (
                    <label
                      key={u.id}
                      className="inline-flex cursor-pointer items-center gap-1.5 text-[13px] font-normal text-foreground"
                    >
                      <input
                        type="checkbox"
                        checked={userIds.includes(u.id)}
                        onChange={() => toggleUser(u.id)}
                      />
                      <span>{u.name}</span>
                    </label>
                  ))
                )}
              </div>
              {errors.userIds?.message && (
                <p className="text-[12px] text-destructive">{errors.userIds.message}</p>
              )}
            </div>
          )}

          {ActiveTransportSection && <ActiveTransportSection form={form} isEdit={isEdit} />}
          {ActiveProtocolSection && <ActiveProtocolSection form={form} isEdit={isEdit} />}

          {isEdit && usesPortRange && userPortEntries.length > 0 && (
            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <Label>已分配用户端口</Label>
              <div className="flex flex-wrap gap-1.5 rounded-[6px] border border-border bg-muted p-2.5">
                {userPortEntries.map((entry) => (
                  <Badge key={`${entry.label}-${entry.port}`} className="tabular-mono">
                    {entry.label} → :{entry.port}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          <details
            open={Boolean(errors.tag?.message)}
            className="rounded-[8px] border border-border bg-muted px-3 py-2.5 sm:col-span-2"
          >
            <summary className="flex cursor-pointer list-none items-center justify-between text-[13px] font-semibold text-foreground-secondary">
              <span>高级选项（内部标识 Tag）</span>
              <span className="tabular-mono text-[12px] font-normal text-muted-foreground">
                {tag || '自动生成'} ▾
              </span>
            </summary>
            <div className="mt-2.5 flex flex-col gap-1.5 border-t border-border pt-2.5">
              <Label htmlFor="ib-tag">内部标识（Tag{isEdit ? '' : '，可选'}）</Label>
              <div className="flex items-center gap-1.5">
                <Input
                  id="ib-tag"
                  className="tabular-mono min-w-0 flex-1"
                  placeholder="留空自动生成，如 vpsjp-reality-443"
                  value={tag}
                  onChange={(e) => {
                    tagTouchedRef.current = true
                    form.setValue('tag', e.target.value)
                  }}
                />
                {!isEdit && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    title="按当前节点、协议与端口重新生成标识"
                    onClick={() => {
                      tagTouchedRef.current = false
                      const autoTag = generateInboundTag(
                        selectedNodeName,
                        protocol,
                        layers.security,
                        effectivePortForTag,
                      )
                      form.setValue('tag', autoTag, { shouldDirty: true })
                      form.clearErrors('tag')
                    }}
                  >
                    <RefreshCw className="size-3.5" />
                    重新生成
                  </Button>
                )}
              </div>
              {errors.tag?.message ? (
                <p className="text-[12px] text-destructive">{errors.tag.message}</p>
              ) : (
                <span className="text-[11px] text-muted-foreground">
                  仅限小写字母、数字和短横线（1–32 位），用于节点配置内部标识
                </span>
              )}
            </div>
          </details>

          <div className="flex flex-col gap-2.5 sm:col-span-2">
            <SwitchRow
              title="开启访问日志"
              description="默认关闭；开启后在节点本地记录连接目标域名与 IP（含 Snell 入站），可在用户详情「访问记录」中按域名查询与导出"
              checked={accessLog}
              onChange={(v) => form.setValue('accessLog', v)}
            />
            {isEdit && (
              <SwitchRow
                title="启用该入站"
                description="关闭后将从节点配置中停用该入站监听"
                checked={enabled}
                onChange={(v) => form.setValue('enabled', v)}
              />
            )}
          </div>
        </form>
      )}
    </Dialog>
  )
}
