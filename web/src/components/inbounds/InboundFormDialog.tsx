import { useEffect, useMemo, useRef, useState } from 'react'
import { useForm } from 'react-hook-form'
import { Dices, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { getRandomNodePort, useCreateInbound, useInbound, useUpdateInbound } from '@/api/inbounds'
import { useInboundExtEntries } from '@/api/extEntries'
import { ApiError } from '@/api/http'
import { computePortRangeCount, resolveRandomPortNetwork } from '@/lib/inboundOrder'
import {
  formatInboundAutoNamePreview,
  generateInboundTag,
  getInboundDisplayName,
  PROTOCOL_LIST,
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
import { InboundSocksAccountsSection } from './InboundSocksAccountsSection'
import { PortCheckMessage, PortCheckStatusHint, useLivePortCheck } from './useLivePortCheck'
import { PROTOCOL_ADAPTERS } from './protocol'
import { TRANSPORT_ADAPTERS } from './transport'
import { applyProtocolSwitchValues } from './inboundDefaults'
import {
  createDefaultInboundFormValues,
  type InboundFormValues,
  type RandomRangeRequest,
} from './types'
import {
  buildInboundFormFromDetail,
  mapInboundApiError,
  validateAndBuildInboundPayload,
} from './inboundFormSubmit'
import { ExtEntriesInlineSection } from '@/components/extEntries/ExtEntriesInlineSection'
import {
  useExtEntriesDraft,
  type ExtEntryTargetContext,
  type UserPortOption,
} from '@/components/extEntries/useExtEntriesDraft'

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
    accessLog,
    enabled,
  } = values
  const errors = form.formState.errors

  const createMut = useCreateInbound(nodeId)
  const updateMut = useUpdateInbound(editId ?? 0)
  const initKeyRef = useRef<string | null>(null)
  const tagTouchedRef = useRef(false)
  const [randomPortBusy, setRandomPortBusy] = useState(false)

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
      form.reset(buildInboundFormFromDetail(d))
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

  const extUserPorts = useMemo<UserPortOption[]>(() => {
    const raw = detailQ.data?.user_ports
    if (!raw?.length) return []
    return raw.map((item) => ({
      userId: item.user_id,
      userName: item.user_name || userNameMap.get(item.user_id) || `用户 #${item.user_id}`,
      port: item.port,
    }))
  }, [detailQ.data?.user_ports, userNameMap])

  const extEntriesQ = useInboundExtEntries(editId ?? 0, {
    enabled: open && isEdit && (editId ?? 0) > 0,
  })

  const extTarget = useMemo<ExtEntryTargetContext>(() => {
    const startRaw = usesPortRange
      ? protocol === 'snell'
        ? values.snell.portRangeStart
        : values.ss2022.portRangeStart
      : port
    const endRaw = usesPortRange
      ? protocol === 'snell'
        ? values.snell.portRangeEnd
        : values.ss2022.portRangeEnd
      : ''
    const startPort = Number.parseInt(String(startRaw || '').trim(), 10) || detailQ.data?.port || 0
    const endPort = Number.parseInt(String(endRaw || '').trim(), 10) || 0
    const span = usesPortRange && endPort >= startPort && startPort > 0 ? endPort - startPort + 1 : 1
    const pubPort = Number.parseInt(values.publicPort.trim(), 10) || detailQ.data?.public_port || 0
    return {
      kind: 'inbound',
      id: editId ?? 0,
      targetNodeName: selectedNodeName,
      targetNodeAddress: selectedNode?.address ?? '',
      targetNodeRelayAddress: selectedNode?.relay_address ?? '',
      targetNodeReportedIPv4: selectedNode?.reported_ipv4 ?? '',
      targetNodeReportedIPv6: selectedNode?.reported_ipv6 ?? '',
      targetListenPort: startPort,
      targetPublicPort: pubPort,
      targetNetwork: resolveRandomPortNetwork(protocol, {
        udp:
          protocol === 'ss2022'
            ? values.ss2022.udp
            : protocol === 'socks5'
              ? values.socks5.udp
              : protocol === 'shadowsocks'
                ? values.shadowsocks.udp
                : undefined,
      }),
      portSpan: span,
      landingNodeName: selectedNodeName,
      landingInboundPort: startPort,
      landingInboundPortEnd: usesPortRange && endPort > startPort ? endPort : undefined,
    }
  }, [
    usesPortRange,
    protocol,
    values,
    port,
    detailQ.data,
    editId,
    selectedNodeName,
    selectedNode,
  ])

  const extDraft = useExtEntriesDraft({
    open,
    enabled: isEdit && (editId ?? 0) > 0,
    entries: extEntriesQ.data ?? [],
    entriesLoaded: extEntriesQ.isSuccess,
    target: extTarget,
    userPorts: extUserPorts,
  })

  const portRangeChangedWarning = useMemo(() => {
    if (!isEdit || !usesPortRange || !detailQ.data) return false
    const orig = buildInboundFormFromDetail(detailQ.data)
    if (protocol === 'snell') {
      return (
        values.snell.portRangeStart !== orig.snell.portRangeStart ||
        values.snell.portRangeEnd !== orig.snell.portRangeEnd
      )
    }
    return (
      values.ss2022.portRangeStart !== orig.ss2022.portRangeStart ||
      values.ss2022.portRangeEnd !== orig.ss2022.portRangeEnd
    )
  }, [isEdit, usesPortRange, detailQ.data, protocol, values.snell.portRangeStart, values.snell.portRangeEnd, values.ss2022.portRangeStart, values.ss2022.portRangeEnd])

  const handleProtocolChange = (nextProto: ProtocolId) => {
    const resolved = resolveProtocolLayers(nextProto)
    if (!isEdit && !form.formState.isDirty) {
      form.reset(applyProtocolSwitchValues(form.getValues(), nextProto, resolved))
    } else {
      form.setValue('protocol', nextProto, { shouldDirty: true })
      form.setValue('transport', resolved.transport, { shouldDirty: true })
      form.setValue('security', resolved.security, { shouldDirty: true })
    }
    form.clearErrors()
  }

  const handleTransportChange = (nextTransport: TransportId) => {
    const resolved = resolveProtocolLayers(protocol, nextTransport, security)
    form.setValue('transport', resolved.transport, { shouldDirty: true })
    form.setValue('security', resolved.security, { shouldDirty: true })
    form.clearErrors()
  }

  const handleSecurityChange = (nextSecurity: SecurityId) => {
    form.setValue('security', nextSecurity, { shouldDirty: true })
    form.clearErrors()
  }

  const resolveCurrentProtocolUdp = (vals: InboundFormValues): boolean => {
    switch (vals.protocol) {
      case 'ss2022':
        return vals.ss2022.udp
      case 'shadowsocks':
        return vals.shadowsocks.udp
      case 'socks5':
        return vals.socks5.udp
      case 'vless':
        return vals.vless.udp
      case 'trojan':
        return vals.trojan.udp
      case 'vmess':
        return vals.vmess.udp
      case 'hysteria2':
        return vals.hysteria2.udp
      case 'snell':
        return true
      default:
        return false
    }
  }

  const currentProtocolNetwork = useMemo(
    () =>
      resolveRandomPortNetwork(protocol, {
        udp:
          protocol === 'ss2022'
            ? values.ss2022.udp
            : protocol === 'shadowsocks'
              ? values.shadowsocks.udp
              : protocol === 'socks5'
                ? values.socks5.udp
                : protocol === 'vless'
                  ? values.vless.udp
                  : protocol === 'trojan'
                    ? values.trojan.udp
                    : protocol === 'vmess'
                      ? values.vmess.udp
                      : protocol === 'hysteria2'
                        ? values.hysteria2.udp
                        : protocol === 'snell',
      }),
    [
      protocol,
      values.ss2022.udp,
      values.shadowsocks.udp,
      values.socks5.udp,
      values.vless.udp,
      values.trojan.udp,
      values.vmess.udp,
      values.hysteria2.udp,
    ],
  )

  const checkPortStart = usesPortRange
    ? Number.parseInt(
        (protocol === 'snell' ? values.snell.portRangeStart : values.ss2022.portRangeStart).trim(),
        10,
      )
    : Number.parseInt(port.trim(), 10)
  const checkPortEnd = usesPortRange
    ? Number.parseInt(
        (protocol === 'snell' ? values.snell.portRangeEnd : values.ss2022.portRangeEnd).trim(),
        10,
      )
    : undefined

  const portCheck = useLivePortCheck({
    enabled: open && enabled && nodeId > 0 && (!isEdit || !detailQ.isLoading),
    nodeId,
    network: currentProtocolNetwork,
    listen,
    port: checkPortStart,
    endPort: usesPortRange ? checkPortEnd : undefined,
    excludeInboundId: editId ?? undefined,
  })

  const handleRandomSinglePort = async () => {
    if (!nodeId || nodeId <= 0 || randomPortBusy) return
    const vals = form.getValues()
    const network = resolveRandomPortNetwork(vals.protocol, {
      udp: resolveCurrentProtocolUdp(vals),
    })
    const curPort = Number.parseInt(vals.port.trim(), 10)
    setRandomPortBusy(true)
    try {
      let chosen: number | null = null
      let offlineWarn = ''
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const res = await getRandomNodePort(nodeId, {
          network,
          listen: vals.listen,
          count: 1,
          exclude_inbound_id: editId ?? undefined,
        })
        chosen = res.port
        if (res.checked === 'none' && res.warning) offlineWarn = res.warning
        if (!Number.isFinite(curPort) || res.port !== curPort) break
      }
      if (chosen !== null) {
        form.setValue('port', String(chosen), { shouldDirty: true })
        form.clearErrors('port')
      }
      if (offlineWarn) toast.warning(offlineWarn)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '获取随机可用端口失败')
    } finally {
      setRandomPortBusy(false)
    }
  }

  const handleRandomPortRange = async (req: RandomRangeRequest) => {
    if (!nodeId || nodeId <= 0 || randomPortBusy) return
    const curStartStr = String(form.getValues(req.startField) ?? '')
    const curEndStr = String(form.getValues(req.endField) ?? '')
    const curStart = Number.parseInt(curStartStr.trim(), 10)
    const count = computePortRangeCount(curStartStr, curEndStr, req.defaultCount ?? 101)
    setRandomPortBusy(true)
    try {
      let chosen: { port: number; end_port: number } | null = null
      let offlineWarn = ''
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const res = await getRandomNodePort(nodeId, {
          network: req.network,
          listen: form.getValues('listen'),
          count,
          exclude_inbound_id: editId ?? undefined,
        })
        chosen = { port: res.port, end_port: res.end_port }
        if (res.checked === 'none' && res.warning) offlineWarn = res.warning
        if (!Number.isFinite(curStart) || res.port !== curStart) break
      }
      if (chosen) {
        form.setValue(req.startField, String(chosen.port), { shouldDirty: true })
        form.setValue(req.endField, String(chosen.end_port), { shouldDirty: true })
        form.clearErrors([req.startField, req.endField])
      }
      if (offlineWarn) toast.warning(offlineWarn)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '获取随机可用端口范围失败')
    } finally {
      setRandomPortBusy(false)
    }
  }

  const onSubmit = async (vals: InboundFormValues) => {
    form.clearErrors()
    const mainDirty = !isEdit || form.formState.isDirty
    const extDirty = isEdit && extDraft.isDirty

    let payload: ReturnType<typeof validateAndBuildInboundPayload> = null
    if (mainDirty || !extDirty) {
      payload = validateAndBuildInboundPayload(vals, {
        isEdit,
        hasExistingXhttpSplit: Boolean(detailQ.data?.xhttp_split),
        setError: form.setError,
      })
      if (!payload) return
    }

    if (extDirty && !extDraft.validateAll()) {
      return
    }

    let mainSaved = false
    try {
      if (isEdit) {
        if (mainDirty && payload) {
          const saved = await updateMut.mutateAsync(payload)
          mainSaved = true
          form.reset(vals)
          if (saved.warnings && saved.warnings.length > 0) {
            toast.warning(saved.warnings.join('；'), { duration: 8000 })
          }
        }
        if (extDirty) {
          const extRes = await extDraft.commitPending()
          if (!extRes.ok) {
            toast.error('部分外部入口保存失败，请查看标红项')
            return
          }
        }
        if (mainSaved && extDirty) {
          toast.success('入站与外部入口已保存并下发')
        } else if (extDirty) {
          toast.success('外部入口已保存')
        } else if (mainSaved) {
          toast.success('入站已更新并下发')
        }
      } else if (payload) {
        const saved = await createMut.mutateAsync(payload)
        toast.success(`入站「${getInboundDisplayName(saved)}」已创建并下发`)
        if (saved.warnings && saved.warnings.length > 0) {
          toast.warning(saved.warnings.join('；'), { duration: 8000 })
        }
      }
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError) {
        mapInboundApiError(err, vals, form.setError)
        toast.error(err.message)
      } else {
        toast.error('保存入站失败')
      }
    }
  }

  const submitting = createMut.isPending || updateMut.isPending || extDraft.committing

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={form.formState.isDirty || extDraft.isDirty}
      closeable={!submitting}
      wide
      title={isEdit ? `编辑入站${detailQ.data ? ` · ${getInboundDisplayName(detailQ.data)}` : ''}` : '新建入站'}
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={submitting}>
            取消
          </Button>
          <Button
            variant="default"
            type="submit"
            form="inbound-form"
            disabled={submitting || (isEdit && detailQ.isLoading)}
          >
            {submitting ? '保存中…' : isEdit ? '保存并下发' : '创建并下发'}
          </Button>
        </>
      )}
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
            <Label>所属服务器</Label>
            <Select
              value={String(nodeId)}
              onChange={(v) => form.setValue('nodeId', Number(v), { shouldDirty: true })}
              disabled={isEdit}
              options={nodes.map((n) => ({ value: String(n.id), label: n.name }))}
              placeholder="选择服务器"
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
              onChange={(e) => form.setValue('name', e.target.value, { shouldDirty: true })}
            />
            {errors.name?.message ? (
              <p className="text-[12px] text-destructive">{errors.name.message}</p>
            ) : (
              <span className="text-[11px] text-muted-foreground">
                留空自动生成（含国旗、服务器名与协议）
              </span>
            )}
          </div>

          <div
            className={
              layers.showTransportSelector && layers.showSecuritySelector
                ? 'grid grid-cols-1 gap-3.5 sm:col-span-2 sm:grid-cols-3'
                : 'contents'
            }
          >
            <div
              className={
                !layers.showTransportSelector && !layers.showSecuritySelector && !usesPortRange
                  ? 'flex flex-col gap-1.5 sm:col-span-2'
                  : 'flex flex-col gap-1.5'
              }
            >
              <Label className="flex min-h-5 items-center">协议</Label>
              <Select
                value={protocol}
                onChange={(v) => handleProtocolChange(v as ProtocolId)}
                options={PROTOCOL_LIST.map((p) => ({
                  value: p.id,
                  label: p.label,
                  dot: p.color,
                }))}
                className="w-full"
              />
              {errors.protocol?.message && (
                <p className="text-[12px] text-destructive">{errors.protocol.message}</p>
              )}
            </div>

            {layers.showTransportSelector && (
              <div className="flex flex-col gap-1.5">
                <Label className="flex min-h-5 items-center">传输层</Label>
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
                <Label className="flex min-h-5 items-center">安全层</Label>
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
          </div>

          <div
            className={
              usesPortRange && (layers.showTransportSelector || layers.showSecuritySelector)
                ? 'flex flex-col gap-1.5 sm:col-span-2'
                : 'flex flex-col gap-1.5'
            }
          >
            <Label htmlFor="ib-listen" className="flex min-h-5 items-center">
              监听地址
            </Label>
            <Input
              id="ib-listen"
              className="tabular-mono"
              value={listen}
              onChange={(e) => form.setValue('listen', e.target.value, { shouldDirty: true })}
              placeholder="::"
            />
            <span className="text-[12px] text-muted-foreground">留空或 :: 表示监听全部地址</span>
          </div>

          {!usesPortRange && (
            <div className="flex flex-col gap-1.5">
              <div className="flex min-h-5 items-center justify-between gap-2">
                <Label htmlFor="ib-port">端口</Label>
                <PortCheckStatusHint state={portCheck} />
              </div>
              <div className="flex items-center gap-1.5">
                <Input
                  id="ib-port"
                  type="number"
                  className="tabular-mono min-w-0 flex-1"
                  value={port}
                  onChange={(e) => form.setValue('port', e.target.value, { shouldDirty: true })}
                  onBlur={portCheck.triggerNow}
                  min={1}
                  max={65535}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={randomPortBusy || !nodeId || nodeId <= 0}
                  title={!nodeId || nodeId <= 0 ? '请先选择所属服务器' : '随机生成可用端口'}
                  aria-label="随机生成可用端口"
                  onClick={() => void handleRandomSinglePort()}
                >
                  <Dices className="size-3.5" />
                  随机
                </Button>
              </div>
              {errors.port?.message ? (
                <p className="text-[12px] text-destructive">{errors.port.message}</p>
              ) : (
                <PortCheckMessage state={portCheck}>
                  {isEdit ? '修改端口后客户端需要更新订阅' : '范围 1–65535'}
                </PortCheckMessage>
              )}
            </div>
          )}

          {ActiveTransportSection && (
            <ActiveTransportSection
              form={form}
              isEdit={isEdit}
              nodeId={nodeId}
              randomPortBusy={randomPortBusy}
              onRequestRandomRange={(req) => void handleRandomPortRange(req)}
            />
          )}
          {ActiveProtocolSection && (
            <ActiveProtocolSection
              form={form}
              isEdit={isEdit}
              nodeId={nodeId}
              randomPortBusy={randomPortBusy}
              onRequestRandomRange={(req) => void handleRandomPortRange(req)}
              portCheck={portCheck}
            />
          )}

          {protocol === 'socks5' && (
            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <Label>用户账号</Label>
              <InboundSocksAccountsSection inboundId={isEdit ? editId : null} compact />
            </div>
          )}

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

          {isEdit && (editId ?? 0) > 0 && (
            <ExtEntriesInlineSection
              drafts={extDraft.drafts}
              initialized={extDraft.initialized}
              activeCount={extDraft.activeCount}
              loading={extEntriesQ.isLoading}
              loadError={extEntriesQ.error}
              onRetry={() => void extEntriesQ.refetch()}
              target={extTarget}
              userPorts={extUserPorts}
              portRangeChangedWarning={portRangeChangedWarning}
              onAdd={extDraft.addDraft}
              onUpdate={extDraft.updateDraft}
              onToggleExpand={extDraft.toggleExpand}
              onMarkDeleted={extDraft.markDeleted}
              onUndoDelete={extDraft.undoDelete}
            />
          )}

          <details
            open={Boolean(errors.tag?.message || errors.publicPort?.message || values.publicPort.trim())}
            className="rounded-[8px] border border-border bg-muted px-3 py-2.5 sm:col-span-2"
          >
            <summary className="flex cursor-pointer list-none items-center justify-between text-[13px] font-semibold text-foreground-secondary">
              <span>高级选项（对外端口、内部标识）</span>
              <span className="tabular-mono text-[12px] font-normal text-muted-foreground">
                {values.publicPort.trim() ? `对外 :${values.publicPort.trim()} · ` : ''}
                {tag || '自动生成'} ▾
              </span>
            </summary>
            <div className="mt-2.5 flex flex-col gap-3 border-t border-border pt-2.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ib-public-port">对外端口（端口映射，可选）</Label>
                <Input
                  id="ib-public-port"
                  type="number"
                  min={0}
                  max={65535}
                  className="tabular-mono"
                  placeholder="留空或填 0 表示与监听端口相同"
                  value={values.publicPort}
                  onChange={(e) => form.setValue('publicPort', e.target.value, { shouldDirty: true })}
                />
                {errors.publicPort?.message ? (
                  <p className="text-[12px] text-destructive">{errors.publicPort.message}</p>
                ) : (
                  <span className="text-[11px] text-muted-foreground">
                    用于 IPLC / NAT 端口映射：订阅和未配置中转地址的上游服务器连此端口，Agent 仍监听上面的真实端口。
                  </span>
                )}
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ib-tag">内部标识{isEdit ? '' : '（可选）'}</Label>
              <div className="flex items-center gap-1.5">
                <Input
                  id="ib-tag"
                  className="tabular-mono min-w-0 flex-1"
                  placeholder="留空自动生成，如 vpsjp-reality-443"
                  value={tag}
                  onChange={(e) => {
                    tagTouchedRef.current = true
                    form.setValue('tag', e.target.value, { shouldDirty: true })
                  }}
                />
                {!isEdit && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    title="按当前服务器、协议与端口重新生成标识"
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
                  创建时生成，用于关联统计与日志，不随端口变化（仅限小写字母、数字和短横线，1–32 位）
                </span>
              )}
              </div>
            </div>
          </details>

          <div className="flex flex-col gap-2.5 sm:col-span-2">
            <SwitchRow
              title="开启访问日志"
              description="默认开启；在服务器本地记录连接目标域名与 IP（含 Snell 入站），可在用户详情「访问记录」中按域名查询与导出"
              checked={accessLog}
              onChange={(v) => form.setValue('accessLog', v, { shouldDirty: true })}
            />
            {isEdit && (
              <SwitchRow
                title="启用该入站"
                description="关闭后将从服务器配置中停用该入站监听"
                checked={enabled}
                onChange={(v) => form.setValue('enabled', v, { shouldDirty: true })}
              />
            )}
          </div>
        </form>
      )}
    </Dialog>
  )
}
