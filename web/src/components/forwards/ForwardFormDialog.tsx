import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useAllInbounds, useInbound } from '@/api/inbounds'
import { useForwardExtEntries } from '@/api/extEntries'
import { useCreateForward, useForwards, useUpdateForward } from '@/api/forwards'
import { ApiError } from '@/api/http'
import type { Forward, ForwardNetwork } from '@/api/types'
import { formatInboundListen, getInboundDisplayName } from '@/lib/protocols'
import { reconcileForwardIPsOnNodeChange } from '@/lib/forwardIp'
import {
  formatRelayApiError,
  formatUpstreamForwardOptionLabel,
  getForwardHopCount,
  getForwardPortSpan,
  getInboundPortRange,
  normalizeRelayNetwork,
} from '@/lib/relays'
import { Dialog } from '@/components/ui/dialog'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { ForwardGenericFormFields, type TargetDraft } from './ForwardGenericFormFields'
import { ForwardRelayFormFields } from './ForwardRelayFormFields'
import { ExtEntriesInlineSection } from '@/components/extEntries/ExtEntriesInlineSection'
import {
  useExtEntriesDraft,
  type ExtEntryTargetContext,
  type UserPortOption,
} from '@/components/extEntries/useExtEntriesDraft'

interface ForwardFormDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  existing?: Forward | null
  defaultNodeId?: number
  onCreated?: () => void
}

function validateHostPort(raw: string): boolean {
  const s = raw.trim()
  const idx = s.lastIndexOf(':')
  if (idx <= 0) return false
  const host = s.slice(0, idx).trim()
  const port = Number(s.slice(idx + 1))
  return Boolean(host) && Number.isInteger(port) && port >= 1 && port <= 65535
}

export function ForwardFormDialog({
  open,
  onOpenChange,
  existing,
  defaultNodeId,
  onCreated,
}: ForwardFormDialogProps) {
  const nodesQ = useNodes()
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const nodeMap = useMemo(() => {
    const m = new Map<number, (typeof nodes)[number]>()
    for (const n of nodes) m.set(n.id, n)
    return m
  }, [nodes])
  const createMut = useCreateForward()
  const updateMut = useUpdateForward(existing?.id ?? 0)

  const isEdit = Boolean(existing)
  const isRelay = Boolean(existing)
  const canHaveExtEntries = Boolean(
    isEdit && existing && (existing.relay_inbound_id || existing.relay_forward_id || existing.relay_inbound),
  )

  const allInboundsQ = useAllInbounds(undefined, { enabled: open && isRelay })
  const relayForwardsQ = useForwards(
    undefined,
    { enabled: open && isRelay, refetchInterval: false },
  )
  const allInbounds = useMemo(() => allInboundsQ.data?.inbounds ?? [], [allInboundsQ.data?.inbounds])
  const allRelayForwards = useMemo(
    () => relayForwardsQ.data?.forwards ?? [],
    [relayForwardsQ.data?.forwards],
  )

  const [nodeId, setNodeId] = useState<string>('')
  const [relayTargetType, setRelayTargetType] = useState<'inbound' | 'forward'>('inbound')
  const [relayTargetInboundId, setRelayTargetInboundId] = useState<number>(0)
  const [relayTargetForwardId, setRelayTargetForwardId] = useState<number>(0)
  const [relayTargetHost, setRelayTargetHost] = useState<string>('')
  const [name, setName] = useState('')
  const [listen, setListen] = useState('::')
  const [sendThrough, setSendThrough] = useState('')
  const [port, setPort] = useState('18443')
  const [publicPort, setPublicPort] = useState('')
  const [network, setNetwork] = useState<ForwardNetwork>('tcp+udp')
  const [targets, setTargets] = useState<TargetDraft[]>([{ id: 't-0', addr: '', weight: '1' }])
  const [healthCheck, setHealthCheck] = useState(false)
  const [connLog, setConnLog] = useState(false)
  const [enabled, setEnabled] = useState(true)
  const [udpIdleSec, setUdpIdleSec] = useState('')
  const [remark, setRemark] = useState('')
  const [errors, setErrors] = useState<Record<string, string>>({})

  const { dirty: isDirty, rebaseline, rebaselineIfClean } = useModalDirty(open, {
    nodeId,
    relayTargetType,
    relayTargetInboundId,
    relayTargetForwardId,
    relayTargetHost,
    name,
    listen,
    sendThrough,
    port,
    publicPort,
    network,
    targets: targets.map((t) => ({ addr: t.addr, weight: t.weight })),
    healthCheck,
    connLog,
    enabled,
    udpIdleSec,
    remark,
  })

  useEffect(() => {
    if (!open) return
    setErrors({})
    if (existing) {
      setNodeId(String(existing.node_id))
      if (existing.relay_forward_id) {
        setRelayTargetType('forward')
        setRelayTargetForwardId(existing.relay_forward_id)
        setRelayTargetHost(existing.relay_target_host || '')
        setRelayTargetInboundId(0)
      } else {
        setRelayTargetType('inbound')
        setRelayTargetInboundId(existing.relay_inbound_id ?? existing.relay_inbound?.id ?? 0)
        setRelayTargetForwardId(0)
        setRelayTargetHost('')
      }
      setName(existing.name)
      setListen(existing.listen || '::')
      setSendThrough(existing.send_through || '')
      setPort(String(existing.port))
      setPublicPort(existing.public_port && existing.public_port > 0 ? String(existing.public_port) : '')
      setNetwork(
        existing.relay_inbound?.protocol === 'hysteria2'
          ? 'udp'
          : normalizeRelayNetwork(existing.network),
      )
      setTargets(
        existing.targets.length > 0
          ? existing.targets.map((t, i) => ({
              id: `t-${i}-${t.addr}`,
              addr: t.addr,
              weight: String(t.weight ?? 1),
            }))
          : [{ id: 't-0', addr: '', weight: '1' }],
      )
      setHealthCheck(existing.health_check)
      setConnLog(existing.conn_log)
      setEnabled(existing.enabled)
      setUdpIdleSec(existing.udp_idle_sec > 0 ? String(existing.udp_idle_sec) : '')
      setRemark(existing.remark || '')
    } else {
      const initialNode = defaultNodeId ?? nodes[0]?.id ?? 0
      setNodeId(initialNode ? String(initialNode) : '')
      setRelayTargetHost('')
      setName('')
      setListen('::')
      setSendThrough('')
      setPort('18443')
      setPublicPort('')
      setNetwork('tcp+udp')
      setTargets([{ id: `t-${Date.now()}`, addr: '', weight: '1' }])
      setHealthCheck(false)
      setConnLog(false)
      setEnabled(true)
      setUdpIdleSec('')
      setRemark('')
    }
    rebaseline()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, existing?.id, defaultNodeId, rebaseline])

  useEffect(() => {
    if (open && !isEdit && !nodeId && nodes.length > 0) {
      setNodeId(String(defaultNodeId ?? nodes[0].id))
      rebaselineIfClean()
    }
  }, [open, isEdit, nodeId, nodes, defaultNodeId, rebaselineIfClean])

  const nodeOptions = useMemo(
    () =>
      nodes.map((n) => ({
        value: String(n.id),
        label: n.online ? n.name : `${n.name}（离线）`,
      })),
    [nodes],
  )

  const isSubmitting = createMut.isPending || updateMut.isPending

  const relayInboundOptions = useMemo(() => {
    if (!isRelay || !existing) return []
    return allInbounds
      .filter((ib) => ib.node_id !== existing.node_id)
      .map((ib) => {
        const ndName = ib.node_name || nodeMap.get(ib.node_id)?.name || `#${ib.node_id}`
        const l = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
        return {
          inbound: ib,
          value: String(ib.id),
          label: `${getInboundDisplayName(ib)} · ${ndName} ${l.primary}`,
        }
      })
  }, [isRelay, existing, allInbounds, nodeMap])

  const relayUpstreamForwardOptions = useMemo(() => {
    if (!isRelay || !existing) return []
    return allRelayForwards
      .filter((f) => f.id !== existing.id)
      .map((f) => {
        const sameNode = f.node_id === existing.node_id
        const createsCycle = (f.chain?.hops ?? []).some((h) => h.forward_id === existing.id)
        const tooLong = getForwardHopCount(f) >= 5
        return {
          forward: f,
          value: String(f.id),
          label: formatUpstreamForwardOptionLabel(f),
          disabled: sameNode || createsCycle || tooLong,
          badge: sameNode
            ? '同服务器不可选'
            : createsCycle
              ? '会形成环路'
              : tooLong
                ? '已达 5 跳上限'
                : undefined,
        }
      })
  }, [isRelay, existing, allRelayForwards])

  const selectedRelayInbound = useMemo(
    () =>
      relayTargetType === 'inbound'
        ? (relayInboundOptions.find((o) => o.inbound.id === relayTargetInboundId)?.inbound ?? null)
        : null,
    [relayTargetType, relayInboundOptions, relayTargetInboundId],
  )
  const selectedRelayUpstream = useMemo(
    () =>
      relayTargetType === 'forward'
        ? (relayUpstreamForwardOptions.find(
            (o) => !o.disabled && o.forward.id === relayTargetForwardId,
          )?.forward ?? null)
        : null,
    [relayTargetType, relayUpstreamForwardOptions, relayTargetForwardId],
  )

  const isHysteria2Relay = Boolean(
    isRelay &&
      (selectedRelayInbound?.protocol === 'hysteria2' ||
        selectedRelayUpstream?.relay_inbound?.protocol === 'hysteria2' ||
        (!selectedRelayInbound && !selectedRelayUpstream && existing?.relay_inbound?.protocol === 'hysteria2')),
  )
  const upstreamNetworkForEdit = selectedRelayUpstream
    ? normalizeRelayNetwork(selectedRelayUpstream.network)
    : null

  const relayRangeSpan = useMemo(() => {
    if (!isRelay) return 0
    if (selectedRelayInbound) {
      return getInboundPortRange(selectedRelayInbound)?.span ?? 0
    }
    if (selectedRelayUpstream) {
      return getForwardPortSpan(selectedRelayUpstream)
    }
    return getForwardPortSpan(existing)
  }, [isRelay, selectedRelayInbound, selectedRelayUpstream, existing])

  const landingInboundId =
    selectedRelayInbound?.id ??
    selectedRelayUpstream?.relay_inbound?.id ??
    selectedRelayUpstream?.chain?.inbound?.id ??
    existing?.relay_inbound_id ??
    existing?.relay_inbound?.id ??
    existing?.chain?.inbound?.id ??
    0

  const landingInboundQ = useInbound(
    open && canHaveExtEntries && relayRangeSpan > 1 && landingInboundId > 0 ? landingInboundId : 0,
  )
  const usersQ = useUsers()
  const extEntriesQ = useForwardExtEntries(existing?.id ?? 0, {
    enabled: open && canHaveExtEntries && (existing?.id ?? 0) > 0,
  })

  const extUserPorts = useMemo<UserPortOption[]>(() => {
    const raw = landingInboundQ.data?.user_ports
    if (!raw?.length) return []
    const uMap = new Map((usersQ.data?.users ?? []).map((u) => [u.id, u.name]))
    return raw.map((item) => ({
      userId: item.user_id,
      userName: item.user_name || uMap.get(item.user_id) || `用户 #${item.user_id}`,
      port: item.port,
    }))
  }, [landingInboundQ.data?.user_ports, usersQ.data?.users])

  const extTarget = useMemo<ExtEntryTargetContext>(() => {
    const fwdNode = existing ? nodeMap.get(existing.node_id) : undefined
    const parsedListenPort = Number.parseInt(port.trim(), 10) || existing?.port || 0
    const parsedPubPort = Number.parseInt(publicPort.trim(), 10) || existing?.public_port || 0
    const selectedRange = selectedRelayInbound ? getInboundPortRange(selectedRelayInbound) : null
    const landingRange = landingInboundQ.data ? getInboundPortRange(landingInboundQ.data) : null
    const landingPortStart =
      selectedRange?.start ||
      landingRange?.start ||
      selectedRelayInbound?.port ||
      landingInboundQ.data?.port ||
      existing?.relay_inbound?.port ||
      existing?.chain?.inbound?.port ||
      0
    const landingPortEnd =
      selectedRange?.end ??
      landingRange?.end ??
      existing?.relay_inbound?.port_end ??
      existing?.chain?.inbound?.port_end
    return {
      kind: 'forward',
      id: existing?.id ?? 0,
      targetNodeName: existing?.node_name || fwdNode?.name || '',
      targetNodeAddress: fwdNode?.address ?? '',
      targetNodeRelayAddress: fwdNode?.relay_address ?? '',
      targetNodeReportedIPv4: fwdNode?.reported_ipv4 ?? '',
      targetNodeReportedIPv6: fwdNode?.reported_ipv6 ?? '',
      targetListenPort: parsedListenPort,
      targetPublicPort: parsedPubPort,
      targetNetwork: network,
      portSpan: Math.max(1, relayRangeSpan),
      landingNodeName:
        selectedRelayInbound?.node_name ??
        landingInboundQ.data?.node_name ??
        existing?.relay_inbound?.node_name ??
        existing?.chain?.inbound?.node_name ??
        '',
      landingInboundPort: landingPortStart > 0 ? landingPortStart : undefined,
      landingInboundPortEnd: landingPortEnd,
      chain: existing?.chain?.hops ?? [],
    }
  }, [existing, nodeMap, port, publicPort, network, relayRangeSpan, selectedRelayInbound, landingInboundQ.data])

  const extDraft = useExtEntriesDraft({
    open,
    enabled: canHaveExtEntries && (existing?.id ?? 0) > 0,
    entries: extEntriesQ.data ?? [],
    entriesLoaded: extEntriesQ.isSuccess,
    target: extTarget,
    userPorts: extUserPorts,
  })

  useEffect(() => {
    if (!open || !isRelay) return
    if (isHysteria2Relay || upstreamNetworkForEdit === 'udp') {
      if (network !== 'udp') setNetwork('udp')
    } else if (upstreamNetworkForEdit === 'tcp') {
      if (network !== 'tcp') setNetwork('tcp')
    } else if (network === 'udp') {
      setNetwork('tcp')
    }
  }, [open, isRelay, isHysteria2Relay, upstreamNetworkForEdit, network])

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const mainDirty = !isEdit || isDirty
    const extDirty = canHaveExtEntries && extDraft.isDirty

    const nextErrs: Record<string, string> = {}
    const portNum = Number(port)
    const pubRaw = publicPort.trim()
    const publicPortNum = pubRaw === '' ? 0 : Number(pubRaw)

    if (mainDirty || !extDirty) {
      if (!isEdit && !Number(nodeId)) {
        nextErrs.node_id = '请选择所属服务器'
      }
      if (!name.trim()) {
        nextErrs.name = '请输入规则名称'
      } else if (Array.from(name.trim()).length > 100) {
        nextErrs.name = '名称不能超过 100 个字符'
      }
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        nextErrs.port = '端口须为 1–65535 的整数'
      } else if (relayRangeSpan > 0 && portNum + relayRangeSpan - 1 > 65535) {
        const maxStart = 65535 - relayRangeSpan + 1
        nextErrs.port = `起始端口加上跨度 ${relayRangeSpan} 超出 65535（最大起点 ${maxStart}）`
      }

      if (!Number.isInteger(publicPortNum) || publicPortNum < 0 || publicPortNum > 65535) {
        nextErrs.public_port = '对外端口须为 0（同监听端口）或 1–65535 的整数'
      } else if (publicPortNum > 0 && relayRangeSpan > 1 && publicPortNum + relayRangeSpan - 1 > 65535) {
        const maxStart = 65535 - relayRangeSpan + 1
        nextErrs.public_port = `对外起始端口加上跨度 ${relayRangeSpan} 超出 65535（最大起点 ${maxStart}）`
      }

      if (!isRelay) {
        const cleaned = targets.map((t) => ({
          addr: t.addr.trim(),
          weight: Number(t.weight || 1),
        }))
        if (cleaned.length === 0 || cleaned.some((t) => !validateHostPort(t.addr))) {
          nextErrs.targets = '存在无效目标地址：每项须为合法 host:port（端口 1–65535）'
        } else if (cleaned.some((t) => !Number.isInteger(t.weight) || t.weight < 0 || t.weight > 100)) {
          nextErrs.targets = '目标权重须为 0–100 的整数'
        }

        const idleRaw = udpIdleSec.trim()
        const idle = idleRaw === '' ? 0 : Number(idleRaw)
        if (!Number.isInteger(idle) || (idle !== 0 && (idle < 10 || idle > 3600))) {
          nextErrs.udp_idle_sec = '留空表示默认 60 秒；自定义范围 10–3600 的整数'
        }
      }
    }

    if (Object.keys(nextErrs).length > 0) {
      setErrors(nextErrs)
      return
    }
    setErrors({})

    if (extDirty && !extDraft.validateAll()) {
      return
    }

    try {
      if (isEdit && existing) {
        let mainSaved = false
        if (mainDirty) {
          if (isRelay) {
            const effNet =
              isHysteria2Relay || upstreamNetworkForEdit === 'udp'
                ? 'udp'
                : upstreamNetworkForEdit === 'tcp'
                  ? 'tcp'
                  : normalizeRelayNetwork(network)
            if (relayTargetType === 'forward' && relayTargetForwardId <= 0) {
              toast.error('请选择上游转发规则')
              return
            }
            if (relayTargetType === 'inbound' && relayTargetInboundId <= 0) {
              toast.error('请选择目标落地入站')
              return
            }
            const targetChanged =
              relayTargetType === 'forward'
                ? relayTargetForwardId > 0 && relayTargetForwardId !== (existing.relay_forward_id ?? 0)
                : relayTargetInboundId > 0 && relayTargetInboundId !== (existing.relay_inbound_id ?? 0)
            const saved = await updateMut.mutateAsync({
              name: name.trim(),
              listen: listen.trim() || '::',
              send_through: sendThrough.trim(),
              port: portNum,
              public_port: publicPortNum,
              network: effNet,
              ...(targetChanged
                ? relayTargetType === 'forward'
                  ? { relay_forward_id: relayTargetForwardId, relay_inbound_id: null }
                  : { relay_inbound_id: relayTargetInboundId, relay_forward_id: null }
                : {}),
              ...(relayTargetType === 'forward'
                ? { relay_target_host: relayTargetHost.trim() }
                : { relay_target_host: '' }),
              enabled,
              health_check: healthCheck,
              conn_log: connLog,
              remark: remark.trim(),
            })
            mainSaved = true
            rebaseline()
            if (saved.warnings.length > 0) {
              toast.warning(saved.warnings.join('；'))
            }
          } else {
            const cleaned = targets.map((t) => ({
              addr: t.addr.trim(),
              weight: Number(t.weight || 1),
            }))
            const saved = await updateMut.mutateAsync({
              name: name.trim(),
              listen: listen.trim() || '::',
              send_through: sendThrough.trim(),
              port: portNum,
              public_port: publicPortNum,
              network,
              targets: cleaned,
              health_check: healthCheck,
              conn_log: connLog,
              udp_idle_sec: udpIdleSec.trim() === '' ? 0 : Number(udpIdleSec.trim()),
              remark: remark.trim(),
            })
            mainSaved = true
            rebaseline()
            if (saved.warnings.length > 0) {
              toast.warning(saved.warnings.join('；'))
            }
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
          toast.success('转发与外部入口已保存并下发')
        } else if (extDirty) {
          toast.success('外部入口已保存')
        } else if (mainSaved) {
          toast.success(isRelay ? '转发已更新并下发' : '转发规则已更新（原地热更新不断连）')
        }
      } else {
        const cleaned = targets.map((t) => ({
          addr: t.addr.trim(),
          weight: Number(t.weight || 1),
        }))
        const saved = await createMut.mutateAsync({
          node_id: Number(nodeId),
          name: name.trim(),
          listen: listen.trim() || '::',
          send_through: sendThrough.trim(),
          port: portNum,
          public_port: publicPortNum,
          network,
          targets: cleaned,
          health_check: healthCheck,
          conn_log: connLog,
          udp_idle_sec: udpIdleSec.trim() === '' ? 0 : Number(udpIdleSec.trim()),
          enabled: true,
          remark: remark.trim(),
        })
        toast.success('通用转发规则已创建并下发')
        if (saved.warnings.length > 0) {
          toast.warning(saved.warnings.join('；'))
        }
        onCreated?.()
      }
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'port_conflict') {
          setErrors({ port: err.message })
        } else if (err.code === 'relay_locked') {
          setErrors({ form: '转发的目标与负载均衡由入站锁定，无法手动修改' })
        } else if (err.code === 'forward_chain_too_long' || err.code === 'forward_chain_cycle') {
          setErrors({ form: formatRelayApiError(err, err.message) })
        } else if (err.message.toLowerCase().includes('target')) {
          setErrors({ targets: err.message })
        } else {
          setErrors({ form: err.message })
        }
      } else {
        toast.error('保存转发规则失败')
      }
    }
  }

  const selectedNode = useMemo(
    () => nodeMap.get(Number(nodeId)) ?? null,
    [nodeMap, nodeId],
  )

  const handleNodeIdChange = (nextId: string) => {
    setNodeId(nextId)
    const nextNode = nodeMap.get(Number(nextId)) ?? null
    const reconciled = reconcileForwardIPsOnNodeChange(listen, sendThrough, nextNode)
    setListen(reconciled.listen)
    setSendThrough(reconciled.sendThrough)
  }

  const title = isEdit
    ? isRelay
      ? `编辑转发 · ${existing?.name}`
      : `编辑通用转发 · ${existing?.name}`
    : '新建通用转发'

  const submittingAny = isSubmitting || extDraft.committing

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty || extDraft.isDirty}
      closeable={!submittingAny}
      title={title}
      wide
      footer={({ requestClose }) => (
        <>
          <Button type="button" variant="outline" onClick={requestClose} disabled={submittingAny}>
            取消
          </Button>
          <Button variant="default" type="submit" form="forward-form" disabled={submittingAny}>
            {submittingAny ? '提交中…' : isEdit ? '保存并下发' : '创建并下发'}
          </Button>
        </>
      )}
    >
      <form id="forward-form" onSubmit={handleSubmit} className="grid grid-cols-1 gap-4 sm:grid-cols-2" noValidate>
        {errors.form && (
          <div className="sm:col-span-2 rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
            {errors.form}
          </div>
        )}

        {isRelay ? (
          <ForwardRelayFormFields
            existing={existing}
            selectedNode={selectedNode}
            relayTargetType={relayTargetType}
            onRelayTargetTypeChange={(v) => {
              setRelayTargetType(v)
              if (v !== 'forward') setRelayTargetHost('')
            }}
            relayTargetInboundId={relayTargetInboundId}
            onRelayTargetInboundIdChange={setRelayTargetInboundId}
            relayInboundOptions={relayInboundOptions.map((o) => ({ value: o.value, label: o.label }))}
            relayTargetForwardId={relayTargetForwardId}
            onRelayTargetForwardIdChange={(id) => {
              setRelayTargetForwardId(id)
              setRelayTargetHost('')
            }}
            relayUpstreamForwardOptions={relayUpstreamForwardOptions.map((o) => ({
              value: o.value,
              label: o.label,
              disabled: o.disabled,
              badge: o.badge,
            }))}
            relayTargetHost={relayTargetHost}
            onRelayTargetHostChange={setRelayTargetHost}
            upstreamNode={
              selectedRelayUpstream ? (nodeMap.get(selectedRelayUpstream.node_id) ?? null) : null
            }
            name={name}
            onNameChange={setName}
            listen={listen}
            onListenChange={setListen}
            sendThrough={sendThrough}
            onSendThroughChange={setSendThrough}
            port={port}
            onPortChange={setPort}
            publicPort={publicPort}
            onPublicPortChange={setPublicPort}
            relayRangeSpan={relayRangeSpan}
            network={network}
            onNetworkChange={setNetwork}
            isHysteria2Relay={isHysteria2Relay}
            upstreamNetworkForEdit={upstreamNetworkForEdit}
            enabled={enabled}
            onEnabledChange={setEnabled}
            healthCheck={healthCheck}
            onHealthCheckChange={setHealthCheck}
            connLog={connLog}
            onConnLogChange={setConnLog}
            remark={remark}
            onRemarkChange={setRemark}
            errors={errors}
            slotBeforeAdvanced={
              canHaveExtEntries ? (
                <ExtEntriesInlineSection
                  drafts={extDraft.drafts}
                  initialized={extDraft.initialized}
                  activeCount={extDraft.activeCount}
                  loading={extEntriesQ.isLoading}
                  loadError={extEntriesQ.error}
                  onRetry={() => void extEntriesQ.refetch()}
                  target={extTarget}
                  userPorts={extUserPorts}
                  onAdd={extDraft.addDraft}
                  onUpdate={extDraft.updateDraft}
                  onToggleExpand={extDraft.toggleExpand}
                  onMarkDeleted={extDraft.markDeleted}
                  onUndoDelete={extDraft.undoDelete}
                />
              ) : undefined
            }
          />
        ) : (
          <ForwardGenericFormFields
            isEdit={isEdit}
            nodeId={nodeId}
            onNodeIdChange={handleNodeIdChange}
            nodeOptions={nodeOptions}
            selectedNode={selectedNode}
            name={name}
            onNameChange={setName}
            listen={listen}
            onListenChange={setListen}
            sendThrough={sendThrough}
            onSendThroughChange={setSendThrough}
            port={port}
            onPortChange={setPort}
            publicPort={publicPort}
            onPublicPortChange={setPublicPort}
            network={network}
            onNetworkChange={setNetwork}
            targets={targets}
            setTargets={setTargets}
            healthCheck={healthCheck}
            onHealthCheckChange={setHealthCheck}
            connLog={connLog}
            onConnLogChange={setConnLog}
            udpIdleSec={udpIdleSec}
            onUdpIdleSecChange={setUdpIdleSec}
            remark={remark}
            onRemarkChange={setRemark}
            errors={errors}
          />
        )}
      </form>
    </Dialog>
  )
}
