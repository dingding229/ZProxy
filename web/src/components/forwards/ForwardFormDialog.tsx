import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { AlertTriangle, ArrowDown, ArrowUp, GripVertical, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useAllInbounds } from '@/api/inbounds'
import { useCreateForward, useForwards, useUpdateForward } from '@/api/forwards'
import { ApiError } from '@/api/http'
import type { Forward, ForwardBalance, ForwardNetwork } from '@/api/types'
import { formatInboundListen, getInboundDisplayName } from '@/lib/protocols'
import {
  formatForwardNetwork,
  formatForwardTargetChain,
  formatRelayApiError,
  formatUpstreamForwardOptionLabel,
  getForwardHopCount,
  getForwardPortSpan,
  getInboundPortRange,
  normalizeRelayNetwork,
} from '@/lib/relays'
import { Dialog } from '@/components/ui/dialog'
import { RelayNetworkPicker } from '@/components/forwards/AddRelayDialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { cn } from '@/lib/utils'

interface TargetDraft {
  id: string
  addr: string
  weight: string
}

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

function ToggleRow({
  title,
  description,
  checked,
  disabled,
  onChange,
  disabledTitle,
}: {
  title: string
  description: string
  checked: boolean
  disabled?: boolean
  onChange: (next: boolean) => void
  disabledTitle?: string
}) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-[8px] border border-border bg-muted px-3 py-2.5">
      <div className="min-w-0">
        <div className="text-[13px] font-semibold text-foreground">{title}</div>
        <div className="text-[12px] text-muted-foreground">{description}</div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        title={disabled ? disabledTitle : undefined}
        onClick={() => {
          if (!disabled) onChange(!checked)
        }}
        className={cn(
          'relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-55',
          checked ? 'bg-primary' : 'bg-border-strong',
        )}
      >
        <span
          className={cn(
            'inline-block size-4 rounded-full bg-white shadow transition-transform',
            checked ? 'translate-x-[19px]' : 'translate-x-[3px]',
          )}
        />
      </button>
    </div>
  )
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
  const isRelay = existing?.kind === 'relay'

  const allInboundsQ = useAllInbounds(undefined, { enabled: open && isRelay })
  const relayForwardsQ = useForwards(
    { kind: 'relay' },
    { enabled: open && isRelay, refetchInterval: false },
  )
  const allInbounds = useMemo(() => allInboundsQ.data?.inbounds ?? [], [allInboundsQ.data?.inbounds])
  const allRelayForwards = useMemo(
    () => (relayForwardsQ.data?.forwards ?? []).filter((f) => f.kind === 'relay'),
    [relayForwardsQ.data?.forwards],
  )

  const [nodeId, setNodeId] = useState<string>('')
  const [relayTargetType, setRelayTargetType] = useState<'inbound' | 'forward'>('inbound')
  const [relayTargetInboundId, setRelayTargetInboundId] = useState<number>(0)
  const [relayTargetForwardId, setRelayTargetForwardId] = useState<number>(0)
  const [name, setName] = useState('')
  const [listen, setListen] = useState('::')
  const [port, setPort] = useState('18443')
  const [network, setNetwork] = useState<ForwardNetwork>('tcp+udp')
  const [balance, setBalance] = useState<ForwardBalance>('roundrobin')
  const [targets, setTargets] = useState<TargetDraft[]>([{ id: 't-0', addr: '', weight: '1' }])
  const [healthCheck, setHealthCheck] = useState(false)
  const [connLog, setConnLog] = useState(false)
  const [enabled, setEnabled] = useState(true)
  const [udpIdleSec, setUdpIdleSec] = useState('')
  const [remark, setRemark] = useState('')
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [dragIdx, setDragIdx] = useState<number | null>(null)
  const [overIdx, setOverIdx] = useState<number | null>(null)

  useEffect(() => {
    if (!open) return
    setErrors({})
    if (existing) {
      setNodeId(String(existing.node_id))
      if (existing.kind === 'relay') {
        if (existing.relay_forward_id) {
          setRelayTargetType('forward')
          setRelayTargetForwardId(existing.relay_forward_id)
          setRelayTargetInboundId(0)
        } else {
          setRelayTargetType('inbound')
          setRelayTargetInboundId(existing.relay_inbound_id ?? existing.relay_inbound?.id ?? 0)
          setRelayTargetForwardId(0)
        }
      }
      setName(existing.name)
      setListen(existing.listen || '::')
      setPort(String(existing.port))
      setNetwork(
        existing.kind === 'relay'
          ? existing.relay_inbound?.protocol === 'hysteria2'
            ? 'udp'
            : normalizeRelayNetwork(existing.network)
          : existing.network,
      )
      setBalance(existing.balance)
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
      setName('')
      setListen('::')
      setPort('18443')
      setNetwork('tcp+udp')
      setBalance('roundrobin')
      setTargets([{ id: `t-${Date.now()}`, addr: '', weight: '1' }])
      setHealthCheck(false)
      setConnLog(false)
      setEnabled(true)
      setUdpIdleSec('')
      setRemark('')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, existing?.id, defaultNodeId])

  useEffect(() => {
    if (open && !isEdit && !nodeId && nodes.length > 0) {
      setNodeId(String(defaultNodeId ?? nodes[0].id))
    }
  }, [open, isEdit, nodeId, nodes, defaultNodeId])

  const nodeOptions = useMemo(
    () =>
      nodes.map((n) => ({
        value: String(n.id),
        label: n.online ? n.name : `${n.name}（离线）`,
      })),
    [nodes],
  )

  const balanceOptions = useMemo(
    () => [
      { value: 'roundrobin', label: '轮询（加权平滑 roundrobin）' },
      { value: 'iphash', label: '按来源 IP（iphash）' },
      { value: 'failover', label: '故障转移（failover）' },
    ],
    [],
  )

  const handleBalanceChange = (val: string) => {
    const next = val as ForwardBalance
    setBalance(next)
    if (next === 'failover') {
      setHealthCheck(true)
    }
  }

  const moveTarget = (from: number, to: number) => {
    if (to < 0 || to >= targets.length || from === to) return
    setTargets((prev) => {
      const next = [...prev]
      const [moved] = next.splice(from, 1)
      next.splice(to, 0, moved)
      return next
    })
  }

  const isFailover = !isRelay && balance === 'failover'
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
            ? '同节点不可选'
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
    const nextErrs: Record<string, string> = {}

    if (!isEdit && !Number(nodeId)) {
      nextErrs.node_id = '请选择所属节点'
    }
    if (!name.trim()) {
      nextErrs.name = '请输入规则名称'
    }
    const portNum = Number(port)
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      nextErrs.port = '端口须为 1–65535 的整数'
    } else if (relayRangeSpan > 0 && portNum + relayRangeSpan - 1 > 65535) {
      const maxStart = 65535 - relayRangeSpan + 1
      nextErrs.port = `起始端口加上跨度 ${relayRangeSpan} 超出 65535（最大起点 ${maxStart}）`
    }

    if (!isRelay) {
      const cleaned = targets.map((t) => ({
        addr: t.addr.trim(),
        weight: isFailover ? 1 : Number(t.weight || 1),
      }))
      if (cleaned.length === 0 || cleaned.some((t) => !validateHostPort(t.addr))) {
        nextErrs.targets = '存在无效目标地址：每项须为合法 host:port（端口 1–65535）'
      } else if (isFailover && cleaned.length < 2) {
        nextErrs.targets = '故障转移模式至少需要配置 2 个目标'
      } else if (!isFailover && cleaned.some((t) => !Number.isInteger(t.weight) || t.weight < 0 || t.weight > 100)) {
        nextErrs.targets = '目标权重须为 0–100 的整数'
      }

      const idleRaw = udpIdleSec.trim()
      const idle = idleRaw === '' ? 0 : Number(idleRaw)
      if (!Number.isInteger(idle) || (idle !== 0 && (idle < 10 || idle > 3600))) {
        nextErrs.udp_idle_sec = '留空表示默认 60 秒；自定义范围 10–3600 的整数'
      }
    }

    if (Object.keys(nextErrs).length > 0) {
      setErrors(nextErrs)
      return
    }
    setErrors({})

    try {
      if (isEdit && existing) {
        if (isRelay) {
          const effNet =
            isHysteria2Relay || upstreamNetworkForEdit === 'udp'
              ? 'udp'
              : upstreamNetworkForEdit === 'tcp'
                ? 'tcp'
                : normalizeRelayNetwork(network)
          const targetChanged =
            relayTargetType === 'forward'
              ? relayTargetForwardId > 0 && relayTargetForwardId !== (existing.relay_forward_id ?? 0)
              : relayTargetInboundId > 0 && relayTargetInboundId !== (existing.relay_inbound_id ?? 0)
          await updateMut.mutateAsync({
            name: name.trim(),
            listen: listen.trim() || '::',
            port: portNum,
            network: effNet,
            ...(targetChanged
              ? relayTargetType === 'forward'
                ? { relay_forward_id: relayTargetForwardId, relay_inbound_id: null }
                : { relay_inbound_id: relayTargetInboundId, relay_forward_id: null }
              : {}),
            enabled,
            health_check: healthCheck,
            conn_log: connLog,
            remark: remark.trim(),
          })
          toast.success('转发已更新并下发')
        } else {
          const cleaned = targets.map((t) => ({
            addr: t.addr.trim(),
            weight: isFailover ? 1 : Number(t.weight || 1),
          }))
          await updateMut.mutateAsync({
            name: name.trim(),
            listen: listen.trim() || '::',
            port: portNum,
            network,
            targets: cleaned,
            balance,
            health_check: isFailover ? true : healthCheck,
            conn_log: connLog,
            udp_idle_sec: udpIdleSec.trim() === '' ? 0 : Number(udpIdleSec.trim()),
            remark: remark.trim(),
          })
          toast.success('转发规则已更新（原地热更新不断连）')
        }
      } else {
        const cleaned = targets.map((t) => ({
          addr: t.addr.trim(),
          weight: isFailover ? 1 : Number(t.weight || 1),
        }))
        await createMut.mutateAsync({
          node_id: Number(nodeId),
          name: name.trim(),
          listen: listen.trim() || '::',
          port: portNum,
          network,
          targets: cleaned,
          balance,
          health_check: isFailover ? true : healthCheck,
          conn_log: connLog,
          udp_idle_sec: udpIdleSec.trim() === '' ? 0 : Number(udpIdleSec.trim()),
          enabled: true,
          remark: remark.trim(),
        })
        toast.success('通用转发规则已创建并下发')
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

  const title = isEdit
    ? isRelay
      ? `编辑转发 · ${existing?.name}`
      : `编辑通用转发 · ${existing?.name}`
    : '新建通用转发'

  const parsedRelayPort = Number(port)
  const relayComputedEnd =
    relayRangeSpan > 0 && Number.isInteger(parsedRelayPort) && parsedRelayPort >= 1
      ? parsedRelayPort + relayRangeSpan - 1
      : 0

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={title}
      wide
      footer={
        <>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button type="submit" form="forward-form" disabled={isSubmitting}>
            {isSubmitting ? '提交中...' : isEdit ? '保存并下发' : '创建并下发'}
          </Button>
        </>
      }
    >
      <form id="forward-form" onSubmit={handleSubmit} className="grid grid-cols-1 gap-4 sm:grid-cols-2" noValidate>
        {errors.form && (
          <div className="sm:col-span-2 rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
            {errors.form}
          </div>
        )}

        {isRelay ? (
          <>
            <div className="sm:col-span-2 flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2.5 text-[12px] leading-relaxed text-primary-ink">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <div>
                <div>
                  转发节点 <strong>{existing?.node_name}</strong> → 当前链路{' '}
                  <strong>{existing ? formatForwardTargetChain(existing) : '—'}</strong>
                  （当前协议 <span className="tabular-mono">{formatForwardNetwork(existing?.network ?? 'tcp')}</span>）
                </div>
                <div className="mt-0.5 opacity-85">
                  目标地址与端口段跟随上游自动同步；切换目标后将自动重建链路并下发。
                </div>
              </div>
            </div>

            <div className="sm:col-span-2 flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label>转发目标</Label>
                <SegmentedControl
                  value={relayTargetType}
                  onChange={(v) => setRelayTargetType(v as 'inbound' | 'forward')}
                  items={[
                    { value: 'inbound', label: '入站' },
                    { value: 'forward', label: '已有转发' },
                  ]}
                />
              </div>
              {relayTargetType === 'inbound' ? (
                <Select
                  value={relayTargetInboundId ? String(relayTargetInboundId) : ''}
                  onChange={(v) => setRelayTargetInboundId(Number(v))}
                  options={relayInboundOptions.map((o) => ({ value: o.value, label: o.label }))}
                  placeholder="选择目标入站"
                  ariaLabel="选择目标入站"
                  className="w-full"
                />
              ) : (
                <Select
                  value={relayTargetForwardId ? String(relayTargetForwardId) : ''}
                  onChange={(v) => setRelayTargetForwardId(Number(v))}
                  options={relayUpstreamForwardOptions.map((o) => ({
                    value: o.value,
                    label: o.label,
                    disabled: o.disabled,
                    badge: o.badge,
                  }))}
                  placeholder="选择上游转发"
                  ariaLabel="选择上游转发"
                  className="w-full"
                />
              )}
            </div>

            <div className="sm:col-span-2 flex flex-col gap-1.5">
              <Label htmlFor="ff-name">名称</Label>
              <Input
                id="ff-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如：香港-2 → 东京-1 · VLESS"
              />
              {errors.name && <p className="text-[12px] text-destructive">{errors.name}</p>}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ff-listen">监听 IP</Label>
              <Input
                id="ff-listen"
                className="tabular-mono"
                value={listen}
                onChange={(e) => setListen(e.target.value)}
                placeholder="::"
              />
              <p className="text-[11px] text-muted-foreground">默认 :: 监听全部 IPv4/IPv6 地址</p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ff-port">{relayRangeSpan > 0 ? '起始端口' : '监听端口'}</Label>
              <Input
                id="ff-port"
                type="number"
                min={1}
                max={relayRangeSpan > 0 ? 65535 - relayRangeSpan + 1 : 65535}
                className="tabular-mono"
                value={port}
                onChange={(e) => setPort(e.target.value)}
              />
              {errors.port ? (
                <p className="text-[12px] text-destructive">{errors.port}</p>
              ) : relayRangeSpan > 0 ? (
                <p className="tabular-mono text-[11px] text-muted-foreground">
                  {relayComputedEnd > 0 && relayComputedEnd <= 65535
                    ? `占用 ${parsedRelayPort}–${relayComputedEnd}（共 ${relayRangeSpan} 个端口，跨度随入站锁定）`
                    : `共 ${relayRangeSpan} 个端口，最大起始端口 ${65535 - relayRangeSpan + 1}`}
                </p>
              ) : (
                <p className="text-[11px] text-muted-foreground">范围 1–65535</p>
              )}
            </div>

            <div className="sm:col-span-2">
              <RelayNetworkPicker
                isHysteria2={isHysteria2Relay}
                upstreamNetwork={upstreamNetworkForEdit}
                value={normalizeRelayNetwork(network)}
                onChange={(next) => setNetwork(next)}
                name="ff-relay-network"
              />
            </div>

            <div className="sm:col-span-2 flex flex-col gap-2.5">
              <ToggleRow
                title="启用该转发"
                description="停用后将暂停转发并从用户订阅中隐藏"
                checked={enabled}
                onChange={setEnabled}
              />
              <ToggleRow
                title="启用健康检查"
                description="每 10 秒探测落地入站可达性与延迟（默认开启）"
                checked={healthCheck}
                onChange={setHealthCheck}
              />
              <ToggleRow
                title="记录连接日志"
                description="开启后记录经本转发的新建连接来源 IP"
                checked={connLog}
                onChange={setConnLog}
              />
            </div>

            <div className="sm:col-span-2 flex flex-col gap-1.5">
              <Label htmlFor="ff-remark">备注（可选）</Label>
              <Input
                id="ff-remark"
                value={remark}
                onChange={(e) => setRemark(e.target.value)}
                placeholder="用途说明…"
              />
            </div>
          </>
        ) : (
          <>
            <div className="flex flex-col gap-1.5">
              <Label>所属节点</Label>
              <Select
                value={nodeId}
                onChange={setNodeId}
                options={nodeOptions}
                disabled={isEdit}
                className="w-full"
                menuClassName="w-full"
                ariaLabel="所属节点"
              />
              {errors.node_id && <p className="text-[12px] text-destructive">{errors.node_id}</p>}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ff-name">规则名称</Label>
              <Input
                id="ff-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如：东京 · 媒体回源集群"
              />
              {errors.name && <p className="text-[12px] text-destructive">{errors.name}</p>}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ff-listen">监听 IP</Label>
              <Input
                id="ff-listen"
                className="tabular-mono"
                value={listen}
                onChange={(e) => setListen(e.target.value)}
                placeholder="::"
              />
              <p className="text-[11px] text-muted-foreground">默认 :: 监听全部 IPv4/IPv6 地址</p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ff-port">监听端口</Label>
              <Input
                id="ff-port"
                type="number"
                min={1}
                max={65535}
                className="tabular-mono"
                value={port}
                onChange={(e) => setPort(e.target.value)}
              />
              {errors.port ? (
                <p className="text-[12px] text-destructive">{errors.port}</p>
              ) : (
                <p className="text-[11px] text-muted-foreground">范围 1–65535；TCP 与 UDP 可同端口共存</p>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label>转发协议</Label>
              <SegmentedControl
                value={network}
                onChange={(v) => setNetwork(v as ForwardNetwork)}
                className="w-full"
                items={[
                  { value: 'tcp', label: 'TCP' },
                  { value: 'udp', label: 'UDP' },
                  { value: 'tcp+udp', label: 'TCP+UDP' },
                ]}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label>负载均衡策略</Label>
              <Select
                value={balance}
                onChange={handleBalanceChange}
                options={balanceOptions}
                className="w-full"
                menuClassName="w-full"
                ariaLabel="负载均衡策略"
              />
            </div>

            {isFailover && (
              <div className="sm:col-span-2 flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2 text-[12px] leading-relaxed text-primary-ink">
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                <span>
                  故障转移模式已自动开启健康检查：<strong>按顺序使用第一个健康目标</strong>
                  （至少需配置 2 个目标；权重不生效，主目标恢复健康后新连接自动切回）。
                </span>
              </div>
            )}

            <div className="sm:col-span-2 flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <Label>转发目标（{targets.length} / 16，可拖拽调整顺序）</Label>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={targets.length >= 16}
                  onClick={() =>
                    setTargets((prev) => [
                      ...prev,
                      { id: `t-${Date.now()}-${prev.length}`, addr: '', weight: '1' },
                    ])
                  }
                >
                  <Plus className="size-3.5" />
                  添加目标
                </Button>
              </div>

              <div className="flex flex-col gap-2">
                {targets.map((t, idx) => (
                  <div
                    key={t.id}
                    draggable
                    onDragStart={() => setDragIdx(idx)}
                    onDragEnd={() => {
                      setDragIdx(null)
                      setOverIdx(null)
                    }}
                    onDragOver={(e) => {
                      e.preventDefault()
                      setOverIdx(idx)
                    }}
                    onDragLeave={() => setOverIdx((cur) => (cur === idx ? null : cur))}
                    onDrop={(e) => {
                      e.preventDefault()
                      if (dragIdx !== null && dragIdx !== idx) {
                        moveTarget(dragIdx, idx)
                      }
                      setDragIdx(null)
                      setOverIdx(null)
                    }}
                    className={cn(
                      'flex flex-col gap-2 rounded-[8px] border border-border bg-muted p-2 transition-colors sm:flex-row sm:items-center',
                      dragIdx === idx && 'border-dashed border-primary opacity-50',
                      overIdx === idx && dragIdx !== idx && 'border-primary ring-2 ring-primary-soft',
                    )}
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-1.5">
                      <span
                        className="inline-flex size-6 shrink-0 cursor-grab items-center justify-center text-muted-foreground active:cursor-grabbing"
                        title="拖动排序"
                      >
                        <GripVertical className="size-3.5" />
                      </span>
                      <Input
                        className="tabular-mono min-w-0 flex-1"
                        placeholder="host:port（例如 origin-a.internal:443）"
                        value={t.addr}
                        onChange={(e) => {
                          const v = e.target.value
                          setTargets((prev) =>
                            prev.map((item, i) => (i === idx ? { ...item, addr: v } : item)),
                          )
                        }}
                      />
                    </div>

                    <div className="flex shrink-0 items-center justify-between gap-2 sm:justify-end">
                      {isFailover ? (
                        <span className="tabular-mono text-[11px] text-muted-foreground">
                          优先级 #{idx + 1}
                        </span>
                      ) : (
                        <div className="inline-flex items-center gap-1.5">
                          <span className="text-[12px] text-muted-foreground sm:hidden">权重</span>
                          <Input
                            type="number"
                            min={0}
                            max={100}
                            title="权重 (0–100)"
                            placeholder="权重"
                            className="tabular-mono w-[68px] text-center"
                            value={t.weight}
                            onChange={(e) => {
                              const v = e.target.value
                              setTargets((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, weight: v } : item)),
                              )
                            }}
                          />
                        </div>
                      )}

                      <div className="inline-flex items-center gap-1">
                        <Button
                          type="button"
                          variant="outline"
                          size="icon-sm"
                          disabled={idx === 0}
                          title="上移"
                          aria-label="上移"
                          onClick={() => moveTarget(idx, idx - 1)}
                        >
                          <ArrowUp className="size-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="icon-sm"
                          disabled={idx === targets.length - 1}
                          title="下移"
                          aria-label="下移"
                          onClick={() => moveTarget(idx, idx + 1)}
                        >
                          <ArrowDown className="size-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          disabled={targets.length <= 1}
                          title="删除目标"
                          aria-label="删除目标"
                          className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                          onClick={() =>
                            setTargets((prev) =>
                              prev.length > 1 ? prev.filter((_, i) => i !== idx) : prev,
                            )
                          }
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>

              {errors.targets ? (
                <p className="text-[12px] text-destructive">{errors.targets}</p>
              ) : (
                <p className="text-[11px] text-muted-foreground">
                  {isFailover
                    ? '每行格式为 host:port，故障转移按自上而下顺序切换，无需设置权重。'
                    : '每行格式为 host:port（支持域名，Agent 带 TTL 缓存解析）；右侧数字为权重（0–100，0 视为 1）。'}
                </p>
              )}
            </div>

            <div className="sm:col-span-2 flex flex-col gap-2.5">
              <ToggleRow
                title="启用健康检查"
                description="每 10 秒探测目标连通性（纯 UDP 仅做 DNS 检查），连续 2 次失败摘除"
                checked={isFailover ? true : healthCheck}
                disabled={isFailover}
                disabledTitle="故障转移模式必须开启健康检查"
                onChange={setHealthCheck}
              />
              <ToggleRow
                title="记录连接日志"
                description="开启后记录每条新 TCP 连接与 UDP 会话的来源 IP 及选中目标"
                checked={connLog}
                onChange={setConnLog}
              />
            </div>

            <div className="sm:col-span-2">
              <details
                open={udpIdleSec.trim() !== ''}
                className="rounded-[8px] border border-border bg-muted px-3 py-2.5"
              >
                <summary className="flex cursor-pointer list-none items-center justify-between text-[13px] font-semibold text-foreground-secondary">
                  <span>高级设置（UDP 空闲超时）</span>
                  <span className="tabular-mono text-[12px] font-normal text-muted-foreground">
                    {udpIdleSec.trim() ? `当前 ${udpIdleSec.trim()}s` : '默认 60s'} ▾
                  </span>
                </summary>
                <div className="mt-2.5 border-t border-border pt-2.5 flex flex-col gap-1.5">
                  <Label htmlFor="ff-udp-idle">UDP 会话空闲超时（秒）</Label>
                  <Input
                    id="ff-udp-idle"
                    type="number"
                    min={0}
                    max={3600}
                    placeholder="默认 60 秒"
                    className="tabular-mono"
                    value={udpIdleSec}
                    onChange={(e) => setUdpIdleSec(e.target.value)}
                  />
                  {errors.udp_idle_sec ? (
                    <p className="text-[12px] text-destructive">{errors.udp_idle_sec}</p>
                  ) : (
                    <p className="text-[11px] text-muted-foreground">
                      留空使用默认 60 秒；自定义范围 10–3600 秒
                    </p>
                  )}
                </div>
              </details>
            </div>

            <div className="sm:col-span-2 flex flex-col gap-1.5">
              <Label htmlFor="ff-remark">备注（可选）</Label>
              <Input
                id="ff-remark"
                value={remark}
                onChange={(e) => setRemark(e.target.value)}
                placeholder="用途说明或上下游信息…"
              />
            </div>
          </>
        )}
      </form>
    </Dialog>
  )
}
