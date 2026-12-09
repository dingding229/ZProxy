import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { ArrowLeftRight } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useAllInbounds } from '@/api/inbounds'
import {
  useCreateChainedRelays,
  useCreateInboundRelays,
  useForwards,
  useRelayPortSuggest,
} from '@/api/forwards'
import type { Forward, Inbound } from '@/api/types'
import {
  formatInboundListen,
  getInboundDisplayName,
  getProtocolMeta,
} from '@/lib/protocols'
import {
  formatPortRange,
  formatRelayApiError,
  formatUpstreamForwardOptionLabel,
  getForwardHopCount,
  getForwardPortSpan,
  getInboundPortRange,
  normalizeRelayNetwork,
} from '@/lib/relays'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'

type RelayNetworkOption = 'tcp' | 'tcp_udp' | 'udp'
type RelayTargetType = 'inbound' | 'forward'

interface AddRelayDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** 从入站详情页打开时传入固定目标入站；从转发页「新建转发」打开时省略 */
  inbound?: Inbound | null
  landingNodeName?: string
  landingNodeAddress?: string
  presetRelayNodeId?: number
}

export function RelayNetworkPicker({
  isHysteria2,
  upstreamNetwork,
  value,
  onChange,
  name = 'add-relay-network',
}: {
  isHysteria2: boolean
  /** 若目标为上游转发，传入其归一化后的协议（tcp | tcp_udp | udp）以做子集限制 */
  upstreamNetwork?: RelayNetworkOption | null
  value: RelayNetworkOption
  onChange: (next: RelayNetworkOption) => void
  name?: string
}) {
  const lockedUdp = isHysteria2 || upstreamNetwork === 'udp'
  const lockedTcp = !lockedUdp && upstreamNetwork === 'tcp'

  const options: Array<{ value: RelayNetworkOption; label: string; disabled: boolean }> = [
    { value: 'tcp', label: 'TCP', disabled: lockedUdp },
    { value: 'tcp_udp', label: 'TCP+UDP', disabled: lockedUdp || lockedTcp },
    { value: 'udp', label: 'UDP', disabled: !lockedUdp },
  ]
  const activeVal: RelayNetworkOption = lockedUdp
    ? 'udp'
    : lockedTcp
      ? 'tcp'
      : value === 'udp'
        ? 'tcp'
        : value

  return (
    <div className="flex flex-col gap-1.5">
      <Label>协议</Label>
      <div className="flex flex-wrap items-center gap-2" role="radiogroup" aria-label="转发协议">
        {options.map((opt) => {
          const checked = activeVal === opt.value
          return (
            <label
              key={opt.value}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[6px] border px-3 py-1.5 text-[13px] transition-colors',
                opt.disabled
                  ? 'cursor-not-allowed border-border bg-muted/50 text-muted-foreground opacity-55'
                  : checked
                    ? 'cursor-pointer border-primary bg-primary-soft font-medium text-primary-ink'
                    : 'cursor-pointer border-border bg-muted text-foreground-secondary hover:text-foreground',
              )}
            >
              <input
                type="radio"
                name={name}
                value={opt.value}
                checked={checked}
                disabled={opt.disabled}
                onChange={() => {
                  if (!opt.disabled) onChange(opt.value)
                }}
              />
              <span>{opt.label}</span>
            </label>
          )
        })}
      </div>
      {isHysteria2 ? (
        <p className="text-[11px] text-muted-foreground">
          Hysteria2 基于 QUIC，仅支持 UDP 转发，已自动锁定为 UDP。
        </p>
      ) : lockedUdp ? (
        <p className="text-[11px] text-muted-foreground">
          上游转发仅开启 UDP，本层已自动锁定为 UDP。
        </p>
      ) : lockedTcp ? (
        <p className="text-[11px] text-muted-foreground">
          上游转发仅开启 TCP，本层只能选择 TCP（TCP+UDP 已禁用）。
        </p>
      ) : (
        <p className="text-[11px] text-muted-foreground">
          默认仅转发 TCP；如客户端需走 UDP 流量可切换为 TCP+UDP。
        </p>
      )}
    </div>
  )
}

export function AddRelayDialog({
  open,
  onOpenChange,
  inbound: fixedInbound,
  landingNodeName: fixedLandingNodeName,
  landingNodeAddress: fixedLandingNodeAddress,
  presetRelayNodeId,
}: AddRelayDialogProps) {
  const isStandalone = !fixedInbound
  const nodesQ = useNodes()
  const allInboundsQ = useAllInbounds(undefined, { enabled: open && isStandalone })
  const relayForwardsQ = useForwards(
    { kind: 'relay' },
    { enabled: open && isStandalone, refetchInterval: false },
  )

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const allInbounds = useMemo(() => allInboundsQ.data?.inbounds ?? [], [allInboundsQ.data?.inbounds])
  const allRelayForwards = useMemo(
    () => (relayForwardsQ.data?.forwards ?? []).filter((f) => f.kind === 'relay'),
    [relayForwardsQ.data?.forwards],
  )
  const nodeMap = useMemo(() => {
    const m = new Map<number, (typeof nodes)[number]>()
    for (const n of nodes) m.set(n.id, n)
    return m
  }, [nodes])

  // Standalone mode state: 转发节点 -> 目标类型(入站/已有转发) -> 目标对象 -> 监听端口 -> 协议
  const [relayNodeId, setRelayNodeId] = useState<number>(0)
  const [targetType, setTargetType] = useState<RelayTargetType>('inbound')
  const [targetInboundId, setTargetInboundId] = useState<number>(0)
  const [targetForwardId, setTargetForwardId] = useState<number>(0)
  const [singlePort, setSinglePort] = useState<string>('')

  // Fixed-inbound mode state (multi-node select)
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set())
  const [ports, setPorts] = useState<Record<number, string>>({})

  // Shared state
  const [network, setNetwork] = useState<RelayNetworkOption>('tcp')
  const [listen, setListen] = useState('::')
  const [errorMsg, setErrorMsg] = useState('')

  const availableInbounds = useMemo(() => {
    if (!isStandalone) return []
    if (!relayNodeId) return allInbounds
    return allInbounds.filter((ib) => ib.node_id !== relayNodeId)
  }, [isStandalone, allInbounds, relayNodeId])

  const upstreamForwardOptions = useMemo(() => {
    if (!isStandalone) return []
    return allRelayForwards.map((f) => {
      const sameNode = relayNodeId > 0 && f.node_id === relayNodeId
      const tooLong = getForwardHopCount(f) >= 5
      return {
        forward: f,
        value: String(f.id),
        label: formatUpstreamForwardOptionLabel(f),
        disabled: sameNode || tooLong,
        badge: sameNode ? '同节点不可选' : tooLong ? '已达 5 跳上限' : undefined,
      }
    })
  }, [isStandalone, allRelayForwards, relayNodeId])

  const activeInbound: Inbound | null = useMemo(() => {
    if (fixedInbound) return fixedInbound
    if (targetType !== 'inbound') return null
    return availableInbounds.find((ib) => ib.id === targetInboundId) ?? null
  }, [fixedInbound, targetType, availableInbounds, targetInboundId])

  const activeUpstreamForward: Forward | null = useMemo(() => {
    if (!isStandalone || targetType !== 'forward') return null
    const found = upstreamForwardOptions.find(
      (opt) => !opt.disabled && opt.forward.id === targetForwardId,
    )
    return found?.forward ?? null
  }, [isStandalone, targetType, upstreamForwardOptions, targetForwardId])

  const candidates = useMemo(() => {
    if (!fixedInbound) return []
    return nodes.filter((n) => n.id !== fixedInbound.node_id)
  }, [fixedInbound, nodes])

  const suggestNodeIds = useMemo(() => {
    if (isStandalone) return relayNodeId > 0 && targetType === 'inbound' ? [relayNodeId] : []
    return candidates.map((n) => n.id)
  }, [isStandalone, relayNodeId, targetType, candidates])

  const suggestQ = useRelayPortSuggest(activeInbound?.id ?? 0, suggestNodeIds, {
    enabled: open && Boolean(activeInbound?.id) && suggestNodeIds.length > 0,
  })
  const createInboundRelaysMut = useCreateInboundRelays(activeInbound?.id ?? 0)
  const createChainedRelaysMut = useCreateChainedRelays(activeUpstreamForward?.id ?? 0)

  const inboundPortRange = useMemo(() => getInboundPortRange(activeInbound), [activeInbound])
  const upstreamPortSpan = useMemo(
    () => getForwardPortSpan(activeUpstreamForward),
    [activeUpstreamForward],
  )
  const activePortSpan = inboundPortRange?.span ?? upstreamPortSpan
  const defaultStartPort =
    inboundPortRange?.start ??
    (activeUpstreamForward?.port || activeInbound?.port || 18443)

  const isHysteria2 =
    activeInbound?.protocol === 'hysteria2' ||
    activeUpstreamForward?.relay_inbound?.protocol === 'hysteria2'
  const upstreamNetwork: RelayNetworkOption | null = activeUpstreamForward
    ? normalizeRelayNetwork(activeUpstreamForward.network)
    : null

  const suggestionMap = useMemo(() => {
    const m = new Map<number, { port: number; portEnd?: number; conflictAvoided: boolean }>()
    for (const s of suggestQ.data?.suggestions ?? []) {
      m.set(s.node_id, {
        port: s.port,
        portEnd: s.port_end,
        conflictAvoided: Boolean(s.conflict_avoided),
      })
    }
    return m
  }, [suggestQ.data?.suggestions])

  // Reset on open
  useEffect(() => {
    if (!open) return
    setErrorMsg('')
    setListen('::')
    setTargetType('inbound')
    setNetwork(fixedInbound?.protocol === 'hysteria2' ? 'udp' : 'tcp')

    if (isStandalone) {
      const initRelay =
        presetRelayNodeId && nodes.some((n) => n.id === presetRelayNodeId)
          ? presetRelayNodeId
          : (nodes.find((n) => n.online) ?? nodes[0])?.id ?? 0
      setRelayNodeId(initRelay)
      const matchingInbounds = allInbounds.filter((ib) => ib.node_id !== initRelay)
      const firstIb = matchingInbounds[0] ?? null
      setTargetInboundId(firstIb?.id ?? 0)
      setTargetForwardId(0)
      setNetwork(firstIb?.protocol === 'hysteria2' ? 'udp' : 'tcp')
      setSinglePort('')
    } else if (fixedInbound) {
      const initial = new Set<number>()
      if (presetRelayNodeId && candidates.some((c) => c.id === presetRelayNodeId)) {
        initial.add(presetRelayNodeId)
      } else if (candidates.length > 0) {
        const firstOnline = candidates.find((c) => c.online) ?? candidates[0]
        initial.add(firstOnline.id)
      }
      setSelectedIds(initial)
      const initPorts: Record<number, string> = {}
      for (const c of candidates) {
        const sug = suggestionMap.get(c.id)
        initPorts[c.id] = String(sug?.port ?? defaultStartPort)
      }
      setPorts(initPorts)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, fixedInbound?.id, presetRelayNodeId])

  // Standalone: auto-select valid target when nodes/inbounds/forwards load or relayNode changes
  useEffect(() => {
    if (!open || !isStandalone) return
    if (!relayNodeId && nodes.length > 0) {
      setRelayNodeId((nodes.find((n) => n.online) ?? nodes[0]).id)
      return
    }
    if (targetType === 'inbound') {
      if (availableInbounds.length > 0 && !availableInbounds.some((ib) => ib.id === targetInboundId)) {
        const first = availableInbounds[0]
        setTargetInboundId(first.id)
        setSinglePort('')
      } else if (availableInbounds.length === 0 && targetInboundId !== 0) {
        setTargetInboundId(0)
      }
    } else {
      const firstValid = upstreamForwardOptions.find((o) => !o.disabled)
      const currentValid = upstreamForwardOptions.some(
        (o) => !o.disabled && o.forward.id === targetForwardId,
      )
      if (!currentValid) {
        setTargetForwardId(firstValid?.forward.id ?? 0)
        setSinglePort('')
      }
    }
  }, [
    open,
    isStandalone,
    nodes,
    relayNodeId,
    targetType,
    availableInbounds,
    targetInboundId,
    upstreamForwardOptions,
    targetForwardId,
  ])

  // Sync network restrictions whenever target inbound / upstream forward changes
  useEffect(() => {
    if (!open) return
    if (isHysteria2 || upstreamNetwork === 'udp') {
      if (network !== 'udp') setNetwork('udp')
    } else if (upstreamNetwork === 'tcp') {
      if (network !== 'tcp') setNetwork('tcp')
    } else if (network === 'udp') {
      setNetwork('tcp')
    }
  }, [open, isHysteria2, upstreamNetwork, network])

  // Sync port suggestions
  useEffect(() => {
    if (!open || suggestionMap.size === 0) return
    if (isStandalone) {
      const sug = suggestionMap.get(relayNodeId)
      if (sug && !singlePort) {
        setSinglePort(String(sug.port))
      }
    } else {
      setPorts((prev) => {
        const next = { ...prev }
        for (const [nid, sug] of suggestionMap.entries()) {
          if (!next[nid] || next[nid] === String(defaultStartPort)) {
            next[nid] = String(sug.port)
          }
        }
        return next
      })
    }
  }, [open, isStandalone, relayNodeId, singlePort, suggestionMap, defaultStartPort])

  const toggleNode = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const effectiveNetwork: RelayNetworkOption =
    isHysteria2 || upstreamNetwork === 'udp'
      ? 'udp'
      : upstreamNetwork === 'tcp'
        ? 'tcp'
        : network === 'udp'
          ? 'tcp'
          : network

  const isSubmitting = createInboundRelaysMut.isPending || createChainedRelaysMut.isPending

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()

    if (isStandalone) {
      if (!relayNodeId) {
        setErrorMsg('请选择转发节点')
        return
      }
      const rawPort = singlePort.trim()
      const pNum = rawPort === '' ? 0 : Number(rawPort)
      if (!Number.isInteger(pNum) || pNum < 0 || pNum > 65535) {
        setErrorMsg('监听端口须为留空/0（自动）或 1–65535 的整数')
        return
      }
      if (activePortSpan > 0 && pNum > 0 && pNum + activePortSpan - 1 > 65535) {
        const maxStart = 65535 - activePortSpan + 1
        setErrorMsg(`起始端口 ${pNum} 加上跨度 ${activePortSpan} 超出 65535（最大起点 ${maxStart}）`)
        return
      }

      if (targetType === 'forward') {
        if (!activeUpstreamForward) {
          setErrorMsg('请选择目标转发')
          return
        }
        setErrorMsg('')
        try {
          await createChainedRelaysMut.mutateAsync({
            items: [
              {
                node_id: relayNodeId,
                port: pNum,
                listen: listen.trim() || '::',
                network: effectiveNetwork,
              },
            ],
          })
          toast.success(`已创建多层转发至「${activeUpstreamForward.name}」`)
          onOpenChange(false)
        } catch (err) {
          setErrorMsg(formatRelayApiError(err, '创建转发失败'))
        }
        return
      }

      if (!activeInbound) {
        setErrorMsg('请选择目标入站')
        return
      }
      setErrorMsg('')
      try {
        await createInboundRelaysMut.mutateAsync({
          items: [
            {
              node_id: relayNodeId,
              port: pNum,
              listen: listen.trim() || '::',
              network: effectiveNetwork,
            },
          ],
        })
        toast.success(`已创建转发至「${getInboundDisplayName(activeInbound)}」`)
        onOpenChange(false)
      } catch (err) {
        setErrorMsg(formatRelayApiError(err, '创建转发失败'))
      }
      return
    }

    // Fixed-inbound multi-node mode
    if (!activeInbound) {
      setErrorMsg('目标入站无效')
      return
    }
    const picked = candidates.filter((c) => selectedIds.has(c.id))
    if (picked.length === 0) {
      setErrorMsg('请至少选择一个转发节点')
      return
    }
    const items: Array<{
      node_id: number
      port?: number
      listen?: string
      network?: RelayNetworkOption
    }> = []
    for (const cn of picked) {
      const rawPort = (ports[cn.id] ?? '').trim()
      const pNum = rawPort === '' ? 0 : Number(rawPort)
      if (!Number.isInteger(pNum) || pNum < 0 || pNum > 65535) {
        setErrorMsg(`节点「${cn.name}」的监听端口须为 0（自动）或 1–65535 的整数`)
        return
      }
      if (inboundPortRange && pNum > 0 && pNum + inboundPortRange.span - 1 > 65535) {
        const maxStart = 65535 - inboundPortRange.span + 1
        setErrorMsg(
          `节点「${cn.name}」的起始端口 ${pNum} 加上跨度 ${inboundPortRange.span} 超出 65535（最大起点 ${maxStart}）`,
        )
        return
      }
      items.push({
        node_id: cn.id,
        port: pNum,
        listen: listen.trim() || '::',
        network: effectiveNetwork,
      })
    }
    setErrorMsg('')
    try {
      await createInboundRelaysMut.mutateAsync({ items })
      toast.success(`已为「${getInboundDisplayName(activeInbound)}」创建 ${items.length} 条转发`)
      onOpenChange(false)
    } catch (err) {
      setErrorMsg(formatRelayApiError(err, '创建转发失败'))
    }
  }

  const landingNodeName =
    fixedLandingNodeName ||
    activeInbound?.node_name ||
    (activeInbound ? nodeMap.get(activeInbound.node_id)?.name : '') ||
    ''
  const landingNodeAddress =
    fixedLandingNodeAddress ||
    (activeInbound
      ? nodeMap.get(activeInbound.node_id)?.relay_address ||
        nodeMap.get(activeInbound.node_id)?.address
      : '')
  const protoLabel = activeInbound ? getProtocolMeta(activeInbound.protocol).label : ''

  const singleSug = isStandalone && targetType === 'inbound' ? suggestionMap.get(relayNodeId) : undefined
  const parsedSinglePort = Number(singlePort)
  const singleComputedEnd =
    activePortSpan > 0 && Number.isInteger(parsedSinglePort) && parsedSinglePort >= 1
      ? parsedSinglePort + activePortSpan - 1
      : 0
  const singleRangeInvalid = activePortSpan > 0 && singleComputedEnd > 65535

  const hasValidTarget = isStandalone
    ? targetType === 'inbound'
      ? Boolean(activeInbound)
      : Boolean(activeUpstreamForward)
    : Boolean(activeInbound)
  const submitDisabled =
    isSubmitting ||
    !hasValidTarget ||
    (isStandalone ? !relayNodeId : selectedIds.size === 0)

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={fixedInbound ? `添加转发 · ${getInboundDisplayName(fixedInbound)}` : '新建转发'}
      wide
      footer={
        <>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button type="submit" form="add-relay-form" disabled={submitDisabled}>
            {isSubmitting
              ? '创建中...'
              : isStandalone
                ? '创建并下发'
                : `创建 ${selectedIds.size} 条转发`}
          </Button>
        </>
      }
    >
      <form id="add-relay-form" onSubmit={handleSubmit} className="flex flex-col gap-4" noValidate>
        {isStandalone ? (
          <>
            {/* 1. 转发节点 */}
            <div className="flex flex-col gap-1.5">
              <Label>转发节点</Label>
              <Select
                value={relayNodeId ? String(relayNodeId) : ''}
                onChange={(v) => {
                  setRelayNodeId(Number(v))
                  setSinglePort('')
                }}
                options={nodes.map((n) => ({
                  value: String(n.id),
                  label: n.online ? `${n.name}（${n.address}）` : `${n.name}（离线 · ${n.address}）`,
                }))}
                placeholder="选择承载转发监听的节点"
                ariaLabel="选择转发节点"
                className="w-full"
              />
            </div>

            {/* 2. 转发目标类型 + 具体目标 */}
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label>转发目标</Label>
                <SegmentedControl
                  value={targetType}
                  onChange={(v) => {
                    setTargetType(v as RelayTargetType)
                    setSinglePort('')
                  }}
                  items={[
                    { value: 'inbound', label: '入站' },
                    { value: 'forward', label: '已有转发' },
                  ]}
                />
              </div>

              {targetType === 'inbound' ? (
                availableInbounds.length === 0 ? (
                  <div className="rounded-[8px] border border-border bg-muted px-3 py-3 text-[12px] text-muted-foreground">
                    暂无可转发的目标入站（目标入站不能位于转发节点自身）
                  </div>
                ) : (
                  <Select
                    value={targetInboundId ? String(targetInboundId) : ''}
                    onChange={(v) => {
                      setTargetInboundId(Number(v))
                      setSinglePort('')
                    }}
                    options={availableInbounds.map((ib) => {
                      const ndName = ib.node_name || nodeMap.get(ib.node_id)?.name || `#${ib.node_id}`
                      const l = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
                      return {
                        value: String(ib.id),
                        label: `${getInboundDisplayName(ib)} · ${ndName} ${l.primary}`,
                      }
                    })}
                    placeholder="选择目标入站"
                    ariaLabel="选择目标入站"
                    className="w-full"
                  />
                )
              ) : upstreamForwardOptions.length === 0 ? (
                <div className="rounded-[8px] border border-border bg-muted px-3 py-3 text-[12px] text-muted-foreground">
                  暂无可串联的已有转发，请先创建一条指向入站的转发
                </div>
              ) : (
                <>
                  <Select
                    value={targetForwardId ? String(targetForwardId) : ''}
                    onChange={(v) => {
                      setTargetForwardId(Number(v))
                      setSinglePort('')
                    }}
                    options={upstreamForwardOptions.map((o) => ({
                      value: o.value,
                      label: o.label,
                      disabled: o.disabled,
                      badge: o.badge,
                    }))}
                    placeholder="选择上游转发（形成多层链路）"
                    ariaLabel="选择上游转发"
                    className="w-full"
                  />
                  {upstreamForwardOptions.some((o) => o.disabled) && (
                    <p className="text-[11px] text-muted-foreground">
                      相邻两跳不能在同一节点上（同节点选项已禁用），且总跳数上限为 5 跳。
                    </p>
                  )}
                </>
              )}
            </div>

            {/* 3. 监听端口 */}
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="rp-port">
                {activePortSpan > 0 ? '起始端口（留空自动分配）' : '监听端口（留空自动分配）'}
              </Label>
              <Input
                id="rp-port"
                type="number"
                min={0}
                max={activePortSpan > 0 ? 65535 - activePortSpan + 1 : 65535}
                className="tabular-mono"
                value={singlePort}
                placeholder={
                  singleSug
                    ? `建议 ${singleSug.port}`
                    : hasValidTarget
                      ? `默认 ${defaultStartPort}`
                      : '留空自动分配'
                }
                onChange={(e) => setSinglePort(e.target.value)}
              />
              {activePortSpan > 0 ? (
                <div className="flex flex-col gap-0.5 text-[11px]">
                  <span
                    className={cn(
                      'tabular-mono',
                      singleRangeInvalid ? 'text-destructive' : 'text-muted-foreground',
                    )}
                  >
                    {singleComputedEnd > 0
                      ? singleRangeInvalid
                        ? `${parsedSinglePort}–${singleComputedEnd}（超出 65535）`
                        : `占用 ${parsedSinglePort}–${singleComputedEnd}（共 ${activePortSpan} 个端口，跨度随上游锁定）`
                      : `将按上游跨度占用 ${activePortSpan} 个连续端口`}
                  </span>
                  <span className="text-muted-foreground">
                    每个用户的中转端口 = 起点 + (用户落地端口 − 落地起点)
                  </span>
                </div>
              ) : (
                <p className="text-[11px] text-muted-foreground">
                  {singleSug?.conflictAvoided
                    ? `原端口被占用，已顺延建议至 ${singleSug.port}`
                    : '范围 1–65535；留空或填 0 由主控自动分配空闲端口'}
                </p>
              )}
            </div>

            {/* 4. 协议 */}
            <RelayNetworkPicker
              isHysteria2={isHysteria2}
              upstreamNetwork={upstreamNetwork}
              value={effectiveNetwork}
              onChange={setNetwork}
            />
          </>
        ) : (
          <>
            <div className="flex items-start gap-2.5 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2.5 text-[12px] leading-relaxed text-primary-ink">
              <ArrowLeftRight className="mt-0.5 size-4 shrink-0" />
              <div>
                <div>
                  目标入站：
                  <strong>
                    {getInboundDisplayName(activeInbound)}（{landingNodeName} · {protoLabel}{' '}
                    {inboundPortRange
                      ? `${inboundPortRange.start}–${inboundPortRange.end}（共 ${inboundPortRange.span} 个端口）`
                      : `:${activeInbound?.port}`}
                    ）
                  </strong>
                </div>
                <div className="mt-0.5 opacity-85">
                  {landingNodeAddress && (
                    <>
                      锁定目标{' '}
                      <span className="tabular-mono">
                        {landingNodeAddress}:
                        {inboundPortRange
                          ? `${inboundPortRange.start}–${inboundPortRange.end}`
                          : activeInbound?.port}
                      </span>{' '}
                      ·{' '}
                    </>
                  )}
                  健康检查默认开启
                </div>
                {inboundPortRange && (
                  <div className="mt-1 opacity-90">
                    每个用户的中转端口 = 起点 + (用户落地端口 − 落地起点)
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-col gap-2">
              <Label>
                {inboundPortRange
                  ? '选择转发节点（可多选，逐个设置起始端口，结束端口按跨度自动计算）'
                  : '选择转发节点（可多选，逐个设置监听端口）'}
              </Label>
              {candidates.length === 0 ? (
                <div className="rounded-[8px] border border-border bg-muted px-3 py-6 text-center text-[13px] text-muted-foreground">
                  暂无其他可用节点作为转发机（转发节点不能是落地节点自身）
                </div>
              ) : (
                <div className="flex flex-col gap-2">
                  {candidates.map((cn) => {
                    const checked = selectedIds.has(cn.id)
                    const sug = suggestionMap.get(cn.id)
                    const portVal = ports[cn.id] ?? String(defaultStartPort)
                    const parsedStart = Number(portVal)
                    const computedEnd =
                      inboundPortRange && Number.isInteger(parsedStart) && parsedStart >= 1
                        ? parsedStart + inboundPortRange.span - 1
                        : 0
                    const rangeInvalid = inboundPortRange !== null && computedEnd > 65535
                    return (
                      <div
                        key={cn.id}
                        className={`flex flex-wrap items-center justify-between gap-3 rounded-[8px] border px-3 py-2.5 transition-colors ${
                          checked
                            ? 'border-primary bg-primary-soft/60'
                            : 'border-border bg-muted'
                        }`}
                      >
                        <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleNode(cn.id)}
                            className="mt-0.5 size-4 accent-[var(--primary)]"
                          />
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-[13px] font-semibold text-foreground">{cn.name}</span>
                              {cn.online ? (
                                <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                                  在线
                                </Badge>
                              ) : (
                                <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                                  离线
                                </Badge>
                              )}
                            </div>
                            <div className="tabular-mono text-[11px] text-muted-foreground">
                              {cn.address}
                            </div>
                            {!cn.online && (
                              <div className="mt-0.5 text-[11px] text-warning">
                                节点离线，创建后待上线生效
                              </div>
                            )}
                            {sug?.conflictAvoided && (
                              <div className="mt-0.5 text-[11px] text-primary-ink">
                                原端口{inboundPortRange ? '段' : ''}被占用，已顺延至{' '}
                                <span className="tabular-mono">
                                  {inboundPortRange
                                    ? formatPortRange(
                                        sug.port,
                                        sug.portEnd ?? sug.port + inboundPortRange.span - 1,
                                      )
                                    : sug.port}
                                </span>
                              </div>
                            )}
                          </div>
                        </label>

                        <div className="flex shrink-0 flex-col items-end gap-1">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[12px] text-muted-foreground">
                              {inboundPortRange ? '起始端口' : '端口'}
                            </span>
                            <Input
                              type="number"
                              min={1}
                              max={inboundPortRange ? 65535 - inboundPortRange.span + 1 : 65535}
                              disabled={!checked}
                              className="tabular-mono w-[92px] text-center"
                              value={portVal}
                              onChange={(e) =>
                                setPorts((prev) => ({ ...prev, [cn.id]: e.target.value }))
                              }
                            />
                          </div>
                          {inboundPortRange && (
                            <div
                              className={`tabular-mono text-[11px] ${
                                rangeInvalid ? 'text-destructive' : 'text-muted-foreground'
                              }`}
                            >
                              {computedEnd > 0
                                ? rangeInvalid
                                  ? `${parsedStart}–${computedEnd}（超出 65535）`
                                  : `${parsedStart}–${computedEnd}（共 ${inboundPortRange.span} 个）`
                                : `共 ${inboundPortRange.span} 个端口`}
                            </div>
                          )}
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>

            <RelayNetworkPicker
              isHysteria2={isHysteria2}
              value={effectiveNetwork}
              onChange={setNetwork}
            />
          </>
        )}

        {errorMsg && <p className="text-[12px] text-destructive">{errorMsg}</p>}

        <details
          open={listen !== '::'}
          className="rounded-[8px] border border-border bg-muted px-3 py-2.5"
        >
          <summary className="flex cursor-pointer list-none items-center justify-between text-[13px] font-semibold text-foreground-secondary">
            <span>高级选项（监听 IP）</span>
            <span className="tabular-mono text-[12px] font-normal text-muted-foreground">
              当前 {listen || '::'} ▾
            </span>
          </summary>
          <div className="mt-2.5 flex flex-col gap-1.5 border-t border-border pt-2.5">
            <Label htmlFor="rp-listen">监听 IP</Label>
            <Input
              id="rp-listen"
              className="tabular-mono"
              value={listen}
              onChange={(e) => setListen(e.target.value)}
              placeholder="::"
            />
            <p className="text-[11px] text-muted-foreground">默认 :: 监听全部 IPv4/IPv6 地址</p>
          </div>
        </details>
      </form>
    </Dialog>
  )
}
