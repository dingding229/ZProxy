import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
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
import { getInboundDisplayName, getProtocolMeta } from '@/lib/protocols'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { RelayNetworkPicker, type RelayNetworkOption } from './RelayNetworkPicker'
import {
  FixedInboundRelayFields,
  StandaloneRelayFields,
  type RelayTargetType,
} from './AddRelayFormBody'

export { RelayNetworkPicker }

interface AddRelayDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** 从入站详情页打开时传入固定目标入站；从转发页「新建转发」打开时省略 */
  inbound?: Inbound | null
  landingNodeName?: string
  landingNodeAddress?: string
  presetRelayNodeId?: number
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
    undefined,
    { enabled: open && isStandalone, refetchInterval: false },
  )

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const allInbounds = useMemo(() => allInboundsQ.data?.inbounds ?? [], [allInboundsQ.data?.inbounds])
  const allRelayForwards = useMemo(
    () => relayForwardsQ.data?.forwards ?? [],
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
  const [relayTargetHost, setRelayTargetHost] = useState<string>('')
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

  const { dirty: isDirty, rebaseline, rebaselineIfClean } = useModalDirty(open, {
    relayNodeId,
    targetType,
    targetInboundId,
    targetForwardId,
    singlePort,
    selectedIds,
    ports,
    listen,
    network,
  })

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
      setRelayTargetHost('')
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
    rebaseline()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, fixedInbound?.id, presetRelayNodeId, rebaseline])

  // Standalone: auto-select valid target when nodes/inbounds/forwards load or relayNode changes
  useEffect(() => {
    if (!open || !isStandalone) return
    if (!relayNodeId && nodes.length > 0) {
      setRelayNodeId((nodes.find((n) => n.online) ?? nodes[0]).id)
      rebaselineIfClean()
      return
    }
    if (targetType === 'inbound') {
      if (availableInbounds.length > 0 && !availableInbounds.some((ib) => ib.id === targetInboundId)) {
        const first = availableInbounds[0]
        setTargetInboundId(first.id)
        setSinglePort('')
        rebaselineIfClean()
      } else if (availableInbounds.length === 0 && targetInboundId !== 0) {
        setTargetInboundId(0)
        rebaselineIfClean()
      }
    } else {
      const firstValid = upstreamForwardOptions.find((o) => !o.disabled)
      const currentValid = upstreamForwardOptions.some(
        (o) => !o.disabled && o.forward.id === targetForwardId,
      )
      if (!currentValid) {
        setTargetForwardId(firstValid?.forward.id ?? 0)
        setSinglePort('')
        rebaselineIfClean()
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
    rebaselineIfClean,
  ])

  // Sync network restrictions whenever target inbound / upstream forward changes
  useEffect(() => {
    if (!open) return
    if (isHysteria2 || upstreamNetwork === 'udp') {
      if (network !== 'udp') {
        setNetwork('udp')
        rebaselineIfClean()
      }
    } else if (upstreamNetwork === 'tcp') {
      if (network !== 'tcp') {
        setNetwork('tcp')
        rebaselineIfClean()
      }
    } else if (network === 'udp') {
      setNetwork('tcp')
      rebaselineIfClean()
    }
  }, [open, isHysteria2, upstreamNetwork, network, rebaselineIfClean])

  // Sync port suggestions（独立模式下每个 (relayNodeId, targetInboundId) 只自动填充一次，避免覆盖用户清空）
  const appliedSingleSugKeyRef = useRef<string>('')
  useEffect(() => {
    if (!open) {
      appliedSingleSugKeyRef.current = ''
      return
    }
    if (suggestionMap.size === 0) return
    if (isStandalone) {
      const sug = suggestionMap.get(relayNodeId)
      const sugKey = `${relayNodeId}:${targetInboundId}:${targetForwardId}:${sug?.port ?? ''}`
      if (sug && appliedSingleSugKeyRef.current !== sugKey) {
        appliedSingleSugKeyRef.current = sugKey
        setSinglePort((prev) => (prev ? prev : String(sug.port)))
        rebaselineIfClean()
      }
    } else {
      setPorts((prev) => {
        const next = { ...prev }
        let changed = false
        for (const [nid, sug] of suggestionMap.entries()) {
          if (!next[nid] || next[nid] === String(defaultStartPort)) {
            if (next[nid] !== String(sug.port)) {
              next[nid] = String(sug.port)
              changed = true
            }
          }
        }
        return changed ? next : prev
      })
      rebaselineIfClean()
    }
  }, [
    open,
    isStandalone,
    relayNodeId,
    targetInboundId,
    targetForwardId,
    suggestionMap,
    defaultStartPort,
    rebaselineIfClean,
  ])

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
          const created = await createChainedRelaysMut.mutateAsync({
            items: [
              {
                node_id: relayNodeId,
                port: pNum,
                listen: listen.trim() || '::',
                ...(relayTargetHost.trim() ? { relay_target_host: relayTargetHost.trim() } : {}),
                network: effectiveNetwork,
              },
            ],
          })
          toast.success(`已创建多层转发至「${activeUpstreamForward.name}」`)
          if (created.warnings.length > 0) {
            toast.warning(created.warnings.join('；'))
          }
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
      dirty={isDirty}
      closeable={!isSubmitting}
      title={fixedInbound ? `添加转发 · ${getInboundDisplayName(fixedInbound)}` : '新建转发'}
      wide
      footer={({ requestClose }) => (
        <>
          <Button type="button" variant="outline" onClick={requestClose} disabled={isSubmitting}>
            取消
          </Button>
          <Button variant="default" type="submit" form="add-relay-form" disabled={submitDisabled}>
            {isSubmitting
              ? '创建中…'
              : isStandalone
                ? '创建并下发'
                : `创建 ${selectedIds.size} 条转发`}
          </Button>
        </>
      )}
    >
      <form id="add-relay-form" onSubmit={handleSubmit} className="flex flex-col gap-4" noValidate>
        {isStandalone ? (
          <StandaloneRelayFields
            nodes={nodes}
            nodeMap={nodeMap}
            relayNodeId={relayNodeId}
            onRelayNodeIdChange={(id) => {
              setRelayNodeId(id)
              setSinglePort('')
            }}
            targetType={targetType}
            onTargetTypeChange={(t) => {
              rebaselineIfClean()
              setTargetType(t)
              setRelayTargetHost('')
              setSinglePort('')
            }}
            availableInbounds={availableInbounds}
            targetInboundId={targetInboundId}
            onTargetInboundIdChange={(id) => {
              setTargetInboundId(id)
              setSinglePort('')
            }}
            upstreamForwardOptions={upstreamForwardOptions}
            targetForwardId={targetForwardId}
            onTargetForwardIdChange={(id) => {
              setTargetForwardId(id)
              setRelayTargetHost('')
              setSinglePort('')
            }}
            relayTargetHost={relayTargetHost}
            onRelayTargetHostChange={setRelayTargetHost}
            upstreamNode={
              activeUpstreamForward ? (nodeMap.get(activeUpstreamForward.node_id) ?? null) : null
            }
            singlePort={singlePort}
            onSinglePortChange={setSinglePort}
            activePortSpan={activePortSpan}
            defaultStartPort={defaultStartPort}
            hasValidTarget={hasValidTarget}
            singleSug={singleSug}
            isHysteria2={isHysteria2}
            upstreamNetwork={upstreamNetwork}
            effectiveNetwork={effectiveNetwork}
            onNetworkChange={setNetwork}
          />
        ) : (
          <FixedInboundRelayFields
            activeInbound={activeInbound}
            landingNodeName={landingNodeName}
            landingNodeAddress={landingNodeAddress}
            protoLabel={protoLabel}
            inboundPortRange={inboundPortRange}
            candidates={candidates}
            selectedIds={selectedIds}
            ports={ports}
            defaultStartPort={defaultStartPort}
            suggestionMap={suggestionMap}
            isHysteria2={isHysteria2}
            effectiveNetwork={effectiveNetwork}
            onToggleNode={toggleNode}
            onPortChange={(id, val) => setPorts((prev) => ({ ...prev, [id]: val }))}
            onNetworkChange={setNetwork}
          />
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
