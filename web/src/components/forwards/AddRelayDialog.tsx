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
import { isValidIPLiteral } from '@/lib/forwardIp'
import { getInboundDisplayName, getProtocolMeta } from '@/lib/protocols'
import {
  buildMultiNodeRelayItems,
  buildStandaloneRelayItem,
  reconcileAddRelayIPsOnNodeSwitch,
  type NodeRelayOverride,
} from '@/lib/relayForm'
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

const DEFAULT_NODE_OVERRIDE: NodeRelayOverride = {
  listen: '::',
  sendThrough: '',
  publicPort: '',
}

function validateListenAndSendThrough(
  listen: string,
  sendThrough: string,
  prefix = '',
): { listen?: string; send_through?: string } {
  const errs: { listen?: string; send_through?: string } = {}
  const trimmedListen = listen.trim()
  if (
    trimmedListen &&
    trimmedListen !== '::' &&
    trimmedListen !== '[::]' &&
    trimmedListen !== '0.0.0.0' &&
    !isValidIPLiteral(trimmedListen)
  ) {
    errs.listen = `${prefix}请输入合法的 IPv4 或 IPv6 地址，或选择全部地址 ::`
  }
  const trimmedST = sendThrough.trim()
  if (trimmedST) {
    if (trimmedST === '0.0.0.0' || trimmedST === '::' || trimmedST === '[::]') {
      errs.send_through = `${prefix}出口 IP 不能为 0.0.0.0 或 ::，留空即可使用系统默认`
    } else if (!isValidIPLiteral(trimmedST)) {
      errs.send_through = `${prefix}请输入合法的 IPv4 或 IPv6 单播地址`
    }
  }
  return errs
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

  // Standalone mode state
  const [relayNodeId, setRelayNodeId] = useState<number>(0)
  const [targetType, setTargetType] = useState<RelayTargetType>('inbound')
  const [targetInboundId, setTargetInboundId] = useState<number>(0)
  const [targetForwardId, setTargetForwardId] = useState<number>(0)
  const [relayTargetHost, setRelayTargetHost] = useState<string>('')
  const [name, setName] = useState<string>('')
  const [listen, setListen] = useState<string>('::')
  const [sendThrough, setSendThrough] = useState<string>('')
  const [singlePort, setSinglePort] = useState<string>('')
  const [publicPort, setPublicPort] = useState<string>('')

  // Fixed-inbound mode state (multi-node select)
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set())
  const [ports, setPorts] = useState<Record<number, string>>({})
  const [nodeOverrides, setNodeOverrides] = useState<Record<number, NodeRelayOverride>>({})

  // Shared state
  const [network, setNetwork] = useState<RelayNetworkOption>('tcp')
  const [enabled, setEnabled] = useState<boolean>(true)
  const [healthCheck, setHealthCheck] = useState<boolean>(true)
  const [connLog, setConnLog] = useState<boolean>(false)
  const [remark, setRemark] = useState<string>('')
  const [errorMsg, setErrorMsg] = useState('')
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})

  const selectedRelayNode = useMemo(
    () => (relayNodeId > 0 ? (nodeMap.get(relayNodeId) ?? null) : null),
    [nodeMap, relayNodeId],
  )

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
        badge: sameNode ? '同服务器不可选' : tooLong ? '已达 5 跳上限' : undefined,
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
    relayTargetHost,
    name,
    listen,
    sendThrough,
    singlePort,
    publicPort,
    selectedIds,
    ports,
    nodeOverrides,
    network,
    enabled,
    healthCheck,
    connLog,
    remark,
  })

  // Reset on open
  useEffect(() => {
    if (!open) return
    setErrorMsg('')
    setFieldErrors({})
    setName('')
    setListen('::')
    setSendThrough('')
    setPublicPort('')
    setEnabled(true)
    setHealthCheck(true)
    setConnLog(false)
    setRemark('')
    setNodeOverrides({})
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

  const handleRelayNodeChange = (nextNodeId: number) => {
    setRelayNodeId(nextNodeId)
    setSinglePort('')
    const nextNode = nodeMap.get(nextNodeId) ?? null
    const reconciled = reconcileAddRelayIPsOnNodeSwitch(listen, sendThrough, nextNode)
    setListen(reconciled.listen)
    setSendThrough(reconciled.sendThrough)
    setFieldErrors((prev) => {
      if (!prev.listen && !prev.send_through && !prev.port) return prev
      const next = { ...prev }
      delete next.listen
      delete next.send_through
      delete next.port
      return next
    })
  }

  const toggleNode = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const handleNodeOverrideChange = (id: number, patch: Partial<NodeRelayOverride>) => {
    setNodeOverrides((prev) => {
      const cur = prev[id] ?? DEFAULT_NODE_OVERRIDE
      return { ...prev, [id]: { ...cur, ...patch } }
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
        setErrorMsg('请选择转发服务器')
        return
      }
      const nextErrors: Record<string, string> = {}
      if (Array.from(name.trim()).length > 100) {
        nextErrors.name = '名称不能超过 100 个字符'
      }
      const ipErrs = validateListenAndSendThrough(listen, sendThrough)
      if (ipErrs.listen) nextErrors.listen = ipErrs.listen
      if (ipErrs.send_through) nextErrors.send_through = ipErrs.send_through

      const rawPort = singlePort.trim()
      const pNum = rawPort === '' ? 0 : Number(rawPort)
      if (!Number.isInteger(pNum) || pNum < 0 || pNum > 65535) {
        nextErrors.port = '监听端口须为留空/0（自动）或 1–65535 的整数'
      } else if (activePortSpan > 0 && pNum > 0 && pNum + activePortSpan - 1 > 65535) {
        const maxStart = 65535 - activePortSpan + 1
        nextErrors.port = `起始端口 ${pNum} 加上跨度 ${activePortSpan} 超出 65535（最大起点 ${maxStart}）`
      }

      const rawPublicPort = publicPort.trim()
      const ppNum = rawPublicPort === '' ? 0 : Number(rawPublicPort)
      if (!Number.isInteger(ppNum) || ppNum < 0 || ppNum > 65535) {
        nextErrors.public_port = '对外端口须为留空/0 或 1–65535 的整数'
      } else if (activePortSpan > 0 && ppNum > 0 && ppNum + activePortSpan - 1 > 65535) {
        const maxStart = 65535 - activePortSpan + 1
        nextErrors.public_port = `对外起始端口 ${ppNum} 加上跨度 ${activePortSpan} 超出 65535（最大起点 ${maxStart}）`
      }

      setFieldErrors(nextErrors)
      if (Object.keys(nextErrors).length > 0) {
        setErrorMsg('')
        return
      }

      const item = buildStandaloneRelayItem({
        nodeId: relayNodeId,
        port: pNum,
        publicPort: ppNum,
        name,
        listen,
        sendThrough,
        network: effectiveNetwork,
        enabled,
        healthCheck,
        connLog,
        remark,
        relayTargetHost: targetType === 'forward' ? relayTargetHost : '',
      })

      if (targetType === 'forward') {
        if (!activeUpstreamForward) {
          setErrorMsg('请选择目标转发')
          return
        }
        setErrorMsg('')
        try {
          const created = await createChainedRelaysMut.mutateAsync({ items: [item] })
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
        const created = await createInboundRelaysMut.mutateAsync({ items: [item] })
        toast.success(`已创建转发至「${getInboundDisplayName(activeInbound)}」`)
        if (created.warnings.length > 0) {
          toast.warning(created.warnings.join('；'))
        }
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
      setErrorMsg('请至少选择一台转发服务器')
      return
    }
    const nodeInputs: Array<{
      nodeId: number
      port: number
      publicPort: number
      listen: string
      sendThrough: string
    }> = []
    for (const cn of picked) {
      const rawPort = (ports[cn.id] ?? '').trim()
      const pNum = rawPort === '' ? 0 : Number(rawPort)
      if (!Number.isInteger(pNum) || pNum < 0 || pNum > 65535) {
        setErrorMsg(`服务器「${cn.name}」的监听端口须为 0（自动）或 1–65535 的整数`)
        return
      }
      if (inboundPortRange && pNum > 0 && pNum + inboundPortRange.span - 1 > 65535) {
        const maxStart = 65535 - inboundPortRange.span + 1
        setErrorMsg(
          `服务器「${cn.name}」的起始端口 ${pNum} 加上跨度 ${inboundPortRange.span} 超出 65535（最大起点 ${maxStart}）`,
        )
        return
      }
      const ov = nodeOverrides[cn.id] ?? DEFAULT_NODE_OVERRIDE
      const ipErrs = validateListenAndSendThrough(ov.listen, ov.sendThrough, `服务器「${cn.name}」：`)
      if (ipErrs.listen) {
        setErrorMsg(ipErrs.listen)
        return
      }
      if (ipErrs.send_through) {
        setErrorMsg(ipErrs.send_through)
        return
      }
      const rawPP = ov.publicPort.trim()
      const ppNum = rawPP === '' ? 0 : Number(rawPP)
      if (!Number.isInteger(ppNum) || ppNum < 0 || ppNum > 65535) {
        setErrorMsg(`服务器「${cn.name}」的对外端口须为留空/0 或 1–65535 的整数`)
        return
      }
      if (inboundPortRange && ppNum > 0 && ppNum + inboundPortRange.span - 1 > 65535) {
        const maxStart = 65535 - inboundPortRange.span + 1
        setErrorMsg(
          `服务器「${cn.name}」的对外起始端口 ${ppNum} 加上跨度 ${inboundPortRange.span} 超出 65535（最大起点 ${maxStart}）`,
        )
        return
      }
      nodeInputs.push({
        nodeId: cn.id,
        port: pNum,
        publicPort: ppNum,
        listen: ov.listen,
        sendThrough: ov.sendThrough,
      })
    }
    const items = buildMultiNodeRelayItems(nodeInputs, {
      network: effectiveNetwork,
      enabled,
      healthCheck,
      connLog,
      remark,
    })
    setErrorMsg('')
    try {
      const created = await createInboundRelaysMut.mutateAsync({ items })
      toast.success(`已为「${getInboundDisplayName(activeInbound)}」创建 ${items.length} 条转发`)
      if (created.warnings.length > 0) {
        toast.warning(created.warnings.join('；'))
      }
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
      <form
        id="add-relay-form"
        onSubmit={handleSubmit}
        className={isStandalone ? 'grid grid-cols-1 gap-4 sm:grid-cols-2' : 'flex flex-col gap-4'}
        noValidate
      >
        {errorMsg && (
          <div
            className={
              isStandalone
                ? 'sm:col-span-2 rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive'
                : 'rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive'
            }
          >
            {errorMsg}
          </div>
        )}

        {isStandalone ? (
          <StandaloneRelayFields
            nodes={nodes}
            nodeMap={nodeMap}
            relayNodeId={relayNodeId}
            onRelayNodeIdChange={handleRelayNodeChange}
            selectedNode={selectedRelayNode}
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
            name={name}
            onNameChange={setName}
            listen={listen}
            onListenChange={setListen}
            sendThrough={sendThrough}
            onSendThroughChange={setSendThrough}
            singlePort={singlePort}
            onSinglePortChange={setSinglePort}
            publicPort={publicPort}
            onPublicPortChange={setPublicPort}
            activePortSpan={activePortSpan}
            defaultStartPort={defaultStartPort}
            hasValidTarget={hasValidTarget}
            singleSug={singleSug}
            isHysteria2={isHysteria2}
            upstreamNetwork={upstreamNetwork}
            effectiveNetwork={effectiveNetwork}
            onNetworkChange={setNetwork}
            enabled={enabled}
            onEnabledChange={setEnabled}
            healthCheck={healthCheck}
            onHealthCheckChange={setHealthCheck}
            connLog={connLog}
            onConnLogChange={setConnLog}
            remark={remark}
            onRemarkChange={setRemark}
            errors={fieldErrors}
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
            nodeOverrides={nodeOverrides}
            defaultStartPort={defaultStartPort}
            suggestionMap={suggestionMap}
            isHysteria2={isHysteria2}
            effectiveNetwork={effectiveNetwork}
            enabled={enabled}
            onEnabledChange={setEnabled}
            healthCheck={healthCheck}
            onHealthCheckChange={setHealthCheck}
            connLog={connLog}
            onConnLogChange={setConnLog}
            remark={remark}
            onRemarkChange={setRemark}
            onToggleNode={toggleNode}
            onPortChange={(id, val) => setPorts((prev) => ({ ...prev, [id]: val }))}
            onNodeOverrideChange={handleNodeOverrideChange}
            onNetworkChange={setNetwork}
          />
        )}
      </form>
    </Dialog>
  )
}
