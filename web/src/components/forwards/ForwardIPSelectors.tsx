import { useEffect, useMemo, useState } from 'react'
import { AlertTriangle } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import { fmtTime } from '@/lib/format'
import {
  CUSTOM_IP_SENTINEL,
  formatLocalAddrLabel,
  nodeSupportsForwardSendThrough,
} from '@/lib/forwardIp'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'

function formatStaleHint(node?: NodeItem | null): string {
  if (!node?.local_addrs_stale) return ''
  const ts = node.reported_ip_at || node.last_seen_at
  return ts > 0 ? `本机地址快照已过期（上次上报于 ${fmtTime(ts)}）` : '本机地址快照已过期（来自历史缓存）'
}

export function ForwardListenIPField({
  id = 'ff-listen',
  value,
  onChange,
  node,
  error,
}: {
  id?: string
  value: string
  onChange: (next: string) => void
  node: NodeItem | null
  error?: string
}) {
  const [forceCustom, setForceCustom] = useState(false)
  const nodeId = node?.id ?? 0

  useEffect(() => {
    setForceCustom(false)
  }, [nodeId])

  const localAddrs = useMemo(() => node?.local_addrs ?? [], [node])
  const localSet = useMemo(() => new Set(localAddrs.map((a) => a.ip.trim()).filter(Boolean)), [localAddrs])

  const trimmed = value.trim()
  const normalizedPreset = trimmed === '' || trimmed === '[::]' ? '::' : trimmed
  const isPreset = normalizedPreset === '::' || normalizedPreset === '0.0.0.0'
  const isSpecificIP = !isPreset
  const isCustomActive = forceCustom || (!isPreset && !localSet.has(trimmed))
  const selectValue = isCustomActive ? CUSTOM_IP_SENTINEL : normalizedPreset

  const options: SelectOption[] = useMemo(() => {
    const list: SelectOption[] = [
      { value: '::', label: '全部地址（::，默认）' },
      { value: '0.0.0.0', label: '仅 IPv4 全部（0.0.0.0）' },
    ]
    for (const a of localAddrs) {
      if (!a.ip.trim()) continue
      list.push({
        value: a.ip.trim(),
        label: formatLocalAddrLabel(a),
      })
    }
    list.push({ value: CUSTOM_IP_SENTINEL, label: '自定义…' })
    return list
  }, [localAddrs])

  const staleHint = formatStaleHint(node)

  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>入口 IP（监听）</Label>
      <Select
        id={id}
        value={selectValue}
        onChange={(v) => {
          if (v === CUSTOM_IP_SENTINEL) {
            setForceCustom(true)
            if (isPreset || localSet.has(trimmed)) {
              onChange('')
            }
          } else {
            setForceCustom(false)
            onChange(v)
          }
        }}
        options={options}
        placeholder="全部地址（::，默认）"
        ariaLabel="入口 IP（监听）"
        className="w-full"
      />
      {isCustomActive && (
        <Input
          id={`${id}-custom`}
          className="tabular-mono"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="输入本机 IPv4 或 IPv6，例如 203.0.113.10"
          autoComplete="off"
          spellCheck={false}
        />
      )}
      {error ? (
        <p className="m-0 text-[11.5px] text-destructive">{error}</p>
      ) : staleHint ? (
        <p className="m-0 text-[11px] text-warning">{staleHint}</p>
      ) : (
        <p className="m-0 text-[11px] text-muted-foreground">默认 :: 监听全部 IPv4/IPv6 地址</p>
      )}
      {isSpecificIP && !error && (
        <p className="m-0 text-[11px] text-muted-foreground">多跳转发时，上一跳会连接这里选的入口 IP</p>
      )}
    </div>
  )
}

export function ForwardSendThroughField({
  id = 'ff-send-through',
  value,
  onChange,
  node,
  error,
}: {
  id?: string
  value: string
  onChange: (next: string) => void
  node: NodeItem | null
  error?: string
}) {
  const [forceCustom, setForceCustom] = useState(false)
  const nodeId = node?.id ?? 0

  useEffect(() => {
    setForceCustom(false)
  }, [nodeId])

  const localAddrs = useMemo(() => node?.local_addrs ?? [], [node])
  const localSet = useMemo(() => new Set(localAddrs.map((a) => a.ip.trim()).filter(Boolean)), [localAddrs])

  const supported = !node || nodeSupportsForwardSendThrough(node)
  const trimmed = value.trim()
  const isCustomActive = supported && (forceCustom || (trimmed !== '' && !localSet.has(trimmed)))
  const selectValue = !supported ? '' : isCustomActive ? CUSTOM_IP_SENTINEL : trimmed

  const options: SelectOption[] = useMemo(() => {
    const list: SelectOption[] = [{ value: '', label: '自动（系统默认）' }]
    for (const a of localAddrs) {
      if (!a.ip.trim()) continue
      list.push({
        value: a.ip.trim(),
        label: formatLocalAddrLabel(a),
      })
    }
    list.push({ value: CUSTOM_IP_SENTINEL, label: '自定义…' })
    return list
  }, [localAddrs])

  const staleHint = formatStaleHint(node)

  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>出口 IP（源地址）</Label>
      <Select
        id={id}
        value={selectValue}
        disabled={!supported}
        onChange={(v) => {
          if (v === CUSTOM_IP_SENTINEL) {
            setForceCustom(true)
            if (trimmed === '' || localSet.has(trimmed)) {
              onChange('')
            }
          } else {
            setForceCustom(false)
            onChange(v)
          }
        }}
        options={options}
        placeholder={supported ? '自动（系统默认）' : '需 Agent 1.0.3+'}
        ariaLabel="出口 IP（源地址）"
        className="w-full"
      />
      {isCustomActive && (
        <Input
          id={`${id}-custom`}
          className="tabular-mono"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="输入出站源 IPv4 或 IPv6，例如 203.0.113.20"
          autoComplete="off"
          spellCheck={false}
        />
      )}
      {!supported && (
        <div className="flex items-start justify-between gap-2 rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-1.5 text-[11.5px] text-warning">
          <div className="flex items-start gap-1.5">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
            <span>
              需 Agent 1.0.3+ 才支持指定转发出口 IP
              {trimmed ? `（当前历史值 ${trimmed} 下发时将被忽略）` : ''}。
            </span>
          </div>
          {trimmed && (
            <button
              type="button"
              onClick={() => onChange('')}
              className="shrink-0 cursor-pointer underline underline-offset-2 hover:opacity-80"
            >
              清空
            </button>
          )}
        </div>
      )}
      {error ? (
        <p className="m-0 text-[11.5px] text-destructive">{error}</p>
      ) : supported && staleHint ? (
        <p className="m-0 text-[11px] text-warning">{staleHint}</p>
      ) : supported ? (
        <p className="m-0 text-[11px] text-muted-foreground">连接目标地址时绑定的本机源 IP，留空使用系统默认路由</p>
      ) : null}
    </div>
  )
}

export function RelayTargetHostField({
  id = 'ff-relay-target-host',
  value,
  onChange,
  upstreamNode,
}: {
  id?: string
  value: string
  onChange: (next: string) => void
  upstreamNode: NodeItem | null
}) {
  const options: SelectOption[] = useMemo(() => {
    const list: SelectOption[] = [{ value: '', label: '自动' }]
    const seen = new Set<string>()
    const addOpt = (ip: string, label: string) => {
      const k = ip.trim()
      if (!k || seen.has(k)) return
      seen.add(k)
      list.push({ value: k, label })
    }
    for (const a of upstreamNode?.local_addrs ?? []) {
      if (a.scope && a.scope !== 'public') continue
      addOpt(a.ip, formatLocalAddrLabel(a))
    }
    if (upstreamNode?.relay_address?.trim()) {
      addOpt(upstreamNode.relay_address, `${upstreamNode.relay_address.trim()}（中转地址）`)
    }
    if (upstreamNode?.address?.trim()) {
      addOpt(upstreamNode.address, `${upstreamNode.address.trim()}（服务器地址）`)
    }
    const cur = value.trim()
    if (cur && !seen.has(cur)) {
      list.push({ value: cur, label: cur })
    }
    return list
  }, [upstreamNode, value])

  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>连接下一跳的 IP</Label>
      <Select
        id={id}
        value={value.trim()}
        onChange={onChange}
        options={options}
        placeholder="自动"
        ariaLabel="连接下一跳的 IP"
        className="w-full"
      />
      <p className="m-0 text-[11px] text-muted-foreground">选择本服务器连接下一跳服务器的哪个 IP</p>
    </div>
  )
}
