import { useMemo, useState } from 'react'
import { AlertTriangle, Info } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'

const MANUAL_SENTINEL = '__manual__'
const CAP_DUAL_SEND_THROUGH = 'outbound.send_through_dual.v1'

function SingleFamilySelector({
  id,
  label,
  family,
  value,
  onChange,
  selectedNode,
  disabled,
  placeholder,
}: {
  id: string
  label: string
  family: 'ipv4' | 'ipv6'
  value: string
  onChange: (next: string) => void
  selectedNode: NodeItem | null
  disabled: boolean
  placeholder: string
}) {
  const [forceManual, setForceManual] = useState(false)

  const reported = useMemo(
    () => (selectedNode?.local_addrs ?? []).filter((a) => a.family === family),
    [selectedNode, family],
  )
  const reportedSet = useMemo(() => new Set(reported.map((a) => a.ip)), [reported])

  const isManualActive = !disabled && (forceManual || (value.trim() !== '' && !reportedSet.has(value.trim())))

  const selectValue = disabled
    ? ''
    : isManualActive
      ? MANUAL_SENTINEL
      : value.trim()

  const options: SelectOption[] = useMemo(() => {
    const list: SelectOption[] = [{ value: '', label: '系统默认' }]
    for (const a of reported) {
      const scopeLabel = a.scope === 'public' ? '公网' : '私网'
      list.push({
        value: a.ip,
        label: `${a.ip} (${a.iface || '—'} · ${scopeLabel})`,
      })
    }
    list.push({ value: MANUAL_SENTINEL, label: '手动输入…' })
    return list
  }, [reported])

  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Select
        value={selectValue}
        disabled={disabled}
        onChange={(v) => {
          if (v === MANUAL_SENTINEL) {
            setForceManual(true)
            if (reportedSet.has(value.trim())) {
              onChange('')
            }
          } else {
            setForceManual(false)
            onChange(v)
          }
        }}
        options={options}
        placeholder="系统默认"
      />
      {isManualActive && (
        <Input
          id={id}
          className="tabular-mono"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          autoComplete="off"
          spellCheck={false}
        />
      )}
    </div>
  )
}

export function SendThroughFields({
  outboundType,
  selectedNode,
  sendThroughV4,
  onSendThroughV4Change,
  sendThroughV6,
  onSendThroughV6Change,
}: {
  outboundType: 'direct' | 'socks5' | 'http'
  selectedNode: NodeItem | null
  sendThroughV4: string
  onSendThroughV4Change: (v: string) => void
  sendThroughV6: string
  onSendThroughV6Change: (v: string) => void
}) {
  const isGlobal = !selectedNode
  const isProxyType = outboundType === 'socks5' || outboundType === 'http'
  const hasReportedAddrs = Boolean(selectedNode && (selectedNode.local_addrs?.length ?? 0) > 0)
  const supportsDual = Boolean(selectedNode?.capabilities?.includes(CAP_DUAL_SEND_THROUGH))
  const isProxyUnsupportedOnNode = !isGlobal && isProxyType && !supportsDual
  const isDisabled = isGlobal || isProxyUnsupportedOnNode
  const hasV4 = sendThroughV4.trim() !== ''
  const hasV6 = sendThroughV6.trim() !== ''
  const hasGlobalLegacyIP = isGlobal && (hasV4 || hasV6)
  const hasUnsupportedProxyLegacyIP = isProxyUnsupportedOnNode && (hasV4 || hasV6)

  return (
    <div className="flex flex-col gap-2.5 sm:col-span-2">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <SingleFamilySelector
          id="ob-send-through-v4"
          label="IPv4 出口（可选）"
          family="ipv4"
          value={sendThroughV4}
          onChange={onSendThroughV4Change}
          selectedNode={selectedNode}
          disabled={isDisabled}
          placeholder="例如：203.0.113.10 或 10.0.0.5"
        />
        <SingleFamilySelector
          id="ob-send-through-v6"
          label="IPv6 出口（可选）"
          family="ipv6"
          value={sendThroughV6}
          onChange={onSendThroughV6Change}
          selectedNode={selectedNode}
          disabled={isDisabled}
          placeholder="例如：2001:db8::1"
        />
      </div>

      {isGlobal && !hasGlobalLegacyIP && (
        <div className="flex items-start gap-2 rounded-[6px] border border-border bg-muted/50 px-2.5 py-2 text-[11.5px] text-muted-foreground">
          <Info className="mt-0.5 size-3.5 shrink-0" />
          <span>
            全局出站适用于所有服务器，因各服务器网卡 IP 不同，仅可使用「系统默认」；如需指定出口 IP，请在上方选择具体服务器。
          </span>
        </div>
      )}

      {hasGlobalLegacyIP && (
        <div className="flex items-start justify-between gap-2 rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-2 text-[11.5px] text-warning">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
            <span>
              当前全局出站保留了历史手动出口 IP（
              {[hasV4 ? `IPv4: ${sendThroughV4.trim()}` : '', hasV6 ? `IPv6: ${sendThroughV6.trim()}` : '']
                .filter(Boolean)
                .join('，')}
              ），但并非所有服务器都拥有该地址，可能导致部分服务器建连失败，建议清空或改为绑定具体服务器。
            </span>
          </div>
          <button
            type="button"
            onClick={() => {
              onSendThroughV4Change('')
              onSendThroughV6Change('')
            }}
            className="shrink-0 cursor-pointer underline underline-offset-2 hover:opacity-80"
          >
            清空
          </button>
        </div>
      )}

      {isProxyUnsupportedOnNode && (
        <div className="flex items-start justify-between gap-2 rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-2 text-[11.5px] text-warning">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
            <span>
              该服务器 Agent 需升级到 1.0.2 才生效（当前版本不支持为{' '}
              {outboundType === 'socks5' ? 'SOCKS5' : 'HTTP'} 出站指定出口源地址
              {hasUnsupportedProxyLegacyIP
                ? `；已配置的地址（${[hasV4 ? `IPv4: ${sendThroughV4.trim()}` : '', hasV6 ? `IPv6: ${sendThroughV6.trim()}` : ''].filter(Boolean).join('，')}）下发时会被忽略`
                : '，已禁止选择'}
              ）。
            </span>
          </div>
          {hasUnsupportedProxyLegacyIP && (
            <button
              type="button"
              onClick={() => {
                onSendThroughV4Change('')
                onSendThroughV6Change('')
              }}
              className="shrink-0 cursor-pointer underline underline-offset-2 hover:opacity-80"
            >
              清空
            </button>
          )}
        </div>
      )}

      {!isGlobal && !isProxyUnsupportedOnNode && !hasReportedAddrs && (
        <p className="m-0 text-[11.5px] text-muted-foreground">
          该服务器 Agent 未上报本机地址（服务器离线或 Agent 版本较低），可选择「手动输入…」。
        </p>
      )}

      {!isGlobal && outboundType === 'direct' && !supportsDual && hasV6 && (
        <div className="flex items-start gap-2 rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-2 text-[11.5px] text-warning">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
          <span>
            该服务器 Agent 需升级到 1.0.2 才生效：旧版 Agent 仅支持单个直连出口源地址（当前下发优先 IPv4，升级 Agent 后 IPv6 出口将自动同时生效）。
          </span>
        </div>
      )}
    </div>
  )
}
