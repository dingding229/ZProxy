import { AlertTriangle } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Forward, ForwardNetwork } from '@/api/types'
import {
  formatForwardNetwork,
  formatForwardTargetChain,
  normalizeRelayNetwork,
} from '@/lib/relays'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import {
  ForwardListenIPField,
  ForwardSendThroughField,
  RelayTargetHostField,
} from './ForwardIPSelectors'
import { RelayNetworkPicker, type RelayNetworkOption } from './RelayNetworkPicker'

export function ForwardToggleRow({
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
      <div title={disabled ? disabledTitle : undefined}>
        <Switch checked={checked} disabled={disabled} onChange={onChange} aria-label={title} />
      </div>
    </div>
  )
}

export function ForwardRelayFormFields({
  existing,
  selectedNode,
  relayTargetType,
  onRelayTargetTypeChange,
  relayTargetInboundId,
  onRelayTargetInboundIdChange,
  relayInboundOptions,
  relayTargetForwardId,
  onRelayTargetForwardIdChange,
  relayUpstreamForwardOptions,
  relayTargetHost,
  onRelayTargetHostChange,
  upstreamNode,
  name,
  onNameChange,
  listen,
  onListenChange,
  sendThrough,
  onSendThroughChange,
  port,
  onPortChange,
  publicPort,
  onPublicPortChange,
  relayRangeSpan,
  network,
  onNetworkChange,
  isHysteria2Relay,
  upstreamNetworkForEdit,
  enabled,
  onEnabledChange,
  healthCheck,
  onHealthCheckChange,
  connLog,
  onConnLogChange,
  remark,
  onRemarkChange,
  errors,
}: {
  existing?: Forward | null
  selectedNode: NodeItem | null
  relayTargetType: 'inbound' | 'forward'
  onRelayTargetTypeChange: (v: 'inbound' | 'forward') => void
  relayTargetInboundId: number
  onRelayTargetInboundIdChange: (v: number) => void
  relayInboundOptions: Array<{ value: string; label: string }>
  relayTargetForwardId: number
  onRelayTargetForwardIdChange: (v: number) => void
  relayUpstreamForwardOptions: Array<{
    value: string
    label: string
    disabled?: boolean
    badge?: string
  }>
  relayTargetHost: string
  onRelayTargetHostChange: (v: string) => void
  upstreamNode: NodeItem | null
  name: string
  onNameChange: (v: string) => void
  listen: string
  onListenChange: (v: string) => void
  sendThrough: string
  onSendThroughChange: (v: string) => void
  port: string
  onPortChange: (v: string) => void
  publicPort: string
  onPublicPortChange: (v: string) => void
  relayRangeSpan: number
  network: ForwardNetwork
  onNetworkChange: (v: ForwardNetwork) => void
  isHysteria2Relay: boolean
  upstreamNetworkForEdit: RelayNetworkOption | null
  enabled: boolean
  onEnabledChange: (v: boolean) => void
  healthCheck: boolean
  onHealthCheckChange: (v: boolean) => void
  connLog: boolean
  onConnLogChange: (v: boolean) => void
  remark: string
  onRemarkChange: (v: string) => void
  errors: Record<string, string>
}) {
  const parsedRelayPort = Number(port)
  const relayComputedEnd =
    relayRangeSpan > 0 && Number.isInteger(parsedRelayPort) && parsedRelayPort >= 1
      ? parsedRelayPort + relayRangeSpan - 1
      : 0

  return (
    <>
      <div className="sm:col-span-2 flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2.5 text-[12px] leading-relaxed text-primary-ink">
        <AlertTriangle className="mt-0.5 size-4 shrink-0" />
        <div>
          <div>
            转发节点 <strong>{existing?.node_name}</strong> → 当前链路{' '}
            <strong>{existing ? formatForwardTargetChain(existing) : '—'}</strong>
            （当前协议{' '}
            <span className="tabular-mono">
              {formatForwardNetwork(existing?.network ?? 'tcp')}
            </span>
            ）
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
            onChange={(v) => onRelayTargetTypeChange(v as 'inbound' | 'forward')}
            items={[
              { value: 'inbound', label: '入站' },
              { value: 'forward', label: '已有转发' },
            ]}
          />
        </div>
        {relayTargetType === 'inbound' ? (
          <Select
            value={relayTargetInboundId ? String(relayTargetInboundId) : ''}
            onChange={(v) => onRelayTargetInboundIdChange(Number(v))}
            options={relayInboundOptions}
            placeholder="选择目标入站"
            ariaLabel="选择目标入站"
            className="w-full"
          />
        ) : (
          <>
            <Select
              value={relayTargetForwardId ? String(relayTargetForwardId) : ''}
              onChange={(v) => onRelayTargetForwardIdChange(Number(v))}
              options={relayUpstreamForwardOptions}
              placeholder="选择上游转发"
              ariaLabel="选择上游转发"
              className="w-full"
            />
            {relayTargetForwardId > 0 && (
              <RelayTargetHostField
                id="ff-relay-target-host"
                value={relayTargetHost}
                onChange={onRelayTargetHostChange}
                upstreamNode={upstreamNode}
              />
            )}
          </>
        )}
      </div>

      <div className="sm:col-span-2 flex flex-col gap-1.5">
        <Label htmlFor="ff-name">名称</Label>
        <Input
          id="ff-name"
          value={name}
          onChange={(e) => onNameChange(e.target.value)}
          placeholder="例如：香港-2 → 东京-1 · VLESS"
        />
        {errors.name && <p className="text-[12px] text-destructive">{errors.name}</p>}
      </div>

      <ForwardListenIPField
        id="ff-listen"
        value={listen}
        onChange={onListenChange}
        node={selectedNode}
        error={errors.listen}
      />

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ff-port">{relayRangeSpan > 0 ? '起始端口' : '监听端口'}</Label>
        <Input
          id="ff-port"
          type="number"
          min={1}
          max={relayRangeSpan > 0 ? 65535 - relayRangeSpan + 1 : 65535}
          className="tabular-mono"
          value={port}
          onChange={(e) => onPortChange(e.target.value)}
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
        <ForwardSendThroughField
          id="ff-send-through"
          value={sendThrough}
          onChange={onSendThroughChange}
          node={selectedNode}
          error={errors.send_through}
        />
      </div>

      <div className="sm:col-span-2">
        <RelayNetworkPicker
          isHysteria2={isHysteria2Relay}
          upstreamNetwork={upstreamNetworkForEdit}
          value={normalizeRelayNetwork(network)}
          onChange={(next) => onNetworkChange(next)}
          name="ff-relay-network"
        />
      </div>

      <div className="sm:col-span-2 flex flex-col gap-2.5">
        <ForwardToggleRow
          title="启用该转发"
          description="停用后将暂停转发并从用户订阅中隐藏"
          checked={enabled}
          onChange={onEnabledChange}
        />
        <ForwardToggleRow
          title="启用健康检查"
          description="每 10 秒探测落地入站可达性与延迟（默认开启）"
          checked={healthCheck}
          onChange={onHealthCheckChange}
        />
        <ForwardToggleRow
          title="记录连接日志"
          description="开启后记录经本转发的新建连接来源 IP"
          checked={connLog}
          onChange={onConnLogChange}
        />
      </div>

      <div className="sm:col-span-2">
        <details
          open={Boolean(errors.public_port || publicPort.trim())}
          className="rounded-[8px] border border-border bg-muted px-3 py-2.5"
        >
          <summary className="flex cursor-pointer list-none items-center justify-between text-[13px] font-semibold text-foreground-secondary">
            <span>高级选项（对外端口映射）</span>
            <span className="tabular-mono text-[12px] font-normal text-muted-foreground">
              {publicPort.trim() ? `对外 :${publicPort.trim()}` : '与监听端口相同'} ▾
            </span>
          </summary>
          <div className="mt-2.5 flex flex-col gap-1.5 border-t border-border pt-2.5">
            <Label htmlFor="ff-relay-public-port">对外端口（端口映射，可选）</Label>
            <Input
              id="ff-relay-public-port"
              type="number"
              min={0}
              max={65535}
              placeholder="留空或填 0 表示与监听端口相同"
              className="tabular-mono"
              value={publicPort}
              onChange={(e) => onPublicPortChange(e.target.value)}
            />
            {errors.public_port ? (
              <p className="text-[12px] text-destructive">{errors.public_port}</p>
            ) : (
              <p className="text-[11px] text-muted-foreground">
                用于 IPLC / NAT 端口映射：客户端订阅与未配置中转地址的下游转发连此端口，Agent 仍监听上面的真实端口。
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
          onChange={(e) => onRemarkChange(e.target.value)}
          placeholder="用途说明…"
        />
      </div>
    </>
  )
}
