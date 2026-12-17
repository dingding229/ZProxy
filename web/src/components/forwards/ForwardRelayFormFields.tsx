import type { ReactNode } from 'react'
import { AlertTriangle } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Forward, ForwardNetwork } from '@/api/types'
import {
  formatForwardNetwork,
  formatForwardTargetChain,
  normalizeRelayNetwork,
} from '@/lib/relays'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { RelayTargetHostField } from './ForwardIPSelectors'
import { ForwardRelayCommonFields, ForwardToggleRow } from './ForwardRelayCommonFields'
import type { RelayNetworkOption } from './RelayNetworkPicker'

export { ForwardToggleRow }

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
  slotBeforeAdvanced,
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
  slotBeforeAdvanced?: ReactNode
}) {
  return (
    <>
      <div className="sm:col-span-2 flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2.5 text-[12px] leading-relaxed text-primary-ink">
        <AlertTriangle className="mt-0.5 size-4 shrink-0" />
        <div>
          <div>
            转发服务器 <strong>{existing?.node_name}</strong> → 当前链路{' '}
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

      <ForwardRelayCommonFields
        idPrefix="ff"
        node={selectedNode}
        excludeForwardId={existing?.id}
        name={name}
        onNameChange={onNameChange}
        listen={listen}
        onListenChange={onListenChange}
        sendThrough={sendThrough}
        onSendThroughChange={onSendThroughChange}
        port={port}
        onPortChange={onPortChange}
        portSpan={relayRangeSpan}
        publicPort={publicPort}
        onPublicPortChange={onPublicPortChange}
        network={normalizeRelayNetwork(network)}
        onNetworkChange={(next) => onNetworkChange(next)}
        isHysteria2={isHysteria2Relay}
        upstreamNetwork={upstreamNetworkForEdit}
        enabled={enabled}
        onEnabledChange={onEnabledChange}
        healthCheck={healthCheck}
        onHealthCheckChange={onHealthCheckChange}
        connLog={connLog}
        onConnLogChange={onConnLogChange}
        remark={remark}
        onRemarkChange={onRemarkChange}
        errors={errors}
        slotBeforeAdvanced={slotBeforeAdvanced}
      />
    </>
  )
}
