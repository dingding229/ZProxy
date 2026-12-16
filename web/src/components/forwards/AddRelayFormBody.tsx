import { ArrowLeftRight } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Forward, Inbound } from '@/api/types'
import { formatInboundListen, getInboundDisplayName } from '@/lib/protocols'
import type { NodeRelayOverride } from '@/lib/relayForm'
import { formatPortRange } from '@/lib/relays'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import {
  ForwardListenIPField,
  ForwardSendThroughField,
  RelayTargetHostField,
} from './ForwardIPSelectors'
import {
  ForwardPublicPortField,
  ForwardRelayCommonFields,
  ForwardRelayRemarkField,
  ForwardRelayToggleGroup,
} from './ForwardRelayCommonFields'
import { RelayNetworkPicker, type RelayNetworkOption } from './RelayNetworkPicker'

export type RelayTargetType = 'inbound' | 'forward'

export interface PortSuggestionEntry {
  port: number
  portEnd?: number
  conflictAvoided: boolean
}

export interface UpstreamForwardOption {
  forward: Forward
  value: string
  label: string
  disabled: boolean
  badge?: string
}

export function StandaloneRelayFields({
  nodes,
  nodeMap,
  relayNodeId,
  onRelayNodeIdChange,
  selectedNode,
  targetType,
  onTargetTypeChange,
  availableInbounds,
  targetInboundId,
  onTargetInboundIdChange,
  upstreamForwardOptions,
  targetForwardId,
  onTargetForwardIdChange,
  relayTargetHost,
  onRelayTargetHostChange,
  upstreamNode,
  name,
  onNameChange,
  listen,
  onListenChange,
  sendThrough,
  onSendThroughChange,
  singlePort,
  onSinglePortChange,
  publicPort,
  onPublicPortChange,
  activePortSpan,
  defaultStartPort,
  hasValidTarget,
  singleSug,
  isHysteria2,
  upstreamNetwork,
  effectiveNetwork,
  onNetworkChange,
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
  nodes: NodeItem[]
  nodeMap: Map<number, NodeItem>
  relayNodeId: number
  onRelayNodeIdChange: (id: number) => void
  selectedNode: NodeItem | null
  targetType: RelayTargetType
  onTargetTypeChange: (t: RelayTargetType) => void
  availableInbounds: Inbound[]
  targetInboundId: number
  onTargetInboundIdChange: (id: number) => void
  upstreamForwardOptions: UpstreamForwardOption[]
  targetForwardId: number
  onTargetForwardIdChange: (id: number) => void
  relayTargetHost: string
  onRelayTargetHostChange: (v: string) => void
  upstreamNode: NodeItem | null
  name: string
  onNameChange: (v: string) => void
  listen: string
  onListenChange: (v: string) => void
  sendThrough: string
  onSendThroughChange: (v: string) => void
  singlePort: string
  onSinglePortChange: (v: string) => void
  publicPort: string
  onPublicPortChange: (v: string) => void
  activePortSpan: number
  defaultStartPort: number
  hasValidTarget: boolean
  singleSug?: PortSuggestionEntry
  isHysteria2: boolean
  upstreamNetwork: RelayNetworkOption | null
  effectiveNetwork: RelayNetworkOption
  onNetworkChange: (v: RelayNetworkOption) => void
  enabled: boolean
  onEnabledChange: (v: boolean) => void
  healthCheck: boolean
  onHealthCheckChange: (v: boolean) => void
  connLog: boolean
  onConnLogChange: (v: boolean) => void
  remark: string
  onRemarkChange: (v: string) => void
  errors?: Record<string, string>
}) {
  const portPlaceholder = singleSug
    ? `建议 ${singleSug.port}`
    : hasValidTarget
      ? `默认 ${defaultStartPort}`
      : '留空自动分配'
  const portHint = singleSug?.conflictAvoided
    ? `原端口被占用，已顺延建议至 ${singleSug.port}`
    : '范围 1–65535；留空或填 0 由主控自动分配空闲端口'

  return (
    <>
      {/* 1. 转发节点 */}
      <div className="sm:col-span-2 flex flex-col gap-1.5">
        <Label>转发服务器</Label>
        <Select
          value={relayNodeId ? String(relayNodeId) : ''}
          onChange={(v) => onRelayNodeIdChange(Number(v))}
          options={nodes.map((n) => ({
            value: String(n.id),
            label: n.online ? `${n.name}（${n.address}）` : `${n.name}（离线 · ${n.address}）`,
          }))}
          placeholder="选择承载转发监听的服务器"
          ariaLabel="选择转发服务器"
          className="w-full"
        />
      </div>

      {/* 2. 转发目标类型 + 具体目标 */}
      <div className="sm:col-span-2 flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Label>转发目标</Label>
          <SegmentedControl
            value={targetType}
            onChange={(v) => onTargetTypeChange(v as RelayTargetType)}
            items={[
              { value: 'inbound', label: '入站' },
              { value: 'forward', label: '已有转发' },
            ]}
          />
        </div>

        {targetType === 'inbound' ? (
          availableInbounds.length === 0 ? (
            <div className="rounded-[8px] border border-border bg-muted px-3 py-3 text-[12px] text-muted-foreground">
              暂无可转发的目标入站（目标入站不能位于转发服务器自身）
            </div>
          ) : (
            <Select
              value={targetInboundId ? String(targetInboundId) : ''}
              onChange={(v) => onTargetInboundIdChange(Number(v))}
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
              onChange={(v) => onTargetForwardIdChange(Number(v))}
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
                相邻两跳不能在同一服务器上（同服务器选项已禁用），且总跳数上限为 5 跳。
              </p>
            )}
            {targetForwardId > 0 && (
              <RelayTargetHostField
                id="rp-relay-target-host"
                value={relayTargetHost}
                onChange={onRelayTargetHostChange}
                upstreamNode={upstreamNode}
              />
            )}
          </>
        )}
      </div>

      {/* 3. 与编辑转发对齐的公共字段组 */}
      <ForwardRelayCommonFields
        idPrefix="rp"
        node={selectedNode}
        name={name}
        onNameChange={onNameChange}
        nameOptional
        listen={listen}
        onListenChange={onListenChange}
        sendThrough={sendThrough}
        onSendThroughChange={onSendThroughChange}
        port={singlePort}
        onPortChange={onSinglePortChange}
        allowAutoPort
        portPlaceholder={portPlaceholder}
        portHint={portHint}
        portSpan={activePortSpan}
        publicPort={publicPort}
        onPublicPortChange={onPublicPortChange}
        network={effectiveNetwork}
        onNetworkChange={onNetworkChange}
        networkRadioName="add-relay-network"
        isHysteria2={isHysteria2}
        upstreamNetwork={upstreamNetwork}
        enabled={enabled}
        onEnabledChange={onEnabledChange}
        healthCheck={healthCheck}
        onHealthCheckChange={onHealthCheckChange}
        connLog={connLog}
        onConnLogChange={onConnLogChange}
        remark={remark}
        onRemarkChange={onRemarkChange}
        errors={errors}
      />
    </>
  )
}

function summarizeNodeOverride(ov?: NodeRelayOverride): string {
  if (!ov) return '默认'
  const parts: string[] = []
  const l = ov.listen.trim()
  if (l && l !== '::') parts.push(`入口 ${l}`)
  const st = ov.sendThrough.trim()
  if (st) parts.push(`出口 ${st}`)
  const pp = ov.publicPort.trim()
  if (pp && pp !== '0') parts.push(`对外 :${pp}`)
  return parts.length > 0 ? parts.join(' · ') : '默认'
}

export function FixedInboundRelayFields({
  activeInbound,
  landingNodeName,
  landingNodeAddress,
  protoLabel,
  inboundPortRange,
  candidates,
  selectedIds,
  ports,
  nodeOverrides,
  defaultStartPort,
  suggestionMap,
  isHysteria2,
  effectiveNetwork,
  enabled,
  onEnabledChange,
  healthCheck,
  onHealthCheckChange,
  connLog,
  onConnLogChange,
  remark,
  onRemarkChange,
  onToggleNode,
  onPortChange,
  onNodeOverrideChange,
  onNetworkChange,
}: {
  activeInbound: Inbound | null
  landingNodeName: string
  landingNodeAddress?: string
  protoLabel: string
  inboundPortRange: { start: number; end: number; span: number } | null
  candidates: NodeItem[]
  selectedIds: Set<number>
  ports: Record<number, string>
  nodeOverrides: Record<number, NodeRelayOverride>
  defaultStartPort: number
  suggestionMap: Map<number, PortSuggestionEntry>
  isHysteria2: boolean
  effectiveNetwork: RelayNetworkOption
  enabled: boolean
  onEnabledChange: (v: boolean) => void
  healthCheck: boolean
  onHealthCheckChange: (v: boolean) => void
  connLog: boolean
  onConnLogChange: (v: boolean) => void
  remark: string
  onRemarkChange: (v: string) => void
  onToggleNode: (id: number) => void
  onPortChange: (id: number, val: string) => void
  onNodeOverrideChange: (id: number, patch: Partial<NodeRelayOverride>) => void
  onNetworkChange: (v: RelayNetworkOption) => void
}) {
  return (
    <>
      <div className="flex items-start gap-2.5 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2.5 text-[12px] leading-relaxed text-primary-ink">
        <ArrowLeftRight className="mt-0.5 size-4 shrink-0" />
        <div className="min-w-0">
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
          {landingNodeAddress && (
            <div className="mt-0.5 opacity-85">
              锁定目标{' '}
              <span className="tabular-mono">
                {landingNodeAddress}:
                {inboundPortRange
                  ? `${inboundPortRange.start}–${inboundPortRange.end}`
                  : activeInbound?.port}
              </span>
            </div>
          )}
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
            ? '选择转发服务器（可多选，逐个设置起始端口及入口/出口 IP）'
            : '选择转发服务器（可多选，逐个设置监听端口及入口/出口 IP）'}
        </Label>
        {candidates.length === 0 ? (
          <div className="rounded-[8px] border border-border bg-muted px-3 py-6 text-center text-[13px] text-muted-foreground">
            暂无其他可用服务器作为转发机（转发服务器不能是落地服务器自身）
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            {candidates.map((cn) => {
              const checked = selectedIds.has(cn.id)
              const sug = suggestionMap.get(cn.id)
              const portVal = ports[cn.id] ?? String(defaultStartPort)
              const ov = nodeOverrides[cn.id] ?? { listen: '::', sendThrough: '', publicPort: '' }
              const parsedStart = Number(portVal)
              const computedEnd =
                inboundPortRange && Number.isInteger(parsedStart) && parsedStart >= 1
                  ? parsedStart + inboundPortRange.span - 1
                  : 0
              const rangeInvalid = inboundPortRange !== null && computedEnd > 65535
              const ovSummary = summarizeNodeOverride(ov)
              return (
                <div
                  key={cn.id}
                  data-relay-node-card={cn.id}
                  className={`flex flex-col gap-2 rounded-[8px] border px-3 py-2.5 transition-colors ${
                    checked ? 'border-primary bg-primary-soft/60' : 'border-border bg-muted'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => onToggleNode(cn.id)}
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
                            服务器离线，创建后待上线生效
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
                          onChange={(e) => onPortChange(cn.id, e.target.value)}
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

                  {checked && (
                    <details className="rounded-[6px] border border-border/80 bg-card/80 px-2.5 py-2">
                      <summary className="flex cursor-pointer list-none items-center justify-between gap-2 text-[12px] font-medium text-foreground-secondary">
                        <span>入口 IP / 出口 IP / 对外端口</span>
                        <span className="tabular-mono truncate text-[11.5px] font-normal text-muted-foreground">
                          {ovSummary} ▾
                        </span>
                      </summary>
                      <div className="mt-2.5 grid grid-cols-1 gap-3 border-t border-border pt-2.5">
                        <ForwardListenIPField
                          id={`rp-node-${cn.id}-listen`}
                          value={ov.listen}
                          onChange={(v) => onNodeOverrideChange(cn.id, { listen: v })}
                          node={cn}
                        />
                        <ForwardSendThroughField
                          id={`rp-node-${cn.id}-send-through`}
                          value={ov.sendThrough}
                          onChange={(v) => onNodeOverrideChange(cn.id, { sendThrough: v })}
                          node={cn}
                        />
                        <ForwardPublicPortField
                          id={`rp-node-${cn.id}-public-port`}
                          value={ov.publicPort}
                          onChange={(v) => onNodeOverrideChange(cn.id, { publicPort: v })}
                        />
                      </div>
                    </details>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>

      <RelayNetworkPicker
        isHysteria2={isHysteria2}
        value={effectiveNetwork}
        onChange={onNetworkChange}
      />

      <ForwardRelayToggleGroup
        enabled={enabled}
        onEnabledChange={onEnabledChange}
        healthCheck={healthCheck}
        onHealthCheckChange={onHealthCheckChange}
        connLog={connLog}
        onConnLogChange={onConnLogChange}
      />

      <ForwardRelayRemarkField
        id="rp-batch-remark"
        value={remark}
        onChange={onRemarkChange}
      />
    </>
  )
}
