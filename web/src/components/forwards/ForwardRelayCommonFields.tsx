import { useState, type ReactNode } from 'react'
import { Dices } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { getRandomNodePort } from '@/api/inbounds'
import type { NodeItem } from '@/api/nodes'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import {
  PortCheckMessage,
  PortCheckStatusHint,
  useLivePortCheck,
} from '@/components/inbounds/useLivePortCheck'
import { cn } from '@/lib/utils'
import { ForwardListenIPField, ForwardSendThroughField } from './ForwardIPSelectors'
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
        <Switch checked={checked} disabled={disabled} onChange={onChange} ariaLabel={title} />
      </div>
    </div>
  )
}

export function ForwardRelayToggleGroup({
  enabled,
  onEnabledChange,
  healthCheck,
  onHealthCheckChange,
  connLog,
  onConnLogChange,
}: {
  enabled: boolean
  onEnabledChange: (v: boolean) => void
  healthCheck: boolean
  onHealthCheckChange: (v: boolean) => void
  connLog: boolean
  onConnLogChange: (v: boolean) => void
}) {
  return (
    <div className="flex flex-col gap-2.5">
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
  )
}

export function ForwardRelayRemarkField({
  id = 'ff-remark',
  value,
  onChange,
}: {
  id?: string
  value: string
  onChange: (v: string) => void
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>备注（可选）</Label>
      <Input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="用途说明…"
      />
    </div>
  )
}

export function ForwardPublicPortField({
  id = 'ff-relay-public-port',
  value,
  onChange,
  error,
}: {
  id?: string
  value: string
  onChange: (v: string) => void
  error?: string
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>对外端口（端口映射，可选）</Label>
      <Input
        id={id}
        type="number"
        min={0}
        max={65535}
        placeholder="留空或填 0 表示与监听端口相同"
        className="tabular-mono"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      {error ? (
        <p className="text-[12px] text-destructive">{error}</p>
      ) : (
        <p className="text-[11px] text-muted-foreground">
          用于 IPLC / NAT 端口映射：客户端订阅与未配置中转地址的下游转发连此端口，Agent 仍监听上面的真实端口。
        </p>
      )}
    </div>
  )
}

export interface ForwardRelayCommonFieldsProps {
  idPrefix?: string
  node: NodeItem | null
  name: string
  onNameChange: (v: string) => void
  nameOptional?: boolean
  namePlaceholder?: string
  listen: string
  onListenChange: (v: string) => void
  sendThrough: string
  onSendThroughChange: (v: string) => void
  port: string
  onPortChange: (v: string) => void
  allowAutoPort?: boolean
  portPlaceholder?: string
  portHint?: string
  portSpan: number
  publicPort: string
  onPublicPortChange: (v: string) => void
  network: RelayNetworkOption
  onNetworkChange: (v: RelayNetworkOption) => void
  networkRadioName?: string
  isHysteria2: boolean
  upstreamNetwork: RelayNetworkOption | null
  enabled: boolean
  onEnabledChange: (v: boolean) => void
  healthCheck: boolean
  onHealthCheckChange: (v: boolean) => void
  connLog: boolean
  onConnLogChange: (v: boolean) => void
  remark: string
  onRemarkChange: (v: string) => void
  excludeForwardId?: number
  errors?: Record<string, string>
  slotBeforeAdvanced?: ReactNode
}

/**
 * 添加转发与编辑转发共用的核心字段组（渲染为 sm:grid-cols-2 的直接子元素），
 * 保证两处表单的字段顺序、文案、控件及校验提示始终一致。
 */
export function ForwardRelayCommonFields({
  idPrefix = 'ff',
  node,
  name,
  onNameChange,
  nameOptional = false,
  namePlaceholder,
  listen,
  onListenChange,
  sendThrough,
  onSendThroughChange,
  port,
  onPortChange,
  allowAutoPort = false,
  portPlaceholder,
  portHint,
  portSpan,
  publicPort,
  onPublicPortChange,
  network,
  onNetworkChange,
  networkRadioName,
  isHysteria2,
  upstreamNetwork,
  enabled,
  onEnabledChange,
  healthCheck,
  onHealthCheckChange,
  connLog,
  onConnLogChange,
  remark,
  onRemarkChange,
  excludeForwardId,
  errors = {},
  slotBeforeAdvanced,
}: ForwardRelayCommonFieldsProps) {
  const [randomBusy, setRandomBusy] = useState(false)
  const parsedPort = Number(port)
  const computedEnd =
    portSpan > 0 && Number.isInteger(parsedPort) && parsedPort >= 1
      ? parsedPort + portSpan - 1
      : 0
  const rangeInvalid = portSpan > 0 && computedEnd > 65535
  const nodeId = node?.id ?? 0
  const checkNet: 'tcp' | 'udp' | 'tcp+udp' =
    network === 'udp' ? 'udp' : network === 'tcp' ? 'tcp' : 'tcp+udp'

  const portCheck = useLivePortCheck({
    enabled: enabled && nodeId > 0 && Number.isInteger(parsedPort) && parsedPort >= 1 && !rangeInvalid,
    nodeId,
    network: checkNet,
    listen,
    port: parsedPort,
    endPort: portSpan > 1 && computedEnd > parsedPort ? computedEnd : undefined,
    excludeForwardId,
  })

  const handleRandomPort = async () => {
    if (nodeId <= 0 || randomBusy) return
    setRandomBusy(true)
    const count = portSpan > 1 ? portSpan : 1
    try {
      let chosen: number | null = null
      let offlineWarn = ''
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const res = await getRandomNodePort(nodeId, {
          network: checkNet,
          listen,
          count,
          exclude_forward_id: excludeForwardId,
        })
        chosen = res.port
        if (res.checked === 'none' && res.warning) offlineWarn = res.warning
        if (!Number.isFinite(parsedPort) || res.port !== parsedPort) break
      }
      if (chosen !== null) {
        onPortChange(String(chosen))
      }
      if (offlineWarn) toast.warning(offlineWarn)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '获取随机可用端口失败')
    } finally {
      setRandomBusy(false)
    }
  }

  const portLabel = portSpan > 0
    ? allowAutoPort
      ? '起始端口（留空自动分配）'
      : '起始端口'
    : allowAutoPort
      ? '监听端口（留空自动分配）'
      : '监听端口'

  return (
    <>
      <div className="sm:col-span-2 flex flex-col gap-1.5">
        <Label htmlFor={`${idPrefix}-name`}>{nameOptional ? '名称（可选）' : '名称'}</Label>
        <Input
          id={`${idPrefix}-name`}
          value={name}
          onChange={(e) => onNameChange(e.target.value)}
          placeholder={
            namePlaceholder ??
            (nameOptional
              ? '留空自动生成（例如：香港-2 -> 东京-1:18443）'
              : '例如：香港-2 → 东京-1 · VLESS')
          }
        />
        {errors.name && <p className="text-[12px] text-destructive">{errors.name}</p>}
      </div>

      <ForwardListenIPField
        id={`${idPrefix}-listen`}
        value={listen}
        onChange={onListenChange}
        node={node}
        error={errors.listen}
      />

      <div className="flex flex-col gap-1.5">
        <div className="flex items-center justify-between gap-2">
          <Label htmlFor={`${idPrefix}-port`}>{portLabel}</Label>
          <PortCheckStatusHint state={portCheck} />
        </div>
        <div className="flex items-center gap-1.5">
          <Input
            id={`${idPrefix}-port`}
            type="number"
            min={allowAutoPort ? 0 : 1}
            max={portSpan > 0 ? 65535 - portSpan + 1 : 65535}
            className="tabular-mono min-w-0 flex-1"
            value={port}
            placeholder={portPlaceholder}
            onChange={(e) => onPortChange(e.target.value)}
            onBlur={portCheck.triggerNow}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={randomBusy || nodeId <= 0}
            title={nodeId <= 0 ? '请先选择转发服务器' : '随机生成可用端口'}
            aria-label="随机生成可用端口"
            onClick={() => void handleRandomPort()}
          >
            <Dices className="size-3.5" />
            随机
          </Button>
        </div>
        {errors.port ? (
          <p className="text-[12px] text-destructive">{errors.port}</p>
        ) : (
          <PortCheckMessage state={portCheck}>
            {portSpan > 0 ? (
              <div className="flex flex-col">
                <span
                  className={cn(
                    'tabular-mono',
                    rangeInvalid ? 'text-destructive' : 'text-muted-foreground',
                  )}
                >
                  {computedEnd > 0
                    ? rangeInvalid
                      ? `${parsedPort}–${computedEnd}（超出 65535）`
                      : `占用 ${parsedPort}–${computedEnd}（共 ${portSpan} 个端口，跨度随入站锁定）`
                    : allowAutoPort
                      ? `将按上游跨度占用 ${portSpan} 个连续端口`
                      : `共 ${portSpan} 个端口，最大起始端口 ${65535 - portSpan + 1}`}
                </span>
                {allowAutoPort && (
                  <span className="text-muted-foreground">
                    每个用户的中转端口 = 起点 + (用户落地端口 − 落地起点)
                  </span>
                )}
              </div>
            ) : (
              <p>
                {portHint ?? (allowAutoPort ? '范围 1–65535；留空或填 0 由主控自动分配空闲端口' : '范围 1–65535')}
              </p>
            )}
          </PortCheckMessage>
        )}
      </div>

      <div className="sm:col-span-2">
        <ForwardSendThroughField
          id={`${idPrefix}-send-through`}
          value={sendThrough}
          onChange={onSendThroughChange}
          node={node}
          error={errors.send_through}
        />
      </div>

      <div className="sm:col-span-2">
        <RelayNetworkPicker
          isHysteria2={isHysteria2}
          upstreamNetwork={upstreamNetwork}
          value={network}
          onChange={onNetworkChange}
          name={networkRadioName ?? `${idPrefix}-relay-network`}
        />
      </div>

      <div className="sm:col-span-2">
        <ForwardRelayToggleGroup
          enabled={enabled}
          onEnabledChange={onEnabledChange}
          healthCheck={healthCheck}
          onHealthCheckChange={onHealthCheckChange}
          connLog={connLog}
          onConnLogChange={onConnLogChange}
        />
      </div>

      {slotBeforeAdvanced}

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
          <div className="mt-2.5 border-t border-border pt-2.5">
            <ForwardPublicPortField
              id={`${idPrefix}-relay-public-port`}
              value={publicPort}
              onChange={onPublicPortChange}
              error={errors.public_port}
            />
          </div>
        </details>
      </div>

      <div className="sm:col-span-2">
        <ForwardRelayRemarkField
          id={`${idPrefix}-remark`}
          value={remark}
          onChange={onRemarkChange}
        />
      </div>
    </>
  )
}
