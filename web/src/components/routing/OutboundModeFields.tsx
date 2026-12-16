import { Info, Sparkles } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { OutboundItem } from '@/api/routing'
import { cn } from '@/lib/utils'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'
import { DOMAIN_STRATEGIES, MODE_CARDS, type CreateMode } from './outboundFormConfig'
import { SendThroughFields } from './SendThroughFields'

export function OutboundModePicker({
  mode,
  onSelectMode,
}: {
  mode: CreateMode
  onSelectMode: (mode: CreateMode) => void
}) {
  return (
    <div>
      <Label className="mb-2 block">出站类型</Label>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {MODE_CARDS.map((card) => {
          const Icon = card.icon
          const active = mode === card.id
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => onSelectMode(card.id)}
              className={cn(
                'flex flex-col items-start gap-1 rounded-[8px] border p-3 text-left transition-colors cursor-pointer',
                active
                  ? 'border-primary bg-primary-soft text-primary-ink'
                  : 'border-border bg-card text-foreground hover:bg-accent',
              )}
            >
              <div className="flex w-full items-start justify-between gap-1.5">
                <span className="flex min-w-0 items-start gap-1.5 text-[13px] font-semibold leading-snug">
                  <Icon className="mt-0.5 size-4 shrink-0" />
                  <span className="break-words">{card.title}</span>
                </span>
                {card.recommended ? (
                  <span className="mt-0.5 shrink-0 whitespace-nowrap rounded-full bg-primary px-1.5 py-0.5 text-[10px] font-semibold leading-none text-primary-foreground">
                    推荐
                  </span>
                ) : null}
              </div>
              <span className="text-[11.5px] leading-snug text-muted-foreground">
                {card.desc}
              </span>
            </button>
          )
        })}
      </div>
    </div>
  )
}

export function OutboundModeFields({
  mode,
  editing,
  selectedNode,
  server,
  onServerChange,
  port,
  onPortChange,
  username,
  onUsernameChange,
  password,
  onPasswordChange,
  useTls,
  onUseTlsChange,
  targetInboundId,
  onTargetInboundIdChange,
  viaUserId,
  onViaUserIdChange,
  inboundOptions,
  userOptions,
  sendThroughV4,
  onSendThroughV4Change,
  sendThroughV6,
  onSendThroughV6Change,
  domainStrategy,
  onDomainStrategyChange,
  secretKey,
  onSecretKeyChange,
  peerPublicKey,
  onPeerPublicKeyChange,
  endpoint,
  onEndpointChange,
  address,
  onAddressChange,
  reserved,
  onReservedChange,
  mtu,
  onMtuChange,
}: {
  mode: CreateMode
  editing: OutboundItem | null
  selectedNode: NodeItem | null
  server: string
  onServerChange: (v: string) => void
  port: string
  onPortChange: (v: string) => void
  username: string
  onUsernameChange: (v: string) => void
  password: string
  onPasswordChange: (v: string) => void
  useTls: boolean
  onUseTlsChange: (v: boolean) => void
  targetInboundId: string
  onTargetInboundIdChange: (v: string) => void
  viaUserId: string
  onViaUserIdChange: (v: string) => void
  inboundOptions: SelectOption[]
  userOptions: SelectOption[]
  sendThroughV4: string
  onSendThroughV4Change: (v: string) => void
  sendThroughV6: string
  onSendThroughV6Change: (v: string) => void
  domainStrategy: string
  onDomainStrategyChange: (v: string) => void
  secretKey: string
  onSecretKeyChange: (v: string) => void
  peerPublicKey: string
  onPeerPublicKeyChange: (v: string) => void
  endpoint: string
  onEndpointChange: (v: string) => void
  address: string
  onAddressChange: (v: string) => void
  reserved: string
  onReservedChange: (v: string) => void
  mtu: string
  onMtuChange: (v: string) => void
}) {
  if (mode === 'socks5' || mode === 'http') {
    return (
      <div className="flex flex-col gap-3 rounded-[8px] border border-border bg-muted/30 p-3.5">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_130px]">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ob-server">代理地址</Label>
            <Input
              id="ob-server"
              className="tabular-mono"
              value={server}
              onChange={(e) => onServerChange(e.target.value)}
              placeholder="127.0.0.1 或 proxy.example.com"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ob-port">端口</Label>
            <Input
              id="ob-port"
              className="tabular-mono"
              value={port}
              onChange={(e) => onPortChange(e.target.value)}
              placeholder="1080"
            />
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ob-user">用户名（可选）</Label>
            <Input
              id="ob-user"
              value={username}
              onChange={(e) => onUsernameChange(e.target.value)}
              placeholder="留空表示无认证"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ob-pass">
              密码（可选）
              {editing?.settings?.has_password ? (
                <span className="ml-1 font-normal text-muted-foreground">已保存，留空不改</span>
              ) : null}
            </Label>
            <Input
              id="ob-pass"
              type="password"
              value={password}
              onChange={(e) => onPasswordChange(e.target.value)}
              placeholder={editing?.settings?.has_password ? '••••••••' : '留空表示无认证'}
            />
          </div>
        </div>
        {mode === 'http' && (
          <label className="flex items-center gap-2 text-[13px] cursor-pointer">
            <input
              type="checkbox"
              checked={useTls}
              onChange={(e) => onUseTlsChange(e.target.checked)}
              className="size-4 accent-primary"
            />
            <span>启用 HTTPS（TLS）连接上游 HTTP 代理</span>
          </label>
        )}
        <div className="border-t border-border pt-2.5">
          <SendThroughFields
            outboundType={mode}
            selectedNode={selectedNode}
            sendThroughV4={sendThroughV4}
            onSendThroughV4Change={onSendThroughV4Change}
            sendThroughV6={sendThroughV6}
            onSendThroughV6Change={onSendThroughV6Change}
          />
        </div>
      </div>
    )
  }

  if (mode === 'node') {
    return (
      <div className="flex flex-col gap-3 rounded-[8px] border border-border bg-muted/30 p-3.5">
        <div className="flex items-start gap-2 rounded-[8px] border border-info-border bg-info-soft px-3 py-2 text-[12.5px] text-info">
          <Info className="mt-0.5 size-4 shrink-0" />
          <span>
            建议专门建一个中转专用用户用于服务器链式转发，避免与普通订阅用户混淆或误删导致链路中断。
          </span>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label>目标落地入站</Label>
            <Select
              value={targetInboundId}
              onChange={onTargetInboundIdChange}
              options={inboundOptions}
              placeholder="选择目标入站"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label>链式转发使用的用户</Label>
            <Select
              value={viaUserId}
              onChange={onViaUserIdChange}
              options={userOptions}
              placeholder="选择用户"
            />
          </div>
        </div>
      </div>
    )
  }

  if (mode === 'direct') {
    return (
      <div className="grid grid-cols-1 gap-3 rounded-[8px] border border-border bg-muted/30 p-3.5 sm:grid-cols-2">
        <SendThroughFields
          outboundType="direct"
          selectedNode={selectedNode}
          sendThroughV4={sendThroughV4}
          onSendThroughV4Change={onSendThroughV4Change}
          sendThroughV6={sendThroughV6}
          onSendThroughV6Change={onSendThroughV6Change}
        />
        <div className="flex flex-col gap-1.5 sm:col-span-2">
          <Label>域名解析策略</Label>
          <Select
            value={domainStrategy}
            onChange={onDomainStrategyChange}
            options={DOMAIN_STRATEGIES}
          />
        </div>
      </div>
    )
  }

  if (mode === 'warp_auto') {
    return (
      <div className="flex flex-col gap-3 rounded-[8px] border border-border bg-muted/30 p-3.5">
        <div className="flex items-start gap-2 rounded-[8px] border border-info-border bg-info-soft px-3 py-2 text-[12.5px] text-info">
          <Sparkles className="mt-0.5 size-4 shrink-0" />
          <span>
            当任意服务器绑定引用了本出站的路由方案时，主控会自动为该服务器注册专属 WARP 账户并下发配置，可在出站列表展开查看各服务器注册状态。
          </span>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ob-mtu">MTU（默认 1280）</Label>
            <Input
              id="ob-mtu"
              className="tabular-mono"
              value={mtu}
              onChange={(e) => onMtuChange(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label>域名解析策略</Label>
            <Select
              value={domainStrategy}
              onChange={onDomainStrategyChange}
              options={DOMAIN_STRATEGIES}
            />
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-3 rounded-[8px] border border-border bg-muted/30 p-3.5">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="wg-sk">
            私钥（secret_key，Base64 32B）
            {editing?.settings?.has_secret_key ? (
              <span className="ml-1 font-normal text-muted-foreground">已保存，留空不改</span>
            ) : null}
          </Label>
          <Input
            id="wg-sk"
            type="password"
            className="tabular-mono"
            value={secretKey}
            onChange={(e) => onSecretKeyChange(e.target.value)}
            placeholder={editing?.settings?.has_secret_key ? '••••••••' : 'Base64 私钥'}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="wg-pk">对端公钥（peer_public_key）</Label>
          <Input
            id="wg-pk"
            className="tabular-mono"
            value={peerPublicKey}
            onChange={(e) => onPeerPublicKeyChange(e.target.value)}
            placeholder="bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
          />
        </div>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="wg-ep">Endpoint（host:port）</Label>
          <Input
            id="wg-ep"
            className="tabular-mono"
            value={endpoint}
            onChange={(e) => onEndpointChange(e.target.value)}
            placeholder="engage.cloudflareclient.com:2408"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="wg-addr">本地隧道地址（逗号分隔）</Label>
          <Input
            id="wg-addr"
            className="tabular-mono"
            value={address}
            onChange={(e) => onAddressChange(e.target.value)}
            placeholder="172.16.0.2/32, 2606:4700:110::/128"
          />
        </div>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="wg-res">Reserved（可选，3 个整数）</Label>
          <Input
            id="wg-res"
            className="tabular-mono"
            value={reserved}
            onChange={(e) => onReservedChange(e.target.value)}
            placeholder="例如：12, 34, 56"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="wg-mtu">MTU</Label>
          <Input
            id="wg-mtu"
            className="tabular-mono"
            value={mtu}
            onChange={(e) => onMtuChange(e.target.value)}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label>域名策略</Label>
          <Select
            value={domainStrategy}
            onChange={onDomainStrategyChange}
            options={DOMAIN_STRATEGIES}
          />
        </div>
      </div>
    </div>
  )
}
