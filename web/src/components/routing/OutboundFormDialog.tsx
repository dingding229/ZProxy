import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Globe,
  Info,
  Link2,
  Loader2,
  Network,
  Server,
  Shield,
  Sparkles,
  Upload,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  formatRoutingError,
  isAutoWarpOutbound,
  useCreateOutbound,
  useUpdateOutbound,
  useWarpImport,
  useWarpRegister,
  type OutboundItem,
  type OutboundSettings,
} from '@/api/routing'
import { useNodes } from '@/api/nodes'
import { useAllInbounds } from '@/api/inbounds'
import type { Inbound } from '@/api/types'
import { useUsers } from '@/api/users'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'

type CreateMode =
  | 'warp_auto'
  | 'warp_import'
  | 'wireguard'
  | 'socks5'
  | 'http'
  | 'node'
  | 'direct'

const MODE_CARDS: Array<{
  id: CreateMode
  title: string
  desc: string
  icon: typeof Shield
  recommended?: boolean
}> = [
  {
    id: 'warp_auto',
    title: 'WARP（每节点自动注册）',
    desc: '全局可用，各节点按需自动注册独立 WARP 账户',
    icon: Sparkles,
    recommended: true,
  },
  {
    id: 'warp_import',
    title: 'WARP 手动导入',
    desc: '导入已有 WARP 密钥与 Reserved（绑定单节点）',
    icon: Upload,
  },
  {
    id: 'wireguard',
    title: '自建 WireGuard',
    desc: '连接自建 WG 出口节点（绑定单节点）',
    icon: Shield,
  },
  {
    id: 'socks5',
    title: 'SOCKS5 代理',
    desc: '全局或单节点转发至上游 SOCKS5',
    icon: Network,
  },
  {
    id: 'http',
    title: 'HTTP 代理',
    desc: '支持明文或 HTTPS 上游代理',
    icon: Globe,
  },
  {
    id: 'node',
    title: '节点链式转发',
    desc: '将流量链式转发至面板内另一落地入站',
    icon: Link2,
  },
  {
    id: 'direct',
    title: '自定义直连',
    desc: '指定出口源 IP（send_through）或域名策略',
    icon: Server,
  },
]

const DOMAIN_STRATEGIES: SelectOption[] = [
  { value: '', label: '默认（不指定）' },
  { value: 'AsIs', label: 'AsIs（保持域名）' },
  { value: 'UseIPv4', label: 'UseIPv4（优先 IPv4）' },
  { value: 'UseIPv6', label: 'UseIPv6（优先 IPv6）' },
]

function parseReserved(raw: string): number[] | undefined {
  const s = raw.trim()
  if (!s) return undefined
  const parts = s
    .split(/[,\s]+/)
    .filter(Boolean)
    .map((x) => Number(x))
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error('Reserved 必须为 3 个 0-255 之间的整数，例如：12, 34, 56')
  }
  return parts
}

export function OutboundFormDialog({
  open,
  onOpenChange,
  editing,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  editing: OutboundItem | null
}) {
  const { data: nodes = [] } = useNodes()
  const { data: inboundsRes } = useAllInbounds({}, { enabled: open })
  const { data: usersRes } = useUsers()
  const inbounds: Inbound[] = useMemo(() => inboundsRes?.inbounds ?? [], [inboundsRes?.inbounds])
  const users = useMemo(() => usersRes?.users ?? [], [usersRes?.users])

  const createOutbound = useCreateOutbound()
  const updateOutbound = useUpdateOutbound()
  const warpRegister = useWarpRegister()
  const warpImport = useWarpImport()

  const [mode, setMode] = useState<CreateMode>('warp_auto')
  const [name, setName] = useState('')
  const [nodeId, setNodeId] = useState('') // '' = global
  // socks5 / http
  const [server, setServer] = useState('')
  const [port, setPort] = useState('1080')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [useTls, setUseTls] = useState(false)
  // direct
  const [sendThrough, setSendThrough] = useState('')
  const [domainStrategy, setDomainStrategy] = useState('')
  // node chain
  const [targetInboundId, setTargetInboundId] = useState('')
  const [viaUserId, setViaUserId] = useState('')
  // wireguard / warp
  const [secretKey, setSecretKey] = useState('')
  const [peerPublicKey, setPeerPublicKey] = useState('')
  const [preSharedKey, setPreSharedKey] = useState('')
  const [endpoint, setEndpoint] = useState('engage.cloudflareclient.com:2408')
  const [address, setAddress] = useState('172.16.0.2/32')
  const [reserved, setReserved] = useState('')
  const [mtu, setMtu] = useState('1280')
  const [formErr, setFormErr] = useState('')

  useEffect(() => {
    if (!open) return
    setFormErr('')
    if (editing) {
      setName(editing.name)
      setNodeId(editing.node_id ? String(editing.node_id) : '')
      const s = editing.settings ?? {}
      if (editing.type === 'wireguard') {
        setMode(isAutoWarpOutbound(editing) ? 'warp_auto' : 'wireguard')
      } else {
        setMode(editing.type)
      }
      setServer(s.server ?? '')
      setPort(s.port ? String(s.port) : editing.type === 'http' ? '8080' : '1080')
      setUsername(s.username ?? '')
      setPassword('')
      setUseTls(Boolean(s.tls))
      setSendThrough(s.send_through ?? '')
      setDomainStrategy(s.domain_strategy ?? '')
      setTargetInboundId(editing.target_inbound_id ? String(editing.target_inbound_id) : '')
      setViaUserId(editing.via_user_id ? String(editing.via_user_id) : '')
      setSecretKey('')
      setPeerPublicKey(s.peer_public_key ?? '')
      setPreSharedKey('')
      setEndpoint(s.endpoint ?? 'engage.cloudflareclient.com:2408')
      setAddress((s.address ?? []).join(', '))
      setReserved((s.reserved ?? []).join(', '))
      setMtu(s.mtu ? String(s.mtu) : '1280')
    } else {
      setMode('warp_auto')
      setName('')
      setNodeId('')
      setServer('')
      setPort('1080')
      setUsername('')
      setPassword('')
      setUseTls(false)
      setSendThrough('')
      setDomainStrategy('')
      setTargetInboundId('')
      setViaUserId('')
      setSecretKey('')
      setPeerPublicKey('')
      setPreSharedKey('')
      setEndpoint('engage.cloudflareclient.com:2408')
      setAddress('172.16.0.2/32')
      setReserved('')
      setMtu('1280')
    }
  }, [open, editing])

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const optionalNodeOptions: SelectOption[] = useMemo(
    () => [
      { value: '', label: '全局（所有节点可用）' },
      ...nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        badge: n.online ? '在线' : '离线',
      })),
    ],
    [nodes],
  )

  const requiredNodeOptions: SelectOption[] = useMemo(
    () =>
      nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        badge: n.online ? '在线' : '离线',
      })),
    [nodes],
  )

  const inboundOptions: SelectOption[] = useMemo(
    () =>
      inbounds.map((inb: Inbound) => ({
        value: String(inb.id),
        label: `${inb.tag} (${inb.protocol.toUpperCase()} :${inb.port})`,
        badge: nodeNameMap.get(inb.node_id) ?? `节点 #${inb.node_id}`,
      })),
    [inbounds, nodeNameMap],
  )

  const userOptions: SelectOption[] = useMemo(
    () =>
      users.map((u) => ({
        value: String(u.id),
        label: `${u.name} (#${u.id})`,
        badge: u.enabled ? undefined : '已禁用',
      })),
    [users],
  )

  const busy =
    createOutbound.isPending ||
    updateOutbound.isPending ||
    warpRegister.isPending ||
    warpImport.isPending

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setFormErr('')
    const trimmedName = name.trim()
    if (!trimmedName) {
      setFormErr('请填写出站名称')
      return
    }

    try {
      // Editing existing outbound
      if (editing) {
        let settings: OutboundSettings | undefined
        const parsedMtu = Number(mtu) || 0
        if (editing.type === 'socks5' || editing.type === 'http') {
          const p = Number(port)
          if (!server.trim() || !Number.isInteger(p) || p < 1 || p > 65535) {
            setFormErr('请填写有效的代理服务器地址与端口（1-65535）')
            return
          }
          settings = {
            server: server.trim(),
            port: p,
            username: username.trim() || undefined,
            password: password || undefined,
            ...(editing.type === 'http' ? { tls: useTls } : {}),
          }
        } else if (editing.type === 'direct') {
          settings = {
            send_through: sendThrough.trim() || undefined,
            domain_strategy: domainStrategy || undefined,
          }
        } else if (editing.type === 'wireguard') {
          if (isAutoWarpOutbound(editing)) {
            settings = {
              mode: 'warp_auto',
              mtu: parsedMtu || 1280,
              domain_strategy: domainStrategy || undefined,
            }
          } else {
            const addrs = address
              .split(/[,\n]+/)
              .map((x) => x.trim())
              .filter(Boolean)
            settings = {
              secret_key: secretKey.trim() || undefined,
              peer_public_key: peerPublicKey.trim(),
              pre_shared_key: preSharedKey.trim() || undefined,
              endpoint: endpoint.trim(),
              address: addrs,
              reserved: parseReserved(reserved),
              mtu: parsedMtu || 1280,
              domain_strategy: domainStrategy || undefined,
            }
          }
        }

        await updateOutbound.mutateAsync({
          id: editing.id,
          body: {
            name: trimmedName,
            ...(editing.type !== 'wireguard'
              ? { node_id: nodeId ? Number(nodeId) : 0 }
              : {}),
            ...(editing.type === 'node'
              ? {
                  target_inbound_id: Number(targetInboundId) || undefined,
                  via_user_id: Number(viaUserId) || undefined,
                }
              : {}),
            ...(settings ? { settings } : {}),
          },
        })
        toast.success(`已更新出站「${trimmedName}」`)
        onOpenChange(false)
        return
      }

      // Creating new outbound
      const parsedMtu = Number(mtu) || 1280
      if (mode === 'warp_auto') {
        await warpRegister.mutateAsync({
          name: trimmedName,
          mtu: parsedMtu,
          domain_strategy: domainStrategy || undefined,
        })
        toast.success(`已创建全局自动 WARP 出站「${trimmedName}」`)
        onOpenChange(false)
        return
      }

      if (mode === 'warp_import') {
        const nid = Number(nodeId)
        if (!nid) {
          setFormErr('WARP 手动导入必须绑定一个节点')
          return
        }
        const addrs = address
          .split(/[,\n]+/)
          .map((x) => x.trim())
          .filter(Boolean)
        await warpImport.mutateAsync({
          node_id: nid,
          name: trimmedName,
          secret_key: secretKey.trim(),
          peer_public_key: peerPublicKey.trim(),
          pre_shared_key: preSharedKey.trim() || undefined,
          endpoint: endpoint.trim(),
          address: addrs,
          reserved: parseReserved(reserved),
          mtu: parsedMtu,
          domain_strategy: domainStrategy || undefined,
        })
        toast.success(`已导入 WARP 出站「${trimmedName}」`)
        onOpenChange(false)
        return
      }

      if (mode === 'wireguard') {
        const nid = Number(nodeId)
        if (!nid) {
          setFormErr('自建 WireGuard 出站必须绑定一个节点')
          return
        }
        const addrs = address
          .split(/[,\n]+/)
          .map((x) => x.trim())
          .filter(Boolean)
        await createOutbound.mutateAsync({
          name: trimmedName,
          type: 'wireguard',
          node_id: nid,
          settings: {
            secret_key: secretKey.trim(),
            peer_public_key: peerPublicKey.trim(),
            pre_shared_key: preSharedKey.trim() || undefined,
            endpoint: endpoint.trim(),
            address: addrs,
            reserved: parseReserved(reserved),
            mtu: parsedMtu,
            domain_strategy: domainStrategy || undefined,
          },
        })
        toast.success(`已创建 WireGuard 出站「${trimmedName}」`)
        onOpenChange(false)
        return
      }

      if (mode === 'socks5' || mode === 'http') {
        const p = Number(port)
        if (!server.trim() || !Number.isInteger(p) || p < 1 || p > 65535) {
          setFormErr('请填写有效的代理服务器地址与端口（1-65535）')
          return
        }
        await createOutbound.mutateAsync({
          name: trimmedName,
          type: mode,
          node_id: nodeId ? Number(nodeId) : null,
          settings: {
            server: server.trim(),
            port: p,
            username: username.trim() || undefined,
            password: password || undefined,
            ...(mode === 'http' ? { tls: useTls } : {}),
          },
        })
        toast.success(`已创建 ${mode.toUpperCase()} 出站「${trimmedName}」`)
        onOpenChange(false)
        return
      }

      if (mode === 'node') {
        const tid = Number(targetInboundId)
        const uid = Number(viaUserId)
        if (!tid || !uid) {
          setFormErr('请选择目标入站与链式转发使用的用户')
          return
        }
        await createOutbound.mutateAsync({
          name: trimmedName,
          type: 'node',
          node_id: nodeId ? Number(nodeId) : null,
          target_inbound_id: tid,
          via_user_id: uid,
          settings: {},
        })
        toast.success(`已创建节点链式出站「${trimmedName}」`)
        onOpenChange(false)
        return
      }

      // direct
      await createOutbound.mutateAsync({
        name: trimmedName,
        type: 'direct',
        node_id: nodeId ? Number(nodeId) : null,
        settings: {
          send_through: sendThrough.trim() || undefined,
          domain_strategy: domainStrategy || undefined,
        },
      })
      toast.success(`已创建直连出站「${trimmedName}」`)
      onOpenChange(false)
    } catch (err) {
      setFormErr(formatRoutingError(err))
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      title={editing ? `编辑出站 · ${editing.name}` : '新建出站'}
      description={
        editing
          ? `标识 ${editing.tag} · 类型不可更改，留空密码或私钥将保留原加密凭据`
          : '先选择出站类型，再填写对应配置'
      }
      footer={
        <>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button variant="default" type="submit" form="outbound-form" disabled={busy}>
            {busy ? <Loader2 className="animate-spin" /> : null}
            {editing ? '保存修改' : '创建出站'}
          </Button>
        </>
      }
    >
      <form id="outbound-form" onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
        {!editing && (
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
                    onClick={() => {
                      setMode(card.id)
                      setFormErr('')
                      if (card.id === 'http') setPort('8080')
                      else if (card.id === 'socks5') setPort('1080')
                    }}
                    className={cn(
                      'flex flex-col items-start gap-1 rounded-[9px] border p-3 text-left transition-colors cursor-pointer',
                      active
                        ? 'border-primary bg-primary-soft text-primary-ink'
                        : 'border-border bg-card text-foreground hover:bg-accent',
                    )}
                  >
                    <div className="flex w-full items-center justify-between gap-1.5">
                      <span className="flex items-center gap-1.5 text-[13px] font-semibold">
                        <Icon className="size-4 shrink-0" />
                        {card.title}
                      </span>
                      {card.recommended ? (
                        <span className="rounded-full bg-primary px-1.5 py-0.5 text-[10px] font-semibold text-primary-foreground">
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
        )}

        {editing?.needs_reentry && (
          <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12.5px] text-warning">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>该出站来自备份恢复，敏感凭据需重新填写后保存才可生效。</span>
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ob-name">出站名称</Label>
            <Input
              id="ob-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={
                mode === 'warp_auto'
                  ? '例如：warp-global'
                  : mode === 'socks5'
                    ? '例如：hk-socks5-residential'
                    : '例如：us-exit'
              }
            />
          </div>

          {mode === 'warp_auto' ? (
            <div className="flex flex-col gap-1.5">
              <Label>适用范围</Label>
              <div className="flex h-9 items-center rounded-[7px] border border-primary-border bg-primary-soft px-3 text-[12.5px] font-medium text-primary-ink">
                全局（每个引用节点自动注册独立 WARP 账户）
              </div>
            </div>
          ) : mode === 'warp_import' || mode === 'wireguard' ? (
            <div className="flex flex-col gap-1.5">
              <Label>绑定节点（必填）</Label>
              <Select
                value={nodeId}
                onChange={setNodeId}
                options={requiredNodeOptions}
                placeholder="选择绑定节点"
                disabled={Boolean(editing)}
              />
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              <Label>适用节点范围</Label>
              <Select
                value={nodeId}
                onChange={setNodeId}
                options={optionalNodeOptions}
                placeholder="全局（所有节点可用）"
              />
            </div>
          )}
        </div>

        {/* Mode-specific fields */}
        {(mode === 'socks5' || mode === 'http') && (
          <div className="flex flex-col gap-3 rounded-[9px] border border-border bg-muted/30 p-3.5">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_130px]">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ob-server">代理地址</Label>
                <Input
                  id="ob-server"
                  className="tabular-mono"
                  value={server}
                  onChange={(e) => setServer(e.target.value)}
                  placeholder="127.0.0.1 或 proxy.example.com"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ob-port">端口</Label>
                <Input
                  id="ob-port"
                  className="tabular-mono"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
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
                  onChange={(e) => setUsername(e.target.value)}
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
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={editing?.settings?.has_password ? '••••••••' : '留空表示无认证'}
                />
              </div>
            </div>
            {mode === 'http' && (
              <label className="flex items-center gap-2 text-[13px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={useTls}
                  onChange={(e) => setUseTls(e.target.checked)}
                  className="size-4 accent-primary"
                />
                <span>启用 HTTPS（TLS）连接上游 HTTP 代理</span>
              </label>
            )}
          </div>
        )}

        {mode === 'node' && (
          <div className="flex flex-col gap-3 rounded-[9px] border border-border bg-muted/30 p-3.5">
            <div className="flex items-start gap-2 rounded-[7px] border border-info-border bg-info-soft px-3 py-2 text-[12.5px] text-info">
              <Info className="mt-0.5 size-4 shrink-0" />
              <span>
                建议专门建一个中转专用用户用于节点链式转发，避免与普通订阅用户混淆或误删导致链路中断。
              </span>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label>目标落地入站</Label>
                <Select
                  value={targetInboundId}
                  onChange={setTargetInboundId}
                  options={inboundOptions}
                  placeholder="选择目标入站"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label>链式转发使用的用户</Label>
                <Select
                  value={viaUserId}
                  onChange={setViaUserId}
                  options={userOptions}
                  placeholder="选择用户"
                />
              </div>
            </div>
          </div>
        )}

        {mode === 'direct' && (
          <div className="grid grid-cols-1 gap-3 rounded-[9px] border border-border bg-muted/30 p-3.5 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ob-send-through">出口源 IP（send_through，可选）</Label>
              <Input
                id="ob-send-through"
                className="tabular-mono"
                value={sendThrough}
                onChange={(e) => setSendThrough(e.target.value)}
                placeholder="例如：203.0.113.10 或 2001:db8::1"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>域名解析策略</Label>
              <Select
                value={domainStrategy}
                onChange={setDomainStrategy}
                options={DOMAIN_STRATEGIES}
              />
            </div>
          </div>
        )}

        {mode === 'warp_auto' && (
          <div className="flex flex-col gap-3 rounded-[9px] border border-border bg-muted/30 p-3.5">
            <div className="flex items-start gap-2 rounded-[7px] border border-info-border bg-info-soft px-3 py-2 text-[12.5px] text-info">
              <Sparkles className="mt-0.5 size-4 shrink-0" />
              <span>
                当任意节点绑定引用了本出站的路由方案时，主控会自动为该节点注册专属 WARP 账户并下发配置，可在出站列表展开查看各节点注册状态。
              </span>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ob-mtu">MTU（默认 1280）</Label>
                <Input
                  id="ob-mtu"
                  className="tabular-mono"
                  value={mtu}
                  onChange={(e) => setMtu(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label>域名解析策略</Label>
                <Select
                  value={domainStrategy}
                  onChange={setDomainStrategy}
                  options={DOMAIN_STRATEGIES}
                />
              </div>
            </div>
          </div>
        )}

        {(mode === 'warp_import' || mode === 'wireguard') && (
          <div className="flex flex-col gap-3 rounded-[9px] border border-border bg-muted/30 p-3.5">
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
                  onChange={(e) => setSecretKey(e.target.value)}
                  placeholder={editing?.settings?.has_secret_key ? '••••••••' : 'Base64 私钥'}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="wg-pk">对端公钥（peer_public_key）</Label>
                <Input
                  id="wg-pk"
                  className="tabular-mono"
                  value={peerPublicKey}
                  onChange={(e) => setPeerPublicKey(e.target.value)}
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
                  onChange={(e) => setEndpoint(e.target.value)}
                  placeholder="engage.cloudflareclient.com:2408"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="wg-addr">本地隧道地址（逗号分隔）</Label>
                <Input
                  id="wg-addr"
                  className="tabular-mono"
                  value={address}
                  onChange={(e) => setAddress(e.target.value)}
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
                  onChange={(e) => setReserved(e.target.value)}
                  placeholder="例如：12, 34, 56"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="wg-mtu">MTU</Label>
                <Input
                  id="wg-mtu"
                  className="tabular-mono"
                  value={mtu}
                  onChange={(e) => setMtu(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label>域名策略</Label>
                <Select
                  value={domainStrategy}
                  onChange={setDomainStrategy}
                  options={DOMAIN_STRATEGIES}
                />
              </div>
            </div>
          </div>
        )}

        {formErr && (
          <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{formErr}</span>
          </div>
        )}
      </form>
    </Dialog>
  )
}
