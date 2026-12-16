import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, Loader2 } from 'lucide-react'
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
import { getInboundDisplayName } from '@/lib/protocols'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'
import {
  DEFAULT_HTTP_PORT,
  DEFAULT_SOCKS5_PORT,
  DEFAULT_WG_ADDRESS,
  DEFAULT_WG_ENDPOINT,
  DEFAULT_WG_MTU,
  isCreateOutboundDirty,
} from './outboundDirty'
import {
  normalizeDomainStrategy,
  parseAddressList,
  parseReserved,
  resolveOutboundEgressPair,
  type CreateMode,
} from './outboundFormConfig'
import { OutboundModeFields, OutboundModePicker } from './OutboundModeFields'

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
  // direct / socks5 / http egress source IPs
  const [sendThroughV4, setSendThroughV4] = useState('')
  const [sendThroughV6, setSendThroughV6] = useState('')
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

  const { dirty: editDirty, rebaseline } = useModalDirty(open && Boolean(editing), {
    mode,
    name,
    nodeId,
    server,
    port,
    username,
    password,
    useTls,
    sendThroughV4,
    sendThroughV6,
    domainStrategy,
    targetInboundId,
    viaUserId,
    secretKey,
    peerPublicKey,
    preSharedKey,
    endpoint,
    address,
    reserved,
    mtu,
  })
  const createDirty =
    open &&
    !editing &&
    isCreateOutboundDirty({
      mode,
      name,
      nodeId,
      server,
      port,
      username,
      password,
      useTls,
      sendThroughV4,
      sendThroughV6,
      domainStrategy,
      targetInboundId,
      viaUserId,
      secretKey,
      peerPublicKey,
      preSharedKey,
      endpoint,
      address,
      reserved,
      mtu,
    })
  const isDirty = editing ? editDirty : createDirty
  const initKeyRef = useRef<string | null>(null)
  const editingId = editing?.id ?? null

  useEffect(() => {
    if (!open) {
      initKeyRef.current = null
      return
    }
    const key = editingId === null ? 'new' : `edit:${editingId}`
    if (initKeyRef.current === key) return
    initKeyRef.current = key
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
      const pair = resolveOutboundEgressPair(editing)
      setSendThroughV4(pair.v4)
      setSendThroughV6(pair.v6)
      setDomainStrategy(normalizeDomainStrategy(s.domain_strategy))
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
      setPort(DEFAULT_SOCKS5_PORT)
      setUsername('')
      setPassword('')
      setUseTls(false)
      setSendThroughV4('')
      setSendThroughV6('')
      setDomainStrategy('')
      setTargetInboundId('')
      setViaUserId('')
      setSecretKey('')
      setPeerPublicKey('')
      setPreSharedKey('')
      setEndpoint(DEFAULT_WG_ENDPOINT)
      setAddress(DEFAULT_WG_ADDRESS)
      setReserved('')
      setMtu(DEFAULT_WG_MTU)
    }
    rebaseline()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, editingId, rebaseline])

  const selectedNode = useMemo(() => {
    const id = Number(nodeId)
    if (!id) return null
    return nodes.find((n) => n.id === id) ?? null
  }, [nodes, nodeId])

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const optionalNodeOptions: SelectOption[] = useMemo(
    () => [
      { value: '', label: '全局（所有服务器可用）' },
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
        label: `${getInboundDisplayName(inb)} (${inb.protocol.toUpperCase()} :${inb.port})`,
        badge: nodeNameMap.get(inb.node_id) ?? `服务器 #${inb.node_id}`,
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
          const prev = editing.settings ?? {}
          settings = {
            ...(editing.type === 'socks5' && typeof prev.udp === 'boolean' ? { udp: prev.udp } : {}),
            ...(editing.type === 'http' && prev.server_name ? { server_name: prev.server_name } : {}),
            server: server.trim(),
            port: p,
            username: username.trim() || undefined,
            password: password || undefined,
            ...(editing.type === 'http' ? { tls: useTls } : {}),
            send_through_v4: sendThroughV4.trim() || undefined,
            send_through_v6: sendThroughV6.trim() || undefined,
          }
        } else if (editing.type === 'direct') {
          settings = {
            send_through_v4: sendThroughV4.trim() || undefined,
            send_through_v6: sendThroughV6.trim() || undefined,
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
            const addrs = parseAddressList(address)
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
          setFormErr('WARP 手动导入必须绑定一台服务器')
          return
        }
        const addrs = parseAddressList(address)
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
          setFormErr('自建 WireGuard 出站必须绑定一台服务器')
          return
        }
        const addrs = parseAddressList(address)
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
            send_through_v4: sendThroughV4.trim() || undefined,
            send_through_v6: sendThroughV6.trim() || undefined,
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
        toast.success(`已创建服务器链式出站「${trimmedName}」`)
        onOpenChange(false)
        return
      }

      // direct
      await createOutbound.mutateAsync({
        name: trimmedName,
        type: 'direct',
        node_id: nodeId ? Number(nodeId) : null,
        settings: {
          send_through_v4: sendThroughV4.trim() || undefined,
          send_through_v6: sendThroughV6.trim() || undefined,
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
      dirty={isDirty}
      closeable={!busy}
      wide
      title={editing ? `编辑出站 · ${editing.name}` : '新建出站'}
      description={
        editing
          ? `标识 ${editing.tag} · 类型不可更改，留空密码或私钥将保留原加密凭据`
          : '先选择出站类型，再填写对应配置'
      }
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={busy}>
            取消
          </Button>
          <Button variant="default" type="submit" form="outbound-form" disabled={busy}>
            {busy ? <Loader2 className="animate-spin" /> : null}
            {editing ? '保存修改' : '创建出站'}
          </Button>
        </>
      )}
    >
      <form id="outbound-form" onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
        {!editing && (
          <OutboundModePicker
            mode={mode}
            onSelectMode={(nextMode) => {
              setMode(nextMode)
              setFormErr('')
              if (nextMode === 'http') setPort(DEFAULT_HTTP_PORT)
              else if (nextMode === 'socks5') setPort(DEFAULT_SOCKS5_PORT)
            }}
          />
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
              <div className="flex h-9 items-center rounded-[8px] border border-primary-border bg-primary-soft px-3 text-[12.5px] font-medium text-primary-ink">
                全局（每台引用服务器自动注册独立 WARP 账户）
              </div>
            </div>
          ) : mode === 'warp_import' || mode === 'wireguard' ? (
            <div className="flex flex-col gap-1.5">
              <Label>绑定服务器（必填）</Label>
              <Select
                value={nodeId}
                onChange={setNodeId}
                options={requiredNodeOptions}
                placeholder="选择绑定服务器"
                disabled={Boolean(editing)}
              />
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              <Label>适用服务器范围</Label>
              <Select
                value={nodeId}
                onChange={(nextNodeId) => {
                  setNodeId(nextNodeId)
                  if (!nextNodeId) {
                    // 切换为全局时清空本机出口选择，避免跨节点误绑
                    setSendThroughV4('')
                    setSendThroughV6('')
                    return
                  }
                  if (nextNodeId !== nodeId) {
                    // B13：切换节点时清除不属于新节点的已选地址；B02：旧端代理出站禁止带入源地址
                    const nextNode = nodes.find((n) => String(n.id) === nextNodeId)
                    const supportsDual = Boolean(
                      nextNode?.capabilities?.includes('outbound.send_through_dual.v1'),
                    )
                    if ((mode === 'socks5' || mode === 'http') && !supportsDual) {
                      setSendThroughV4('')
                      setSendThroughV6('')
                      return
                    }
                    const nextAddrs = nextNode?.local_addrs ?? []
                    const v4Set = new Set(
                      nextAddrs.filter((a) => a.family === 'ipv4').map((a) => a.ip),
                    )
                    const v6Set = new Set(
                      nextAddrs.filter((a) => a.family === 'ipv6').map((a) => a.ip),
                    )
                    if (sendThroughV4.trim() && !v4Set.has(sendThroughV4.trim())) {
                      setSendThroughV4('')
                    }
                    if (sendThroughV6.trim() && !v6Set.has(sendThroughV6.trim())) {
                      setSendThroughV6('')
                    }
                  }
                }}
                options={optionalNodeOptions}
                placeholder="全局（所有服务器可用）"
              />
            </div>
          )}
        </div>

        <OutboundModeFields
          mode={mode}
          editing={editing}
          selectedNode={selectedNode}
          server={server}
          onServerChange={setServer}
          port={port}
          onPortChange={setPort}
          username={username}
          onUsernameChange={setUsername}
          password={password}
          onPasswordChange={setPassword}
          useTls={useTls}
          onUseTlsChange={setUseTls}
          targetInboundId={targetInboundId}
          onTargetInboundIdChange={setTargetInboundId}
          viaUserId={viaUserId}
          onViaUserIdChange={setViaUserId}
          inboundOptions={inboundOptions}
          userOptions={userOptions}
          sendThroughV4={sendThroughV4}
          onSendThroughV4Change={setSendThroughV4}
          sendThroughV6={sendThroughV6}
          onSendThroughV6Change={setSendThroughV6}
          domainStrategy={domainStrategy}
          onDomainStrategyChange={setDomainStrategy}
          secretKey={secretKey}
          onSecretKeyChange={setSecretKey}
          peerPublicKey={peerPublicKey}
          onPeerPublicKeyChange={setPeerPublicKey}
          endpoint={endpoint}
          onEndpointChange={setEndpoint}
          address={address}
          onAddressChange={setAddress}
          reserved={reserved}
          onReservedChange={setReserved}
          mtu={mtu}
          onMtuChange={setMtu}
        />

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
