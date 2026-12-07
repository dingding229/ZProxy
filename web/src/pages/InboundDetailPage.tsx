import { useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangle, Inbox, Plus } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import {
  formatInboundDeleteError,
  useDeleteInbound,
  useInbound,
  useUpdateInbound,
} from '@/api/inbounds'
import { useDeleteForward, useInboundRelays } from '@/api/forwards'
import { ApiError } from '@/api/http'
import type { Forward } from '@/api/types'
import { fmtBytes, fmtTime } from '@/lib/format'
import {
  formatInboundListen,
  getInboundLayerTags,
  isCertExpiringSoon,
  summarizeInboundSettings,
} from '@/lib/protocols'
import {
  deriveRelayNetwork,
  formatForwardListen,
  FORWARD_HEALTH_ERROR_ZH,
  isDevRelaysEnabled,
  isPortRangeInbound,
} from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { Badge, ProtocolBadge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { MaskedSecret } from '@/components/ui/masked-secret'
import { InboundFormDialog } from '@/components/InboundFormDialog'
import { ForwardListenCell, ForwardStatusBadge } from '@/components/forwards/ForwardShared'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { AddRelayDialog } from '@/components/forwards/AddRelayDialog'

export function InboundDetailPage({ inboundId }: { inboundId: number }) {
  const navigate = useNavigate()
  const relaysEnabled = isDevRelaysEnabled()

  const [editInboundOpen, setEditInboundOpen] = useState(false)
  const [confirmDeleteInbound, setConfirmDeleteInbound] = useState(false)
  const [addRelayOpen, setAddRelayOpen] = useState(false)
  const [editRelayTarget, setEditRelayTarget] = useState<Forward | null>(null)
  const [deleteRelayTarget, setDeleteRelayTarget] = useState<Forward | null>(null)

  const inboundQ = useInbound(inboundId)
  const nodesQ = useNodes()
  const relaysQ = useInboundRelays(inboundId, {
    enabled: relaysEnabled && Boolean(inboundQ.data),
  })

  const updateInboundMut = useUpdateInbound(inboundId)
  const deleteInboundMut = useDeleteInbound()
  const deleteForwardMut = useDeleteForward()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])

  const ib = inboundQ.data
  const relays = useMemo(() => relaysQ.data?.relays ?? [], [relaysQ.data?.relays])

  if (inboundQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-10 w-64" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 w-full" />
          ))}
        </div>
        <Skeleton className="h-56 w-full" />
      </div>
    )
  }

  if (inboundQ.isError || !ib) {
    const isNotFound =
      (inboundQ.error instanceof ApiError && inboundQ.error.status === 404) ||
      (!inboundQ.isError && !ib)
    if (isNotFound) {
      return (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Inbox />}
              title="入站配置不存在"
              description="该入站可能已被删除，或访问的链接无效。"
              action={
                <Button variant="outline" onClick={() => void navigate({ to: '/inbounds' })}>
                  返回入站列表
                </Button>
              }
            />
          </CardContent>
        </Card>
      )
    }
    return (
      <ErrorState
        title="无法加载入站详情"
        message={inboundQ.error instanceof Error ? inboundQ.error.message : '请检查主控服务状态'}
        onRetry={() => void inboundQ.refetch()}
      />
    )
  }

  const landingNode = nodeMap.get(ib.node_id)
  const landingNodeName = ib.node_name || landingNode?.name || `节点 #${ib.node_id}`
  const landingAddr = landingNode?.relay_address || landingNode?.address || ''
  const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
  const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
  const certNotAfter = ib.cert_ref?.not_after ?? ib.cert_info?.not_after
  const certWarn = Boolean(certNotAfter && isCertExpiringSoon(certNotAfter))
  const portRange = isPortRangeInbound(ib)
  const derivedNet = deriveRelayNetwork(ib)
  const relayUp = relays.reduce((s, f) => s + f.today_up, 0)
  const relayDown = relays.reduce((s, f) => s + f.today_down, 0)

  const handleToggleEnabled = async () => {
    try {
      await updateInboundMut.mutateAsync({ enabled: !ib.enabled })
      toast.success(
        ib.enabled
          ? `已停用入站「${ib.tag}」${relaysEnabled && relays.length ? `，${relays.length} 个关联中转入口已自动暂停` : ''}`
          : `已启用入站「${ib.tag}」${relaysEnabled && relays.length ? `，${relays.length} 个关联中转入口已恢复` : ''}`,
      )
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '切换入站状态失败')
    }
  }

  const handleDeleteInbound = async () => {
    try {
      const res = await deleteInboundMut.mutateAsync({ id: ib.id, nodeId: ib.node_id })
      const delCount = res.deleted_relays?.length ?? 0
      toast.success(
        delCount > 0
          ? `已删除入站「${ib.tag}」，并一并删除 ${delCount} 个关联中转入口`
          : `已删除入站「${ib.tag}」`,
      )
      void navigate({ to: '/inbounds' })
    } catch (err) {
      toast.error(formatInboundDeleteError(err))
    }
  }

  const handleDeleteRelay = async () => {
    if (!deleteRelayTarget) return
    try {
      await deleteForwardMut.mutateAsync({
        id: deleteRelayTarget.id,
        nodeId: deleteRelayTarget.node_id,
        relayInboundId: ib.id,
      })
      toast.success(`已删除中转入口「${deleteRelayTarget.name}」`)
      setDeleteRelayTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除中转入口失败')
    }
  }

  const deleteConfirmDesc =
    relaysEnabled && relays.length > 0
      ? `确定删除入站「${ib.tag}」吗？以下 ${relays.length} 个关联中转入口将一并级联删除：${relays
          .map((rf) => `${rf.node_name} :${rf.port}`)
          .join('、')}。`
      : `确定删除入站「${ib.tag}」吗？此操作不可撤销。`

  return (
    <div className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="tabular-mono m-0 text-[22px] font-bold tracking-[-0.025em]">{ib.tag}</h1>
            <ProtocolBadge protocol={ib.protocol} />
            {layerTags.map((t) => (
              <Badge key={t} className="text-[11px]">
                {t}
              </Badge>
            ))}
            {ib.enabled ? (
              <Badge variant="success">
                <StatusDot variant="success" />
                启用
              </Badge>
            ) : (
              <Badge>
                <StatusDot variant="muted" />
                已停用
              </Badge>
            )}
          </div>
          <p className="mt-1 text-[13px] text-muted-foreground">
            <Link
              to="/nodes/$nodeId"
              params={{ nodeId: String(ib.node_id) }}
              className="text-primary-ink hover:underline"
            >
              {landingNodeName}
            </Link>
            {' · '}
            <span className="tabular-mono">{listen.primary}</span>（{listen.sub}）
            {' · '}
            <span className={certWarn ? 'font-medium text-warning' : ''}>
              {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info, ib.cert_ref)}
            </span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            disabled={updateInboundMut.isPending}
            onClick={() => void handleToggleEnabled()}
          >
            {ib.enabled ? '停用入站' : '启用入站'}
          </Button>
          <Button variant="outline" onClick={() => setEditInboundOpen(true)}>
            编辑入站
          </Button>
          <Button
            variant="ghost"
            className="text-destructive hover:bg-destructive-soft hover:text-destructive"
            onClick={() => setConfirmDeleteInbound(true)}
          >
            删除入站
          </Button>
        </div>
      </div>

      {ib.warnings && ib.warnings.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-warning/40 bg-warning-soft px-4 py-3 text-[13px]">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
          <div className="flex flex-col gap-1">
            <div className="font-semibold">配置提示</div>
            <ul className="m-0 list-disc pl-4 text-[12px] text-foreground/90">
              {ib.warnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {relaysEnabled && !ib.enabled && relays.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-warning/40 bg-warning-soft px-4 py-3 text-[13px]">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
            <div>
              <div className="font-semibold">
                入站已停用，{relays.length} 个关联中转入口已自动暂停
              </div>
              <div className="text-[12px] text-muted-foreground">
                重新启用该入站后，所有关联中转入口将自动恢复下发。
              </div>
            </div>
          </div>
          <Button variant="outline" size="sm" onClick={() => void handleToggleEnabled()}>
            立即启用
          </Button>
        </div>
      )}

      {/* KPIs */}
      <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="监听地址"
          value={<span className="tabular-mono text-[18px]">{listen.primary}</span>}
          meta={listen.sub}
        />
        <KpiCard
          label="授权与日志"
          value={ib.all_users ? '全部用户' : `${ib.user_ids.length} 名指定用户`}
          meta={`访问日志：${ib.access_log ? '开启' : '关闭'}`}
        />
        {relaysEnabled ? (
          <>
            <KpiCard
              label="入口概况"
              value={portRange ? '仅直连' : `1 + ${relays.length}`}
              meta={portRange ? '端口范围类暂不支持中转' : `1 直连 · ${relays.length} 个中转入口`}
            />
            <KpiCard
              label="今日经中转流量"
              value={fmtBytes(relayUp + relayDown)}
              meta={
                <span className="tabular-mono flex items-center gap-2">
                  <span className="text-[var(--chart-up)]">↑ {fmtBytes(relayUp)}</span>
                  <span className="text-[var(--chart-down)]">↓ {fmtBytes(relayDown)}</span>
                </span>
              }
            />
          </>
        ) : (
          <>
            <KpiCard
              label="落地地址"
              value={
                <span className="tabular-mono text-[15px] break-all">
                  {portRange
                    ? landingAddr
                      ? `${landingAddr}（每用户端口）`
                      : '每用户端口'
                    : landingAddr
                      ? `${landingAddr}:${ib.port}`
                      : '—'}
                </span>
              }
              meta={landingNodeName}
            />
            <KpiCard
              label="证书 / 密钥"
              value={
                ib.cert_ref ? (
                  <Link
                    to="/certificates"
                    className={certWarn ? 'text-[16px] text-warning hover:underline' : 'text-[16px] text-primary-ink hover:underline'}
                  >
                    {ib.cert_ref.name}
                  </Link>
                ) : ib.cert_info ? (
                  <span className={certWarn ? 'text-[16px] text-warning' : 'text-[16px]'}>
                    {ib.cert_info.subject_cn}
                  </span>
                ) : ib.public_key ? (
                  <span className="text-[16px]">REALITY 公钥已生成</span>
                ) : (
                  <span className="text-[16px] text-muted-foreground">—</span>
                )
              }
              meta={
                ib.cert_ref
                  ? `证书库 · 到期：${fmtTime(ib.cert_ref.not_after, 'full')}`
                  : ib.cert_info
                    ? `到期：${fmtTime(ib.cert_info.not_after, 'full')}`
                    : ib.public_key
                      ? `${ib.public_key.slice(0, 16)}…`
                      : '无独立证书'
              }
            />
          </>
        )}
      </div>

      {/* XHTTP Split (上下行分离) */}
      {ib.xhttp_split && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>上下行分离（XHTTP Split）</CardTitle>
              <CardDescription>
                上行通过 CDN 回源至本入站，下行直连同节点 REALITY 入站
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 gap-3 text-[13px] sm:grid-cols-3">
              <div className="flex flex-col gap-0.5">
                <span className="text-[12px] text-muted-foreground">下行 REALITY 入站</span>
                <Link
                  to="/inbounds/$inboundId"
                  params={{ inboundId: String(ib.xhttp_split.download_inbound_id) }}
                  className="tabular-mono font-semibold text-primary-ink hover:underline"
                >
                  {ib.xhttp_split.download_inbound_tag || `#${ib.xhttp_split.download_inbound_id}`}
                </Link>
              </div>
              <div className="flex flex-col gap-0.5">
                <span className="text-[12px] text-muted-foreground">CDN 入口</span>
                <span className="tabular-mono font-medium">
                  {ib.xhttp_split.cdn_host}:{ib.xhttp_split.cdn_port}
                </span>
              </div>
              <div className="flex flex-col gap-0.5">
                <span className="text-[12px] text-muted-foreground">下行地址</span>
                <span className="tabular-mono font-medium">
                  {ib.xhttp_split.download_host || '（默认节点公网地址）'}
                </span>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* VLESS Encryption client string (detail only, never shown in list) */}
      {ib.vless_encryption && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>VLESS Encryption</CardTitle>
              <CardDescription>
                客户端配置使用的加密串（由服务端 decryption 自动派生），默认打码保护
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <MaskedSecret label="vless_encryption（客户端）" value={ib.vless_encryption} />
          </CardContent>
        </Card>
      )}

      {/* User Ports Table (for port-range inbounds like SS2022 chacha20 / Snell) */}
      {(portRange || (ib.user_ports && ib.user_ports.length > 0)) && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>已分配用户端口（{ib.user_ports?.length ?? 0}）</CardTitle>
              <CardDescription>
                每用户独占一个监听端口，系统在配置的端口范围内自动分配
              </CardDescription>
            </div>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>用户</TableHead>
                  <TableHead className="text-right">分配端口</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {!ib.user_ports || ib.user_ports.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={2} className="py-6 text-center text-muted-foreground">
                      暂无已分配的用户端口
                    </TableCell>
                  </TableRow>
                ) : (
                  ib.user_ports.map((up) => (
                    <TableRow key={`${up.user_id}-${up.port}`}>
                      <TableCell className="whitespace-nowrap font-medium">
                        <Link
                          to="/users/$userId"
                          params={{ userId: String(up.user_id) }}
                          className="text-primary-ink hover:underline"
                        >
                          {up.user_name || `用户 #${up.user_id}`}
                        </Link>
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right font-semibold">
                        :{up.port}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      {/* E1 Relay Entries Section (gated behind zproxy_dev_relays) */}
      {relaysEnabled && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>中转入口（{relays.length}）</CardTitle>
              <CardDescription>
                {portRange
                  ? `端口范围类入站（${listen.primary}）暂不支持中转入口`
                  : `中转入口目标（${landingAddr ? `${landingAddr}:${ib.port}` : `:${ib.port}`}）与协议（${derivedNet.toUpperCase()}）跟随本入站自动同步，流量不重复计入用户`}
              </CardDescription>
            </div>
            <Button
              size="sm"
              disabled={portRange}
              title={portRange ? '端口范围类入站（Snell / SS2022 ChaCha20）第一版不支持中转入口' : undefined}
              onClick={() => setAddRelayOpen(true)}
            >
              <Plus />
              添加中转入口
            </Button>
          </CardHeader>

          {portRange && (
            <CardContent className="pb-0">
              <div className="flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2 text-[12px] text-primary-ink">
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                <span>
                  端口范围类入站（Snell / SS2022 ChaCha20 按用户分配独立端口）第一版不支持中转入口。
                </span>
              </div>
            </CardContent>
          )}

          {relaysQ.isLoading ? (
            <CardContent className="flex flex-col gap-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </CardContent>
          ) : (
            <>
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>中转节点</TableHead>
                      <TableHead>监听</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>落地可达性</TableHead>
                      <TableHead className="text-right">今日流量</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {relays.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                          {portRange
                            ? '端口范围类入站暂不支持中转入口'
                            : '暂无中转入口，点击右上角「添加中转入口」即可批量创建'}
                        </TableCell>
                      </TableRow>
                    ) : (
                      relays.map((rf) => {
                        const rNode = nodeMap.get(rf.node_id)
                        const h = rf.health[0]
                        return (
                          <TableRow key={rf.id}>
                            <TableCell className="whitespace-nowrap">
                              <Link
                                to="/nodes/$nodeId"
                                params={{ nodeId: String(rf.node_id) }}
                                className="font-semibold text-primary-ink hover:underline"
                              >
                                {rf.node_name || rNode?.name || `#${rf.node_id}`}
                              </Link>
                              {rNode?.address && (
                                <div className="tabular-mono text-[11px] text-muted-foreground">
                                  {rNode.address}
                                </div>
                              )}
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardListenCell
                                listen={rf.listen}
                                port={rf.port}
                                network={rf.network}
                              />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardStatusBadge forward={rf} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              {!ib.enabled || !rf.enabled ? (
                                <span className="text-muted-foreground">—</span>
                              ) : rf.status === 'offline' ? (
                                <Badge variant="warning">节点离线</Badge>
                              ) : !rf.health_check ? (
                                <Badge>未开启</Badge>
                              ) : !h ? (
                                <Badge>等待探测</Badge>
                              ) : h.ok ? (
                                <Badge variant="success">
                                  <StatusDot variant="success" />
                                  {h.latency_ms} ms
                                </Badge>
                              ) : (
                                <Badge variant="destructive">
                                  <StatusDot variant="destructive" />
                                  {FORWARD_HEALTH_ERROR_ZH[h.error] ?? h.error}
                                </Badge>
                              )}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                              ↑ {fmtBytes(rf.today_up)} · ↓ {fmtBytes(rf.today_down)}
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-right">
                              <div className="inline-flex items-center gap-1">
                                <Link
                                  to="/forwards/$forwardId"
                                  params={{ forwardId: String(rf.id) }}
                                >
                                  <Button variant="outline" size="sm">
                                    详情
                                  </Button>
                                </Link>
                                <Button
                                  variant="outline"
                                  size="sm"
                                  onClick={() => setEditRelayTarget(rf)}
                                >
                                  编辑
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                                  onClick={() => setDeleteRelayTarget(rf)}
                                >
                                  删除
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        )
                      })
                    )}
                  </TableBody>
                </Table>
              </div>

              <div className="flex flex-col gap-2 p-3 md:hidden">
                {relays.length === 0 ? (
                  <div className="py-4 text-center text-[13px] text-muted-foreground">
                    {portRange ? '端口范围类入站暂不支持中转入口' : '暂无中转入口'}
                  </div>
                ) : (
                  relays.map((rf) => (
                    <Link
                      key={rf.id}
                      to="/forwards/$forwardId"
                      params={{ forwardId: String(rf.id) }}
                      className="flex flex-col gap-1 rounded-[8px] border border-border bg-muted p-3 no-underline"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <strong className="text-[13px] text-foreground">{rf.node_name}</strong>
                        <ForwardStatusBadge forward={rf} />
                      </div>
                      <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                        <span>{formatForwardListen(rf.listen, rf.port)}</span>
                        <span>
                          ↑ {fmtBytes(rf.today_up)} · ↓ {fmtBytes(rf.today_down)}
                        </span>
                      </div>
                    </Link>
                  ))
                )}
              </div>
            </>
          )}
        </Card>
      )}

      <InboundFormDialog
        open={editInboundOpen}
        onOpenChange={setEditInboundOpen}
        editId={ib.id}
      />

      {relaysEnabled && (
        <AddRelayDialog
          open={addRelayOpen}
          onOpenChange={setAddRelayOpen}
          inbound={ib}
          landingNodeName={landingNodeName}
          landingNodeAddress={landingAddr}
        />
      )}

      <ForwardFormDialog
        open={Boolean(editRelayTarget)}
        onOpenChange={(v) => {
          if (!v) setEditRelayTarget(null)
        }}
        existing={editRelayTarget}
      />

      <ConfirmDialog
        open={confirmDeleteInbound}
        onOpenChange={setConfirmDeleteInbound}
        title="删除入站"
        description={deleteConfirmDesc}
        confirmLabel={
          relaysEnabled && relays.length > 0
            ? `确认删除（含 ${relays.length} 个中转）`
            : '确认删除'
        }
        destructive
        loading={deleteInboundMut.isPending}
        onConfirm={() => void handleDeleteInbound()}
      />

      <ConfirmDialog
        open={Boolean(deleteRelayTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteRelayTarget(null)
        }}
        title="删除中转入口"
        description={
          deleteRelayTarget ? `确定删除中转入口「${deleteRelayTarget.name}」吗？` : ''
        }
        confirmLabel="确认删除"
        destructive
        loading={deleteForwardMut.isPending}
        onConfirm={() => void handleDeleteRelay()}
      />
    </div>
  )
}
