import { Suspense, lazy, useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangle, Inbox, Pencil, Power, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import {
  formatInboundDeleteError,
  useDeleteInbound,
  useInbound,
  useUpdateInbound,
} from '@/api/inbounds'
import { useDeleteForward, useForwards, useInboundRelays } from '@/api/forwards'
import { useInboundExtEntries } from '@/api/extEntries'
import { ApiError } from '@/api/http'
import type { Forward } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import {
  formatInboundListen,
  getInboundDisplayName,
  getInboundLayerTags,
  isCertExpiringSoon,
  summarizeInboundSettings,
} from '@/lib/protocols'
import {
  formatForwardDeleteError,
  formatPortRange,
  getForwardLandingInboundId,
  isPortRangeInbound,
} from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { DetailPageHeader } from '@/components/ui/detail-page-header'
import { Badge, ProtocolBadge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent, KpiCard } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { AddRelayDialog } from '@/components/forwards/AddRelayDialog'
import { Tabs } from '@/components/ui/tabs'
import { ConfigHistoryPanel } from '@/components/history/ConfigHistoryPanel'
import { ExtEntriesCard } from '@/components/extEntries/ExtEntriesCard'
import { InboundDetailExtraCards } from './inbounds/InboundDetailExtraCards'

const InboundFormDialog = lazy(() =>
  import('@/components/inbounds/InboundFormDialog').then((m) => ({
    default: m.InboundFormDialog,
  })),
)

export function InboundDetailPage({ inboundId }: { inboundId: number }) {
  const navigate = useNavigate()

  const [editInboundOpen, setEditInboundOpen] = useState(false)
  const [detailTab, setDetailTab] = useState<'overview' | 'history'>('overview')
  const [confirmDeleteInbound, setConfirmDeleteInbound] = useState(false)
  const [addRelayOpen, setAddRelayOpen] = useState(false)
  const [editRelayTarget, setEditRelayTarget] = useState<Forward | null>(null)
  const [deleteRelayTarget, setDeleteRelayTarget] = useState<Forward | null>(null)

  const inboundQ = useInbound(inboundId)
  const nodesQ = useNodes()
  const isOverviewTab = detailTab === 'overview'
  const relaysQ = useInboundRelays(inboundId, {
    enabled: Boolean(inboundQ.data) && isOverviewTab,
  })
  const allRelaysQ = useForwards(
    undefined,
    { enabled: Boolean(inboundQ.data) && isOverviewTab },
  )
  const extEntriesQ = useInboundExtEntries(inboundId, {
    enabled: Boolean(inboundQ.data) && isOverviewTab,
  })

  const updateInboundMut = useUpdateInbound(inboundId)
  const deleteInboundMut = useDeleteInbound()
  const deleteForwardMut = useDeleteForward()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])

  const ib = inboundQ.data
  const relays = useMemo(() => {
    const byId = new Map<number, Forward>()
    for (const r of relaysQ.data?.relays ?? []) {
      byId.set(r.id, r)
    }
    for (const r of allRelaysQ.data?.forwards ?? []) {
      if (getForwardLandingInboundId(r) === inboundId && !byId.has(r.id)) {
        byId.set(r.id, r)
      }
    }
    return Array.from(byId.values())
  }, [relaysQ.data?.relays, allRelaysQ.data?.forwards, inboundId])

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
        <SlowLoadHint loading={inboundQ.isLoading} onRetry={() => void inboundQ.refetch()} />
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
  const landingNodeName = ib.node_name || landingNode?.name || `服务器 #${ib.node_id}`
  const landingAddr = landingNode?.relay_address || landingNode?.address || ''
  const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings, ib.public_port)
  const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
  const certNotAfter = ib.cert_ref?.not_after ?? ib.cert_info?.not_after
  const certWarn = Boolean(certNotAfter && isCertExpiringSoon(certNotAfter))
  const portRange = isPortRangeInbound(ib)
  const relayUp = relays.reduce((s, f) => s + f.today_up, 0)
  const relayDown = relays.reduce((s, f) => s + f.today_down, 0)

  const handleToggleEnabled = async () => {
    try {
      await updateInboundMut.mutateAsync({ enabled: !ib.enabled })
      toast.success(
        ib.enabled
          ? `已停用入站「${getInboundDisplayName(ib)}」${relays.length ? `，${relays.length} 条关联转发已自动暂停` : ''}`
          : `已启用入站「${getInboundDisplayName(ib)}」${relays.length ? `，${relays.length} 条关联转发已恢复` : ''}`,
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
          ? `已删除入站「${getInboundDisplayName(ib)}」，并一并删除 ${delCount} 条关联转发`
          : `已删除入站「${getInboundDisplayName(ib)}」`,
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
      toast.success(`已删除转发「${deleteRelayTarget.name}」`)
      setDeleteRelayTarget(null)
    } catch (err) {
      toast.error(formatForwardDeleteError(err))
    }
  }

  const extEntries = extEntriesQ.data ?? []
  const extEntryCount = extEntries.length || ib.ext_entry_count || 0
  const inboundPortStart =
    typeof ib.settings.port_range_start === 'number' && ib.settings.port_range_start > 0
      ? ib.settings.port_range_start
      : ib.port
  const inboundPortEnd =
    typeof ib.settings.port_range_end === 'number' && ib.settings.port_range_end >= inboundPortStart
      ? ib.settings.port_range_end
      : inboundPortStart
  const inboundPortSpan = portRange ? inboundPortEnd - inboundPortStart + 1 : 1
  const inboundDefaultNetwork =
    ib.protocol === 'hysteria2'
      ? 'udp'
      : ib.protocol === 'snell' || ib.protocol === 'ss2022' || ib.protocol === 'socks5'
        ? 'tcp+udp'
        : 'tcp'

  const deleteConfirmParts: string[] = []
  if (relays.length > 0) {
    deleteConfirmParts.push(
      `以下 ${relays.length} 个关联转发将一并级联删除：${relays
        .map((rf) => `${rf.node_name} :${formatPortRange(rf.port, rf.port_end)}`)
        .join('、')}`,
    )
  }
  if (extEntryCount > 0) {
    deleteConfirmParts.push(`同时会一并删除 ${extEntryCount} 个关联外部入口`)
  }
  const deleteConfirmDesc =
    deleteConfirmParts.length > 0
      ? `确定删除入站「${getInboundDisplayName(ib)}」吗？${deleteConfirmParts.join('；')}。`
      : `确定删除入站「${getInboundDisplayName(ib)}」吗？此操作不可撤销。`

  return (
    <div className="flex flex-col gap-5">
      {/* Header */}
      <DetailPageHeader
        title={getInboundDisplayName(ib)}
        badges={
          <>
            <span
              className="tabular-mono rounded border border-border bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground"
              title="创建时生成，用于关联统计与日志，不随端口变化"
            >
              内部标识：{ib.tag}
            </span>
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
          </>
        }
        summary={
          <>
            <Link
              to="/nodes/$nodeId"
              params={{ nodeId: String(ib.node_id) }}
              className="text-primary-ink hover:underline"
            >
              {landingNodeName}
            </Link>
            <span>·</span>
            <span className="tabular-mono">{listen.primary}</span>（{listen.sub}）
            <span>·</span>
            <span className={certWarn ? 'font-medium text-warning' : ''}>
              {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info, ib.cert_ref)}
            </span>
          </>
        }
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              disabled={updateInboundMut.isPending}
              onClick={() => void handleToggleEnabled()}
            >
              <Power />
              {ib.enabled ? '停用入站' : '启用入站'}
            </Button>
            <Button variant="outline" size="sm" onClick={() => setEditInboundOpen(true)}>
              <Pencil />
              编辑入站
            </Button>
            <Button
              variant="destructive-outline"
              size="sm"
              onClick={() => setConfirmDeleteInbound(true)}
            >
              <Trash2 />
              删除入站
            </Button>
          </>
        }
      />

      <Tabs
        value={detailTab}
        onChange={(v) => setDetailTab(v as 'overview' | 'history')}
        items={[
          { value: 'overview', label: '概览' },
          { value: 'history', label: '历史' },
        ]}
      />

      {detailTab === 'history' ? (
        <ConfigHistoryPanel objectType="inbound" objectId={String(ib.id)} compact />
      ) : (
        <>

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

      {!ib.enabled && relays.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-warning/40 bg-warning-soft px-4 py-3 text-[13px]">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
            <div>
              <div className="font-semibold">
                入站已停用，{relays.length} 个关联转发已自动暂停
              </div>
              <div className="text-[12px] text-muted-foreground">
                重新启用该入站后，所有关联转发将自动恢复下发。
              </div>
            </div>
          </div>
          <Button
            variant="outline"
            size="sm"
            disabled={updateInboundMut.isPending}
            onClick={() => void handleToggleEnabled()}
          >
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
          label="访问日志"
          value={ib.access_log ? '开启' : '关闭'}
          meta="授权由套餐订阅节点统一控制"
        />
        <KpiCard
          label="入口概况"
          value={`1 + ${relays.length}${extEntries.length > 0 ? ` + ${extEntries.length}` : ''}`}
          meta={`1 直连 · ${relays.length} 个转发${extEntries.length > 0 ? ` · ${extEntries.length} 个外部入口` : ''}`}
        />
        <KpiCard
          label="今日经转发流量"
          value={fmtBytes(relayUp + relayDown)}
          meta={
            <span className="tabular-mono flex items-center gap-2">
              <span className="text-[var(--chart-up)]">↑ {fmtBytes(relayUp)}</span>
              <span className="text-[var(--chart-down)]">↓ {fmtBytes(relayDown)}</span>
            </span>
          }
        />
      </div>

      <InboundDetailExtraCards
        ib={ib}
        portRange={portRange}
        landingAddr={landingAddr}
        listenPrimary={listen.primary}
        relays={relays}
        relaysLoading={relaysQ.isLoading}
        nodeMap={nodeMap}
        onAddRelay={() => setAddRelayOpen(true)}
        onEditRelay={setEditRelayTarget}
        onDeleteRelay={setDeleteRelayTarget}
      />

      <ExtEntriesCard
        entries={extEntries}
        loading={extEntriesQ.isLoading}
        target={{
          kind: 'inbound',
          id: ib.id,
          targetNodeName: landingNodeName,
          targetNodeAddress: landingNode?.address ?? '',
          targetNodeRelayAddress: landingNode?.relay_address ?? '',
          targetNodeReportedIPv4: landingNode?.reported_ipv4 ?? '',
          targetNodeReportedIPv6: landingNode?.reported_ipv6 ?? '',
          targetListenPort: inboundPortStart,
          targetPublicPort: ib.public_port,
          targetNetwork: inboundDefaultNetwork,
          portSpan: inboundPortSpan,
          landingNodeName,
          landingInboundPort: inboundPortStart,
          landingInboundPortEnd: portRange ? inboundPortEnd : undefined,
        }}
      />
        </>
      )}

      {editInboundOpen && (
        <Suspense fallback={null}>
          <InboundFormDialog
            open={editInboundOpen}
            onOpenChange={setEditInboundOpen}
            editId={ib.id}
          />
        </Suspense>
      )}

      <AddRelayDialog
        open={addRelayOpen}
        onOpenChange={setAddRelayOpen}
        inbound={ib}
        landingNodeName={landingNodeName}
        landingNodeAddress={landingAddr}
      />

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
          relays.length > 0
            ? `确认删除（含 ${relays.length} 个转发）`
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
        title="删除转发"
        description={
          deleteRelayTarget ? `确定删除转发「${deleteRelayTarget.name}」吗？` : ''
        }
        confirmLabel="确认删除"
        destructive
        loading={deleteForwardMut.isPending}
        onConfirm={() => void handleDeleteRelay()}
      />
    </div>
  )
}
