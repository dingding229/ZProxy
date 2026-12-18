import { atUpgradeTarget } from '@/lib/upgradeState'
import { Suspense, lazy, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { Server } from 'lucide-react'
import { toast } from 'sonner'
import {
  formatUpgradeError,
  isNodeUpgradable,
  isUpgradeInProgress,
  useAgentReleases,
  useDeleteNode,
  useNode,
  useNodeMetrics,
  useNodeStatus,
  useResetNodeToken,
  useResyncNode,
  useTriggerNodeUpgrade,
  type ResetTokenResponse,
} from '@/api/nodes'
import { useNodeInbounds } from '@/api/inbounds'
import { useKillNodeConns } from '@/api/conns'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { ErrorState } from '@/components/ui/error-state'
import { EmptyState } from '@/components/ui/empty-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import type { SeriesPoint } from '@/components/charts/AreaChart'
import { chooseRateUnit } from '@/components/charts/nice-ticks'
import { TokenReveal } from '@/components/TokenReveal'
import { NodeDetailHeader } from '@/components/nodes/NodeDetailHeader'
import { NodeKpiRow } from '@/components/nodes/NodeKpiRow'
import { NodeOverviewTab } from '@/components/nodes/NodeOverviewTab'
import { PortGuardPendingBanner } from '@/components/nodes/PortGuardPendingBanner'
import { SnellNftMissingBanner } from '@/components/nodes/SnellNftMissingBanner'
import { isNodeSnellNftMissing } from '@/lib/snellNftAlert'

const EditNodeDialog = lazy(() =>
  import('@/components/EditNodeDialog').then((m) => ({ default: m.EditNodeDialog })),
)
const AddRelayDialog = lazy(() =>
  import('@/components/forwards/AddRelayDialog').then((m) => ({
    default: m.AddRelayDialog,
  })),
)
const NodeDiagDialog = lazy(() =>
  import('@/components/nodes/NodeDiagDialog').then((m) => ({ default: m.NodeDiagDialog })),
)
const NodeInboundsTab = lazy(() =>
  import('@/components/nodes/NodeInboundsTab').then((m) => ({ default: m.NodeInboundsTab })),
)
const NodeLogsPanel = lazy(() =>
  import('@/components/nodes/NodeLogsPanel').then((m) => ({ default: m.NodeLogsPanel })),
)
const NodeSettingsTab = lazy(() =>
  import('@/components/nodes/NodeSettingsTab').then((m) => ({ default: m.NodeSettingsTab })),
)
const ConfigHistoryPanel = lazy(() =>
  import('@/components/history/ConfigHistoryPanel').then((m) => ({
    default: m.ConfigHistoryPanel,
  })),
)

type NodeTab = 'overview' | 'inbounds' | 'logs' | 'settings' | 'history'

export function NodeDetailPage({
  nodeId,
  initialProbeTargetId,
}: {
  nodeId: number
  initialProbeTargetId?: number
}) {
  const navigate = useNavigate()
  const search = useSearch({ from: '/app/nodes/$nodeId' })
  const activeTab: NodeTab = initialProbeTargetId && !search.tab ? 'overview' : (search.tab ?? 'overview')
  const [confirmReset, setConfirmReset] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [killTargetId, setKillTargetId] = useState<string | null>(null)
  const [resetResult, setResetResult] = useState<ResetTokenResponse | null>(null)
  const [editNodeOpen, setEditNodeOpen] = useState(false)
  const [diagOpen, setDiagOpen] = useState(false)
  const [createFwdOpen, setCreateFwdOpen] = useState(false)

  const scrollTimerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (scrollTimerRef.current !== null) {
        window.clearTimeout(scrollTimerRef.current)
      }
    }
  }, [])

  const switchTab = (next: NodeTab, scrollId?: string) => {
    const nextSearch: { probe_target?: number; tab?: NodeTab } = {}
    if (search.probe_target) nextSearch.probe_target = search.probe_target
    if (next !== 'overview') nextSearch.tab = next
    void navigate({
      to: '/nodes/$nodeId',
      params: { nodeId: String(nodeId) },
      search: nextSearch,
      replace: true,
    })
    if (scrollId && typeof window !== 'undefined') {
      if (scrollTimerRef.current !== null) {
        window.clearTimeout(scrollTimerRef.current)
      }
      scrollTimerRef.current = window.setTimeout(() => {
        document.getElementById(scrollId)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
        scrollTimerRef.current = null
      }, 60)
    }
  }

  const nodeQ = useNode(nodeId, {
    refetchInterval: resetResult !== null ? 3_000 : 10_000,
  })
  const statusQ = useNodeStatus(nodeId)
  const metricsQ = useNodeMetrics(nodeId, 60, { enabled: activeTab === 'overview' })
  const inboundsQ = useNodeInbounds(nodeId)
  const releasesQ = useAgentReleases()

  const resetToken = useResetNodeToken(nodeId)
  const resyncNode = useResyncNode(nodeId)
  const deleteNode = useDeleteNode()
  const killConn = useKillNodeConns(nodeId)
  const triggerUpgrade = useTriggerNodeUpgrade(nodeId)

  const { rateData, rateUnit, cpuValues, connValues, maxCpu, maxConns } = useMemo(() => {
    const pts = metricsQ.data?.points ?? []
    if (!pts.length) {
      return {
        rateData: [] as SeriesPoint[],
        rateUnit: 'KiB/s',
        cpuValues: [] as number[],
        connValues: [] as number[],
        maxCpu: 0,
        maxConns: 0,
      }
    }
    const maxBps = Math.max(...pts.map((p) => p.net_rx_bps + p.net_tx_bps), 1)
    const { divisor, unit } = chooseRateUnit(maxBps)
    const cpus = pts.map((p) => p.cpu_pct)
    const cs = pts.map((p) => p.proxy_conns)
    return {
      rateData: pts.map((p) => ({
        label: fmtTime(p.t, 'hm'),
        up: p.net_rx_bps / divisor,
        down: p.net_tx_bps / divisor,
      })),
      rateUnit: unit,
      cpuValues: cpus,
      connValues: cs,
      maxCpu: Math.max(...cpus, 0),
      maxConns: Math.max(...cs, 0),
    }
  }, [metricsQ.data?.points])

  const latestUpgradeVersion = useMemo(() => {
    const releases = releasesQ.data?.releases ?? []
    const apiLatest = releasesQ.data?.latest ?? ''
    const signedCompatible = releases.filter((r) => r.compatible !== false && r.signed)
    if (signedCompatible.length > 0) {
      if (apiLatest && signedCompatible.some((r) => r.version === apiLatest)) return apiLatest
      return signedCompatible[0].version
    }
    const compatible = releases.filter((r) => r.compatible !== false)
    if (apiLatest && compatible.some((r) => r.version === apiLatest)) return apiLatest
    return compatible[0]?.version || apiLatest || ''
  }, [releasesQ.data])

  if (nodeQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-10 w-64" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 w-full" />
          ))}
        </div>
        <Skeleton className="h-56 w-full" />
        <SlowLoadHint loading={nodeQ.isLoading} onRetry={() => void nodeQ.refetch()} />
      </div>
    )
  }

  if (nodeQ.isError || !nodeQ.data) {
    const isNotFound =
      (nodeQ.error instanceof ApiError && nodeQ.error.status === 404) ||
      (!nodeQ.isError && !nodeQ.data)
    if (isNotFound) {
      return (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Server />}
              title="服务器不存在"
              description="该服务器可能已被删除，或访问的链接无效。"
              action={
                <Button variant="outline" onClick={() => void navigate({ to: '/nodes' })}>
                  返回列表
                </Button>
              }
            />
          </CardContent>
        </Card>
      )
    }
    return (
      <ErrorState
        title="加载服务器详情失败"
        message={nodeQ.error instanceof Error ? nodeQ.error.message : '服务器无法访问，请稍后重试'}
        onRetry={() => void nodeQ.refetch()}
      />
    )
  }

  const node = nodeQ.data
  const hb = statusQ.data?.heartbeat ?? node.status
  const cfgRes = statusQ.data?.config_result
  const inbounds = inboundsQ.data?.inbounds ?? []
  const upgradable = Boolean(latestUpgradeVersion) && !atUpgradeTarget(node, latestUpgradeVersion) && isNodeUpgradable(node)
  const upgradeBusy = isUpgradeInProgress(node.upgrade_state) || triggerUpgrade.isPending

  const handleHeaderUpgrade = async () => {
    if (!latestUpgradeVersion || !upgradable) return
    try {
      await triggerUpgrade.mutateAsync(latestUpgradeVersion)
      toast.success(`已向「${node.name}」下发升级任务（目标 ${latestUpgradeVersion}）`)
    } catch (err) {
      toast.error(formatUpgradeError(err))
    }
  }

  const handleResync = async () => {
    try {
      await resyncNode.mutateAsync()
      toast.success('已重新下发配置')
    } catch (err) {
      if (err instanceof ApiError && err.code === 'node_offline') {
        toast.error('服务器当前离线，无法下发配置')
      } else {
        toast.error(err instanceof ApiError ? err.message : '重新下发配置失败')
      }
    }
  }

  const handleResetToken = async () => {
    try {
      const res = await resetToken.mutateAsync()
      setConfirmReset(false)
      setResetResult(res)
      toast.success('已重置服务器令牌')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '重置令牌失败')
    }
  }

  const handleDeleteNode = async () => {
    try {
      await deleteNode.mutateAsync(node.id)
      setConfirmDelete(false)
      toast.success(`已删除服务器「${node.name}」`)
      void navigate({ to: '/nodes', replace: true })
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除服务器失败')
    }
  }

  const handleKillConn = async () => {
    if (!killTargetId) return
    try {
      await killConn.mutateAsync({ ids: [killTargetId] })
      toast.success(`已断开连接 ${killTargetId}`)
      setKillTargetId(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '断开连接失败')
    }
  }

  const tabItems: Array<{ id: NodeTab; label: string }> = [
    { id: 'overview', label: '概览' },
    { id: 'inbounds', label: `入站与转发（${inbounds.length}）` },
    { id: 'logs', label: '日志' },
    { id: 'settings', label: '设置' },
    { id: 'history', label: '历史' },
  ]

  return (
    <div className="flex flex-col gap-5">
      <NodeDetailHeader
        node={node}
        cfgRes={cfgRes}
        upgradable={upgradable}
        latestUpgradeVersion={latestUpgradeVersion}
        upgradeBusy={upgradeBusy}
        resyncPending={resyncNode.isPending}
        onUpgrade={() => void handleHeaderUpgrade()}
        onDiag={() => setDiagOpen(true)}
        onEdit={() => setEditNodeOpen(true)}
        onResync={() => void handleResync()}
        onResetToken={() => setConfirmReset(true)}
        onDelete={() => setConfirmDelete(true)}
        onOpenInstall={() => switchTab('settings', 'node-install-card')}
      />

      <PortGuardPendingBanner nodeId={node.id} portGuardState={node.port_guard_state} />
      <SnellNftMissingBanner
        visible={isNodeSnellNftMissing(
          node,
          cfgRes,
          inbounds.some((i) => i.protocol === 'snell' && i.enabled),
        )}
        agentVersion={node.agent_version}
      />

      <NodeKpiRow
        node={node}
        hb={hb}
        onOpenQuota={() => switchTab('settings', 'node-quota')}
      />

      {/* C. 标签栏 */}
      <div className="border-b border-border">
        <div role="tablist" className="flex flex-wrap items-center gap-1">
          {tabItems.map((tab) => {
            const selected = activeTab === tab.id
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => switchTab(tab.id)}
                className={cn(
                  'relative -mb-px cursor-pointer whitespace-nowrap border-b-2 px-3 py-2 text-[13px] font-medium transition-colors',
                  selected
                    ? 'border-primary text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground',
                )}
              >
                {tab.label}
              </button>
            )
          })}
        </div>
      </div>

      {activeTab === 'overview' && (
        <NodeOverviewTab
          node={node}
          hb={hb}
          metricsLoading={metricsQ.isLoading}
          rateData={rateData}
          rateUnit={rateUnit}
          cpuValues={cpuValues}
          connValues={connValues}
          maxCpu={maxCpu}
          maxConns={maxConns}
          inbounds={inbounds}
          initialProbeTargetId={initialProbeTargetId}
          onViewAllInbounds={() => switchTab('inbounds')}
        />
      )}
      {activeTab === 'inbounds' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <NodeInboundsTab
            node={node}
            inbounds={inbounds}
            onCreateForward={() => setCreateFwdOpen(true)}
            onKillConn={(id) => setKillTargetId(id)}
          />
        </Suspense>
      )}
      {activeTab === 'logs' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <NodeLogsPanel
            nodeId={node.id}
            nodeName={node.name}
            nodeOnline={node.online}
            showOpenInLogCenter
          />
        </Suspense>
      )}
      {activeTab === 'settings' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <NodeSettingsTab node={node} onEditNode={() => setEditNodeOpen(true)} />
        </Suspense>
      )}
      {activeTab === 'history' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <ConfigHistoryPanel objectType="node" objectId={String(node.id)} compact />
        </Suspense>
      )}

      {editNodeOpen && (
        <Suspense fallback={null}>
          <EditNodeDialog open={editNodeOpen} onOpenChange={setEditNodeOpen} node={node} />
        </Suspense>
      )}
      {diagOpen && (
        <Suspense fallback={null}>
          <NodeDiagDialog open={diagOpen} onOpenChange={setDiagOpen} node={node} />
        </Suspense>
      )}
      {createFwdOpen && (
        <Suspense fallback={null}>
          <AddRelayDialog open={createFwdOpen} onOpenChange={setCreateFwdOpen} />
        </Suspense>
      )}

      <ConfirmDialog
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="重置服务器令牌"
        description={`确定重置「${node.name}」的服务器令牌吗？旧令牌将立即失效，当前在线 Agent 会断开连接。`}
        confirmLabel="确认重置"
        destructive
        loading={resetToken.isPending}
        onConfirm={() => void handleResetToken()}
      />
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title="删除服务器"
        description={`确定删除服务器「${node.name}」吗？该服务器关联的入站配置将一并移除，此操作不可撤销。`}
        confirmLabel="确认删除"
        destructive
        loading={deleteNode.isPending}
        onConfirm={() => void handleDeleteNode()}
      />
      <ConfirmDialog
        open={killTargetId !== null}
        onOpenChange={(open) => {
          if (!open) setKillTargetId(null)
        }}
        title="断开实时连接"
        description={`确定强制断开连接 ${killTargetId ?? ''} 吗？`}
        confirmLabel="确认断开"
        destructive
        loading={killConn.isPending}
        onConfirm={() => void handleKillConn()}
      />
      <Dialog
        open={resetResult !== null}
        onOpenChange={(open) => {
          if (!open) setResetResult(null)
        }}
        wide
        title={`服务器「${node.name}」新令牌已生成`}
        footer={
          <Button variant="default" onClick={() => setResetResult(null)}>
            我已保存，关闭
          </Button>
        }
      >
        {resetResult && (
          <TokenReveal
            token={resetResult.token}
            installCommand={resetResult.install_command}
            installCommandInsecure={resetResult.install_command_insecure}
            uninstallCommand={resetResult.uninstall_command}
            installCommandOpenWrt={resetResult.install_command_openwrt}
            installCommandOpenWrtInsecure={resetResult.install_command_openwrt_insecure}
            uninstallCommandOpenWrt={resetResult.uninstall_command_openwrt}
            nodeOs={node.sysinfo?.os}
            masterUrlConfigured={resetResult.master_url_configured}
            nodeOnline={node.online}
          />
        )}
      </Dialog>
    </div>
  )
}
