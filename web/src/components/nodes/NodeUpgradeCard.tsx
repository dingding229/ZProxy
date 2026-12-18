import { useEffect, useMemo, useRef, useState } from 'react'
import { useIsMutating, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpCircle,
  CheckCircle2,
  Loader2,
  RotateCcw,
  XCircle,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  formatUpgradeError,
  isNodeUpgradable,
  isUpgradeInProgress,
  isUpgradeNonTerminal,
  nodeKeys,
  useAgentReleases,
  useCancelNodeUpgrade,
  useNodeUpgrade,
  useTriggerNodeUpgrade,
  type NodeItem,
  type UpgradeState,
} from '@/api/nodes'
import { upgradeDisplay, type UpgradeDisplay } from '@/lib/upgradeState'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Skeleton } from '@/components/ui/skeleton'

export function UpgradeStateBadge({ state }: { state?: UpgradeDisplay | '' | null }) {
  if (!state) return null
  switch (state) {
    case 'latest':
      return <Badge variant="success">已是最新</Badge>
    case 'available':
      return <Badge variant="info">待升级</Badge>
    case 'queued':
    case 'pending':
      return (
        <Badge variant="info">
          <Loader2 className="size-3 animate-spin" />
          排队中
        </Badge>
      )
    case 'downloading':
      return (
        <Badge variant="teal">
          <Loader2 className="size-3 animate-spin" />
          下载中
        </Badge>
      )
    case 'switching':
      return (
        <Badge variant="warning">
          <Loader2 className="size-3 animate-spin" />
          切换进程中
        </Badge>
      )
    case 'connected':
      return (
        <Badge variant="warning">
          <Loader2 className="size-3 animate-spin" />
          新版本已连接
        </Badge>
      )
    case 'ready':
      return (
        <Badge variant="warning">
          <Loader2 className="size-3 animate-spin" />
          新进程已就绪
        </Badge>
      )
    case 'installed':
      return (
        <Badge variant="info">
          <CheckCircle2 className="size-3" />
          已安装待确认
        </Badge>
      )
    case 'succeeded':
      return (
        <Badge variant="success">
          <CheckCircle2 className="size-3" />
          升级成功
        </Badge>
      )
    case 'failed':
      return (
        <Badge variant="destructive">
          <AlertTriangle className="size-3" />
          升级失败
        </Badge>
      )
    case 'rolled_back':
      return (
        <Badge variant="destructive">
          <RotateCcw className="size-3" />
          已自动回滚
        </Badge>
      )
    default:
      return null
  }
}

function upgradeStateText(state?: UpgradeState | ''): string {
  switch (state) {
    case 'pending':
      return '等待 Agent 响应升级任务…'
    case 'downloading':
      return '正在下载并校验 Agent 二进制…'
    case 'switching':
      return '正在切换进程并等待重新上线…'
    case 'connected':
      return '新版本 Agent 已连接，等待加载配置…'
    case 'ready':
      return '新进程已就绪，正在落盘替换二进制…'
    case 'installed':
      return '新版本已安装到磁盘，正在稳定观察期内等待确认'
    case 'succeeded':
      return '最近一次升级已成功完成'
    case 'failed':
      return '最近一次升级失败'
    case 'rolled_back':
      return '升级验证未通过，已自动回滚到旧版本'
    default:
      return ''
  }
}

export function NodeUpgradeCard({ node }: { node: NodeItem }) {
  const qc = useQueryClient()
  const releasesQ = useAgentReleases()
  const upgradeQ = useNodeUpgrade(node.id)
  const triggerUpgrade = useTriggerNodeUpgrade(node.id)
  const cancelUpgrade = useCancelNodeUpgrade(node.id)
  const [cancelConfirmOpen, setCancelConfirmOpen] = useState(false)

  const releases = useMemo(() => releasesQ.data?.releases ?? [], [releasesQ.data?.releases])
  const apiLatest = releasesQ.data?.latest ?? ''

  // 最新版本 = 主控已下载/内置且验签通过、兼容的最高版本
  const targetVersion = useMemo(() => {
    const signedCompatible = releases.filter((r) => r.compatible !== false && r.signed)
    if (signedCompatible.length > 0) {
      if (apiLatest && signedCompatible.some((r) => r.version === apiLatest)) {
        return apiLatest
      }
      return signedCompatible[0].version
    }
    const compatible = releases.filter((r) => r.compatible !== false)
    if (apiLatest && compatible.some((r) => r.version === apiLatest)) {
      return apiLatest
    }
    return compatible[0]?.version || apiLatest || ''
  }, [releases, apiLatest])

  const sending = useIsMutating({ mutationKey: nodeKeys.upgrade(node.id) }) > 0
  const record = upgradeQ.data?.upgrade
  const upgrade = record && record.id >= (node.upgrade_id ?? 0) ? record : null
  const task = upgrade ? {
    ...node, upgrade_state: upgrade.state, upgrade_target_version: upgrade.target_version,
  } : node
  const display = sending ? 'queued' : upgradeDisplay(task, targetVersion)
  const historicalFailure = (task.upgrade_state === 'failed' || task.upgrade_state === 'rolled_back') &&
    task.upgrade_state !== display && !sending
  const activeState = historicalFailure ? task.upgrade_state :
    display === 'available' || display === 'latest' || display === 'queued' ? undefined : display
  const inProgress = isUpgradeInProgress(display)
  const canCancel = Boolean(upgrade && isUpgradeNonTerminal(upgrade.state))

  const currentVersion = (node.agent_version || '').trim()
  const hasNewVersion = Boolean(targetVersion) && display !== 'latest' && isNodeUpgradable(node)

  const prevStateRef = useRef<string | undefined>(undefined)
  useEffect(() => {
    const prev = prevStateRef.current
    prevStateRef.current = upgrade?.state
    if (isUpgradeInProgress(prev) && upgrade?.state && !isUpgradeInProgress(upgrade.state)) {
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(node.id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
    }
  }, [upgrade?.state, node.id, qc])

  const handleUpgrade = async () => {
    if (!targetVersion || !hasNewVersion) return
    try {
      await triggerUpgrade.mutateAsync(targetVersion)
      toast.success(`已向「${node.name}」下发升级任务（目标 ${targetVersion}）`)
    } catch (err) {
      toast.error(formatUpgradeError(err))
    }
  }

  const handleCancelUpgrade = async () => {
    if (!upgrade) return
    try {
      await cancelUpgrade.mutateAsync({ upgradeID: upgrade.id })
      setCancelConfirmOpen(false)
      toast.success(`已将「${node.name}」的升级任务 #${upgrade.id} 标记为失败并释放升级槽`)
    } catch (err) {
      toast.error(formatUpgradeError(err))
    }
  }

  const buttonDisabled =
    !node.online || !hasNewVersion || inProgress || triggerUpgrade.isPending || releasesQ.isLoading

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>Agent 版本与在线升级</span>
            {hasNewVersion && !inProgress ? <Badge variant="info">待升级</Badge> : null}
          </CardTitle>
          <CardDescription>主控自动验签兼容版本并支持一键在线升级，失败自动回滚</CardDescription>
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-3">
        {releasesQ.isLoading ? (
          <Skeleton className="h-10 w-full" />
        ) : releasesQ.isError ? (
          <div className="flex items-center gap-2 text-[12.5px] text-destructive">
            <AlertTriangle className="size-4 shrink-0" />
            <span>
              加载 Agent 版本信息失败：
              {releasesQ.error instanceof Error ? releasesQ.error.message : '请稍后重试'}
            </span>
          </div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-[13px]">
              <span className="text-muted-foreground">当前版本</span>
              <span className="tabular-mono font-semibold text-foreground">
                {currentVersion || '未知'}
              </span>
              <ArrowRight className="size-3.5 text-muted-foreground" />
              <span className="text-muted-foreground">最新版本</span>
              <span className="tabular-mono font-semibold text-foreground">
                {targetVersion || '暂无可用版本'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {canCancel ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={cancelUpgrade.isPending}
                  onClick={() => setCancelConfirmOpen(true)}
                >
                  <XCircle className="size-3.5" />
                  标记失败并释放
                </Button>
              ) : null}
              <Button
                type="button"
                variant={hasNewVersion ? 'default' : 'outline'}
                size="sm"
                disabled={buttonDisabled}
                title={!node.online ? '服务器离线，无法在线升级' : undefined}
                onClick={() => void handleUpgrade()}
              >
                {inProgress || triggerUpgrade.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : hasNewVersion ? (
                  <ArrowUpCircle className="size-3.5" />
                ) : (
                  <CheckCircle2 className="size-3.5" />
                )}
                {sending ? '排队中' : inProgress
                  ? '升级中…'
                  : hasNewVersion
                    ? `升级到 ${targetVersion}`
                    : display === 'latest' ? '已是最新' : '暂无可用升级'}
              </Button>
            </div>
          </div>
        )}

        {!node.online && (
          <p className="m-0 text-[12px] text-muted-foreground">
            服务器当前离线，上线后方可执行在线升级。
          </p>
        )}

        {activeState && (
          <div
            className={
              activeState === 'failed' || activeState === 'rolled_back'
                ? 'flex flex-wrap items-center gap-1.5 text-[12px] text-destructive'
                : activeState === 'succeeded'
                  ? 'flex flex-wrap items-center gap-1.5 text-[12px] text-success'
                  : 'flex flex-wrap items-center gap-1.5 text-[12px] text-muted-foreground'
            }
          >
            {inProgress ? (
              <Loader2 className="size-3.5 shrink-0 animate-spin" />
            ) : activeState === 'succeeded' ? (
              <CheckCircle2 className="size-3.5 shrink-0" />
            ) : (
              <AlertTriangle className="size-3.5 shrink-0" />
            )}
            <span>
              {historicalFailure ? '历史任务：' : ''}{upgradeStateText(activeState)}
              {`（目标 ${task.upgrade_target_version || '未知'}）`}
              {upgrade?.message ? `：${upgrade.message}` : ''}
            </span>
            {(upgrade?.finished_at || upgrade?.started_at) ? (
              <span className="tabular-mono text-[11px] opacity-80">
                · {fmtTime(upgrade.finished_at || upgrade.started_at, 'relative')}
              </span>
            ) : null}
          </div>
        )}
      </CardContent>

      <ConfirmDialog
        open={cancelConfirmOpen}
        onOpenChange={setCancelConfirmOpen}
        title="标记升级失败并释放槽位"
        description={`确认将服务器「${node.name}」当前的升级任务${upgrade ? ` #${upgrade.id}（目标 ${upgrade.target_version}，状态 ${upgrade.state}）` : ''}标记为失败并释放升级槽吗？若 Agent 实际仍在后台升级，请先确认服务器状态后再重新派发。`}
        confirmLabel="标记失败并释放"
        destructive
        loading={cancelUpgrade.isPending}
        onConfirm={() => void handleCancelUpgrade()}
      />
    </Card>
  )
}
