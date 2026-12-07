import { useEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpCircle,
  CheckCircle2,
  Loader2,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  formatUpgradeError,
  isNodeUpgradable,
  isUpgradeInProgress,
  nodeKeys,
  useAgentReleases,
  useNodeUpgrade,
  useTriggerNodeUpgrade,
  type NodeItem,
  type UpgradeState,
} from '@/api/nodes'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { Select, type SelectOption } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'

export function UpgradeStateBadge({ state }: { state?: UpgradeState | '' | null }) {
  if (!state) return null
  switch (state) {
    case 'pending':
      return (
        <Badge variant="info">
          <Loader2 className="size-3 animate-spin" />
          等待执行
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

function progressForState(state?: UpgradeState | ''): number {
  switch (state) {
    case 'pending':
      return 20
    case 'downloading':
      return 55
    case 'switching':
      return 85
    case 'succeeded':
      return 100
    default:
      return 0
  }
}

export function NodeUpgradeCard({ node }: { node: NodeItem }) {
  const qc = useQueryClient()
  const releasesQ = useAgentReleases()
  const upgradeQ = useNodeUpgrade(node.id)
  const triggerUpgrade = useTriggerNodeUpgrade(node.id)

  const releases = useMemo(() => releasesQ.data?.releases ?? [], [releasesQ.data?.releases])
  const latestVersion = releasesQ.data?.latest ?? ''

  const [selectedVersion, setSelectedVersion] = useState('')
  const effectiveVersion = useMemo(() => {
    if (selectedVersion && releases.some((r) => r.version === selectedVersion)) {
      return selectedVersion
    }
    return latestVersion || releases[0]?.version || ''
  }, [selectedVersion, releases, latestVersion])

  const selectedRelease = useMemo(
    () => releases.find((r) => r.version === effectiveVersion) ?? null,
    [releases, effectiveVersion],
  )

  const upgrade = upgradeQ.data?.upgrade ?? null
  const activeState = upgrade?.state ?? (node.upgrade_state || undefined)
  const inProgress = isUpgradeInProgress(activeState)
  const upgradable = isNodeUpgradable(node)

  // Refresh node detail & list once an in-progress upgrade settles
  const prevStateRef = useRef<string | undefined>(undefined)
  useEffect(() => {
    const prev = prevStateRef.current
    prevStateRef.current = upgrade?.state
    if (isUpgradeInProgress(prev) && upgrade?.state && !isUpgradeInProgress(upgrade.state)) {
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(node.id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
    }
  }, [upgrade?.state, node.id, qc])

  const versionOptions: SelectOption[] = useMemo(
    () =>
      releases.map((r) => ({
        value: r.version,
        label: r.version,
        badge:
          r.version === latestVersion && !r.signed
            ? '最新 · 未签名'
            : r.version === latestVersion
              ? '最新'
              : !r.signed
                ? '未签名'
                : undefined,
      })),
    [releases, latestVersion],
  )

  const handleUpgrade = async () => {
    if (!effectiveVersion) return
    try {
      await triggerUpgrade.mutateAsync(effectiveVersion)
      toast.success(`已向「${node.name}」下发升级任务（目标 ${effectiveVersion}）`)
    } catch (err) {
      toast.error(formatUpgradeError(err))
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>Agent 版本与在线升级</span>
            {upgradable && !inProgress ? (
              <Badge variant="info">有新版本</Badge>
            ) : null}
            {activeState && activeState !== 'succeeded' ? (
              <UpgradeStateBadge state={activeState} />
            ) : null}
          </CardTitle>
          <CardDescription>
            从主控发布目录拉取并校验 Agent 二进制，失败时自动回滚至旧版本
          </CardDescription>
        </div>
        <Button
          variant="outline"
          size="xs"
          onClick={() => {
            void releasesQ.refetch()
            void upgradeQ.refetch()
          }}
        >
          <RefreshCw className={releasesQ.isFetching || upgradeQ.isFetching ? 'animate-spin' : ''} />
          刷新
        </Button>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {releasesQ.isLoading ? (
          <div className="flex flex-col gap-2.5">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-5 w-2/3" />
          </div>
        ) : releasesQ.isError ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-destructive-border bg-destructive-soft px-3.5 py-2.5 text-[13px] text-destructive">
            <span className="flex items-center gap-2">
              <AlertTriangle className="size-4 shrink-0" />
              加载可用版本列表失败：{releasesQ.error instanceof Error ? releasesQ.error.message : '请稍后重试'}
            </span>
            <Button variant="outline" size="xs" onClick={() => void releasesQ.refetch()}>
              重试
            </Button>
          </div>
        ) : releases.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-4 py-3">
            <div className="flex items-start gap-2.5">
              <Package className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              <div className="text-[13px]">
                <div className="font-medium text-foreground">
                  当前版本{' '}
                  <span className="tabular-mono font-semibold">{node.agent_version || '—'}</span>
                  ，主控暂无可用的 Agent 发布包
                </div>
                <div className="mt-0.5 text-[12px] text-muted-foreground">
                  请将带有 <span className="tabular-mono">manifest.json</span> 的版本目录放置于主控发布目录后点击刷新。
                </div>
              </div>
            </div>
            <Badge variant="default">无可用更新</Badge>
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-4">
                <div>
                  <div className="text-[11px] text-muted-foreground">当前版本</div>
                  <div className="tabular-mono text-[15px] font-semibold text-foreground">
                    {node.agent_version || '—'}
                  </div>
                </div>
                <ArrowRight className="size-4 text-muted-foreground" />
                <div>
                  <div className="text-[11px] text-muted-foreground">最新版本</div>
                  <div className="tabular-mono flex items-center gap-1.5 text-[15px] font-semibold text-primary-ink">
                    <span>{latestVersion || '—'}</span>
                    {!upgradable && Boolean(node.agent_version?.trim()) && latestVersion ? (
                      <Badge variant="success">已是最新</Badge>
                    ) : null}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Select
                  value={effectiveVersion}
                  onChange={setSelectedVersion}
                  options={versionOptions}
                  disabled={inProgress || triggerUpgrade.isPending}
                  className="min-w-[180px]"
                  ariaLabel="选择目标 Agent 版本"
                />
                <Button
                  variant={upgradable ? 'default' : 'outline'}
                  disabled={!node.online || !effectiveVersion || inProgress || triggerUpgrade.isPending}
                  title={!node.online ? '节点当前离线，无法升级' : undefined}
                  onClick={() => void handleUpgrade()}
                >
                  {inProgress || triggerUpgrade.isPending ? (
                    <Loader2 className="animate-spin" />
                  ) : activeState === 'failed' || activeState === 'rolled_back' ? (
                    <RotateCcw />
                  ) : (
                    <ArrowUpCircle />
                  )}
                  {inProgress
                    ? '升级进行中…'
                    : activeState === 'failed' || activeState === 'rolled_back'
                      ? '重试升级'
                      : upgradable
                        ? `升级至 ${effectiveVersion}`
                        : `安装 ${effectiveVersion}`}
                </Button>
              </div>
            </div>

            {selectedRelease && !selectedRelease.signed && (
              <div className="flex items-start gap-2.5 rounded-[8px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12.5px] text-warning">
                <ShieldAlert className="mt-0.5 size-4 shrink-0" />
                <div>
                  <span className="font-semibold">未签名版本警告：</span>
                  版本 <span className="tabular-mono font-semibold">{selectedRelease.version}</span> 的{' '}
                  <span className="tabular-mono">signed=false</span>（缺少有效{' '}
                  <span className="tabular-mono">manifest.json.sig</span> 签名）。非开发环境主控会拒绝下发该版本。
                </div>
              </div>
            )}

            {selectedRelease && selectedRelease.signed && (
              <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
                <ShieldCheck className="size-3.5 text-success" />
                <span>
                  发布包 <span className="tabular-mono">{selectedRelease.version}</span> 已通过签名校验
                  {selectedRelease.created_at
                    ? ` · 发布于 ${fmtTime(selectedRelease.created_at, 'full')}`
                    : ''}
                </span>
              </div>
            )}

            {!node.online && (
              <div className="flex items-center gap-2 rounded-[8px] border border-border bg-muted/40 px-3.5 py-2 text-[12.5px] text-muted-foreground">
                <AlertTriangle className="size-4 shrink-0 text-warning" />
                <span>节点当前离线，需等待 Agent 重连上线后才可触发升级。</span>
              </div>
            )}
          </>
        )}

        {/* Active or latest upgrade status */}
        {upgrade && (
          <div className="flex flex-col gap-2.5 rounded-[8px] border border-border bg-muted/30 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
              <div className="flex flex-wrap items-center gap-2">
                <UpgradeStateBadge state={upgrade.state} />
                <span className="font-medium text-foreground">
                  目标版本 <span className="tabular-mono">{upgrade.target_version}</span>
                </span>
              </div>
              <span className="tabular-mono text-[11.5px] text-muted-foreground">
                开始于 {fmtTime(upgrade.started_at, 'full')}
                {upgrade.finished_at > 0 ? ` · 结束于 ${fmtTime(upgrade.finished_at, 'full')}` : ''}
              </span>
            </div>

            {isUpgradeInProgress(upgrade.state) && (
              <Progress
                value={progressForState(upgrade.state)}
                warn={upgrade.state === 'switching'}
              />
            )}

            {upgrade.message && (
              <div
                className={
                  upgrade.state === 'failed' || upgrade.state === 'rolled_back'
                    ? 'rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive'
                    : 'text-[12.5px] text-muted-foreground'
                }
              >
                {upgrade.state === 'failed' || upgrade.state === 'rolled_back' ? (
                  <span className="font-medium">原因：{upgrade.message}</span>
                ) : (
                  <span>{upgrade.message}</span>
                )}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
