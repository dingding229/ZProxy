import { useEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpCircle,
  Ban,
  CheckCircle2,
  CloudDownload,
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
  useCheckAgentReleases,
  useNodeUpgrade,
  useTriggerNodeUpgrade,
  type AgentReleaseCheckResponse,
  type NodeItem,
  type UpgradeState,
} from '@/api/nodes'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { Select, type SelectOption } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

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

function sourceLabel(src?: string): { text: string; variant: 'teal' | 'default' } {
  if (src === 'downloaded') return { text: '已下载', variant: 'teal' }
  return { text: '内置', variant: 'default' }
}

export function NodeUpgradeCard({ node }: { node: NodeItem }) {
  const qc = useQueryClient()
  const releasesQ = useAgentReleases()
  const upgradeQ = useNodeUpgrade(node.id)
  const triggerUpgrade = useTriggerNodeUpgrade(node.id)
  const checkReleases = useCheckAgentReleases()

  const [checkResult, setCheckResult] = useState<AgentReleaseCheckResponse | null>(null)
  const [checkError, setCheckError] = useState('')

  const releases = useMemo(() => releasesQ.data?.releases ?? [], [releasesQ.data?.releases])
  const latestVersion = releasesQ.data?.latest ?? ''

  const compatibleReleases = useMemo(
    () => releases.filter((r) => r.compatible !== false),
    [releases],
  )

  const [selectedVersion, setSelectedVersion] = useState('')
  const effectiveVersion = useMemo(() => {
    if (
      selectedVersion &&
      compatibleReleases.some((r) => r.version === selectedVersion)
    ) {
      return selectedVersion
    }
    if (latestVersion && compatibleReleases.some((r) => r.version === latestVersion)) {
      return latestVersion
    }
    return compatibleReleases[0]?.version || ''
  }, [selectedVersion, compatibleReleases, latestVersion])

  const selectedRelease = useMemo(
    () => releases.find((r) => r.version === effectiveVersion) ?? null,
    [releases, effectiveVersion],
  )

  const upgrade = upgradeQ.data?.upgrade ?? null
  const activeState = upgrade?.state ?? (node.upgrade_state || undefined)
  const inProgress = isUpgradeInProgress(activeState)
  const upgradable = isNodeUpgradable(node)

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
      releases.map((r) => {
        const incompat = r.compatible === false
        const badges: string[] = []
        if (incompat) badges.push('不兼容')
        else if (r.version === latestVersion) badges.push('最新')
        if (!r.signed) badges.push('未签名')
        if (r.source === 'downloaded') badges.push('已下载')
        else if (r.source === 'bundled') badges.push('内置')
        return {
          value: r.version,
          label: r.version,
          disabled: incompat,
          badge: badges.join(' · ') || undefined,
        }
      }),
    [releases, latestVersion],
  )

  const handleCheckUpdates = async () => {
    setCheckError('')
    try {
      const res = await checkReleases.mutateAsync()
      setCheckResult(res)
      const dlCnt = res.downloaded?.length ?? 0
      const rejCnt = res.rejected?.length ?? 0
      toast.success(
        `检查完成：共检查 ${res.checked} 个版本，新下载 ${dlCnt} 个${rejCnt > 0 ? `，拒绝 ${rejCnt} 个` : ''}`,
      )
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '检查 Agent 发布源失败'
      setCheckError(msg)
      toast.error(msg)
    }
  }

  const handleUpgrade = async () => {
    if (!effectiveVersion || selectedRelease?.compatible === false) return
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
            {upgradable && !inProgress ? <Badge variant="info">有新版本</Badge> : null}
            {activeState && activeState !== 'succeeded' ? (
              <UpgradeStateBadge state={activeState} />
            ) : null}
          </CardTitle>
          <CardDescription>
            从内置或发布源拉取并校验 Agent 二进制，不兼容版本自动禁用，升级失败自动回滚
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="xs"
            disabled={checkReleases.isPending}
            onClick={() => void handleCheckUpdates()}
          >
            {checkReleases.isPending ? (
              <Loader2 className="animate-spin" />
            ) : (
              <CloudDownload className="size-3.5" />
            )}
            检查更新
          </Button>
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
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {checkError && (
          <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3.5 py-2.5 text-[12.5px] text-destructive">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>检查更新失败：{checkError}</span>
          </div>
        )}

        {checkResult && (
          <div className="flex flex-col gap-1.5 rounded-[8px] border border-info-border bg-info-soft px-3.5 py-2.5 text-[12.5px] text-info">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>
                发布源检查完成：检查 <strong>{checkResult.checked}</strong> 个，新下载{' '}
                <strong>{checkResult.downloaded?.length ?? 0}</strong> 个，跳过{' '}
                <strong>{checkResult.skipped?.length ?? 0}</strong> 个
                {(checkResult.rejected?.length ?? 0) > 0
                  ? `，校验拒绝 ${checkResult.rejected!.length} 个`
                  : ''}
              </span>
              <span className="tabular-mono text-[11px] opacity-80">{checkResult.source}</span>
            </div>
            {(checkResult.rejected ?? []).map((rej) => (
              <div key={rej.version} className="tabular-mono text-[11.5px] text-destructive">
                已拒绝 {rej.version}：{rej.reason}
              </div>
            ))}
          </div>
        )}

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
                  可点击右上角「检查更新」从发布源拉取，或在系统设置中配置 Agent 发布源。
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
                  <div className="text-[11px] text-muted-foreground">最新兼容版本</div>
                  <div className="tabular-mono flex items-center gap-1.5 text-[15px] font-semibold text-primary-ink">
                    <span>{latestVersion || '无兼容版本'}</span>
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
                  placeholder="无兼容版本可选"
                  disabled={inProgress || triggerUpgrade.isPending || compatibleReleases.length === 0}
                  className="min-w-[200px]"
                  ariaLabel="选择目标 Agent 版本"
                />
                <Button
                  variant={upgradable ? 'default' : 'outline'}
                  disabled={
                    !node.online ||
                    !effectiveVersion ||
                    selectedRelease?.compatible === false ||
                    inProgress ||
                    triggerUpgrade.isPending
                  }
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
                      : upgradable && effectiveVersion
                        ? `升级至 ${effectiveVersion}`
                        : effectiveVersion
                          ? `安装 ${effectiveVersion}`
                          : '无可用版本'}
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

            {!node.online && (
              <div className="flex items-center gap-2 rounded-[8px] border border-border bg-muted/40 px-3.5 py-2 text-[12.5px] text-muted-foreground">
                <AlertTriangle className="size-4 shrink-0 text-warning" />
                <span>节点当前离线，需等待 Agent 重连上线后才可触发升级。</span>
              </div>
            )}

            {/* Available Releases List (source, published_at, compatibility) */}
            <div className="flex flex-col gap-2 border-t border-border pt-3">
              <div className="text-[12.5px] font-semibold text-foreground">
                版本列表（{releases.length}）
              </div>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>版本</TableHead>
                      <TableHead>来源</TableHead>
                      <TableHead>发布时间</TableHead>
                      <TableHead>签名</TableHead>
                      <TableHead>兼容性</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {releases.map((r) => {
                      const incompat = r.compatible === false
                      const src = sourceLabel(r.source)
                      const pubTs = r.published_at || r.created_at
                      return (
                        <TableRow
                          key={r.version}
                          className={cn(incompat && 'opacity-55 bg-muted/35')}
                        >
                          <TableCell className="tabular-mono whitespace-nowrap font-semibold">
                            <div className="flex items-center gap-1.5">
                              <span>{r.version}</span>
                              {!incompat && r.version === latestVersion ? (
                                <Badge variant="teal" className="px-1.5 py-0 text-[10.5px]">
                                  最新
                                </Badge>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <Badge variant={src.variant}>{src.text}</Badge>
                          </TableCell>
                          <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                            {pubTs ? fmtTime(pubTs, 'full') : '—'}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            {r.signed ? (
                              <span className="inline-flex items-center gap-1 text-[12px] text-success">
                                <ShieldCheck className="size-3.5" />
                                已签名
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-[12px] text-warning">
                                <ShieldAlert className="size-3.5" />
                                未签名
                              </span>
                            )}
                          </TableCell>
                          <TableCell className="text-[12px]">
                            {incompat ? (
                              <div className="flex flex-wrap items-center gap-1.5 text-destructive">
                                <Badge variant="destructive">
                                  <Ban className="size-3" />
                                  不兼容
                                </Badge>
                                <span>{r.incompat_reason || '与当前主控版本不兼容'}</span>
                              </div>
                            ) : (
                              <Badge variant="success">兼容</Badge>
                            )}
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
            </div>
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
