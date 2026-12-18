import { useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { ArrowUpCircle, ArrowUpDown, CloudDownload, Loader2, Plus, Search, Server, ShieldAlert } from 'lucide-react'
import { toast } from 'sonner'
import {
  formatUpgradeError,
  isNodeUpgradable,
  type NodeItem,
  useAgentReleases,
  useBatchUpgradeNodes,
  useCheckAgentReleases,
  useNodes,
} from '@/api/nodes'
import { selectableUpgrade, upgradeDisplay } from '@/lib/upgradeState'
import { ApiError } from '@/api/http'
import { formatPortGuardStateLabel } from '@/api/portGuard'
import { fmtBytes, fmtPct, fmtRate, fmtTime } from '@/lib/format'
import { getNodeConnectionState, summarizeNodeStates } from '@/lib/nodeStatus'
import { countryCodeToFlag } from '@/lib/protocols'
import { useUrlParam, useUrlSearchParam } from '@/lib/useUrlParams'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Select, type SelectOption } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TwoLineCell } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { CreateNodeDialog } from '@/components/CreateNodeDialog'
import { BatchUpgradeDialog } from '@/components/nodes/BatchUpgradeDialog'
import { ReorderNodesDialog } from '@/components/nodes/ReorderNodesDialog'
import { UpgradeStateBadge } from '@/components/nodes/NodeUpgradeCard'
import { QuotaProgressBar } from '@/components/common/QuotaProgressBar'
import { NodesMobileList } from './nodes/NodesMobileList'

type StatusFilter = 'all' | 'online' | 'offline' | 'pending'

export function NodesPage() {
  const navigate = useNavigate()
  const [createOpen, setCreateOpen] = useState(false)
  const [reorderOpen, setReorderOpen] = useState(false)
  const [batchDialogOpen, setBatchDialogOpen] = useState(false)
  const [search, setSearch, searchIme] = useUrlSearchParam('q')
  const [statusFilter, setStatusFilter] = useUrlParam<StatusFilter>('status', 'all', [
    'all',
    'online',
    'offline',
    'pending',
  ] as const)
  const [selectedIds, setSelectedIds] = useState<number[]>([])
  const [targetVersion, setTargetVersion] = useState('')
  const [confirmBatchUpgradeOpen, setConfirmBatchUpgradeOpen] = useState(false)

  const { data: nodes = [], isLoading, isError, error, refetch } = useNodes()
  const releasesQ = useAgentReleases()
  const batchUpgrade = useBatchUpgradeNodes()
  const checkReleases = useCheckAgentReleases()

  const releases = useMemo(() => releasesQ.data?.releases ?? [], [releasesQ.data?.releases])
  const latestVersion = releasesQ.data?.latest ?? ''
  const compatibleReleases = useMemo(
    () => releases.filter((r) => r.compatible !== false),
    [releases],
  )

  const effectiveVersion = useMemo(() => {
    if (
      targetVersion &&
      compatibleReleases.some((r) => r.version === targetVersion)
    ) {
      return targetVersion
    }
    if (latestVersion && compatibleReleases.some((r) => r.version === latestVersion)) {
      return latestVersion
    }
    return compatibleReleases[0]?.version || ''
  }, [targetVersion, compatibleReleases, latestVersion])

  const selectedRelease = useMemo(
    () => releases.find((r) => r.version === effectiveVersion) ?? null,
    [releases, effectiveVersion],
  )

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

  const handleCheckReleases = async () => {
    try {
      const res = await checkReleases.mutateAsync()
      const dlCnt = res.downloaded?.length ?? 0
      const rejCnt = res.rejected?.length ?? 0
      toast.success(
        `检查完成：共 ${res.checked} 个版本，新下载 ${dlCnt} 个${rejCnt > 0 ? `，拒绝 ${rejCnt} 个` : ''}`,
      )
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '检查 Agent 更新失败')
    }
  }

  const nodeCounts = useMemo(() => summarizeNodeStates(nodes), [nodes])
  const onlineCount = nodeCounts.online
  const offlineCount = nodeCounts.offline
  const pendingCount = nodeCounts.pending
  const [queue, setQueue] = useState(new Map<number, number>())
  const states = useMemo(() => new Map(nodes.map((n) => [n.id,
    upgradeDisplay(n, effectiveVersion, queue.get(n.id), batchUpgrade.isPending || n.batchActive),
  ])), [nodes, effectiveVersion, queue, batchUpgrade.isPending])
  const selectable = (n: NodeItem) => selectableUpgrade(states.get(n.id)!)
  const upgradableNodes = nodes.filter((n) => isNodeUpgradable(n) && selectable(n))
  const allBehindNodes = nodes.filter((n) => n.upgrade_available && states.get(n.id) !== 'latest')

  const startBatch = async (nodeIDs: number[]) => {
    const before = new Map(nodes.filter((n) => n.online).map((n) => [n.id, n.upgrade_id ?? 0]))
    const baseline = (ids: number[]) => new Map(ids.map((id) => [id, before.get(id) ?? 0]))
    setQueue(baseline(nodeIDs.filter((id) => before.has(id))))
    try {
      const res = await batchUpgrade.mutateAsync({ nodeIDs, version: effectiveVersion })
      setQueue(baseline(res.node_ids))
      return res
    } catch (err) {
      setQueue(new Map())
      throw err
    }
  }

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return nodes.filter((n) => {
      const connState = getNodeConnectionState(n)
      if (statusFilter === 'online' && connState !== 'online') return false
      if (statusFilter === 'offline' && connState !== 'offline') return false
      if (statusFilter === 'pending' && connState !== 'pending') return false
      if (q && !`${n.name} ${n.address}`.toLowerCase().includes(q)) return false
      return true
    })
  }, [nodes, search, statusFilter])

  const nodeIdSet = useMemo(() => new Set(nodes.filter((n) => selectableUpgrade(states.get(n.id)!)).map((n) => n.id)), [nodes, states])
  const validSelectedIds = useMemo(
    () => selectedIds.filter((id) => nodeIdSet.has(id)),
    [selectedIds, nodeIdSet],
  )
  const selectedSet = useMemo(() => new Set(validSelectedIds), [validSelectedIds])

  const selectableFiltered = filtered.filter(selectable)
  const allFilteredSelected =
    selectableFiltered.length > 0 && selectableFiltered.every((n) => selectedSet.has(n.id))

  const selectedOfflineCount = useMemo(
    () => nodes.filter((n) => selectedSet.has(n.id) && !n.online).length,
    [nodes, selectedSet],
  )

  const toggleSelect = (id: number) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    )
  }

  const toggleSelectAllFiltered = () => {
    const filteredIds = selectableFiltered.map((n) => n.id)
    if (allFilteredSelected) {
      const drop = new Set(filteredIds)
      setSelectedIds((prev) => prev.filter((id) => !drop.has(id)))
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...filteredIds])))
    }
  }

  const selectAllUpgradable = () => {
    setSelectedIds(upgradableNodes.map((n) => n.id))
  }

  const handleBatchUpgrade = async () => {
    if (validSelectedIds.length === 0 || !effectiveVersion) return
    try {
      const res = await startBatch(validSelectedIds)
      toast.success(`已向 ${res.node_ids.length} 台服务器下发批量升级任务（目标 ${res.target_version}）`)
      setSelectedIds([])
      setConfirmBatchUpgradeOpen(false)
    } catch (err) {
      toast.error(formatUpgradeError(err))
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">服务器管理</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            被控端通过 WSS 主动连入主控，无需开放管理端口
          </p>
        </div>
        <Button variant="default" onClick={() => setCreateOpen(true)}>
          <Plus />
          新建服务器
        </Button>
      </div>

      {isLoading && nodes.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-8 w-64" />
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-11 w-full" />
            ))}
            <SlowLoadHint loading={isLoading && nodes.length === 0} onRetry={() => void refetch()} />
          </CardContent>
        </Card>
      ) : isError ? (
        <ErrorState
          title="加载服务器列表失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={() => void refetch()}
        />
      ) : nodes.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Server />}
              title="还没有接入任何服务器"
              description="创建服务器后将生成一次性令牌与一键安装命令，在 VPS 上执行即可通过 WSS 连入。"
              action={
                <Button variant="default" onClick={() => setCreateOpen(true)}>
                  <Plus />
                  新建第一台服务器
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3 md:px-5">
            <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
              <div className="relative w-full sm:w-auto">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  {...searchIme}
                  placeholder="搜索服务器名或地址…"
                  className="w-full pl-8 sm:w-[220px]"
                />
              </div>
              <SegmentedControl
                value={statusFilter}
                onChange={setStatusFilter}
                items={[
                  { value: 'all', label: `全部 (${nodes.length})` },
                  { value: 'online', label: `在线 (${onlineCount})` },
                  { value: 'offline', label: `离线 (${offlineCount})` },
                  ...(pendingCount > 0
                    ? [{ value: 'pending' as const, label: `等待接入 (${pendingCount})` }]
                    : []),
                ]}
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {nodes.length >= 2 && (
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => setReorderOpen(true)}
                >
                  <ArrowUpDown className="size-3.5" />
                  调整顺序
                </Button>
              )}
              <Button
                variant="outline"
                size="xs"
                disabled={checkReleases.isPending}
                onClick={() => void handleCheckReleases()}
              >
                {checkReleases.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <CloudDownload className="size-3.5" />
                )}
                检查更新
              </Button>
              {allBehindNodes.length > 0 && (
                <Button
                  variant="default"
                  size="xs"
                  disabled={batchUpgrade.isPending}
                  onClick={() => setBatchDialogOpen(true)}
                >
                  <ArrowUpCircle className="size-3.5" />
                  全部升级 ({allBehindNodes.length})
                </Button>
              )}
              {upgradableNodes.length > 0 && (
                <Button variant="outline" size="xs" onClick={selectAllUpgradable}>
                  <ArrowUpCircle className="size-3.5 text-info" />
                  选中可升级服务器 ({upgradableNodes.length})
                </Button>
              )}
              <span className="tabular-mono text-[12px] text-muted-foreground">心跳周期 15s</span>
            </div>
          </div>

          {(validSelectedIds.length > 0 || (selectedIds.length > 0 && targetVersion)) && (
            <div className="flex flex-col gap-2 border-b border-primary-border bg-primary-soft px-4 py-3 md:px-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2 text-[13px] font-medium text-primary-ink">
                  <span>已选择 {validSelectedIds.length} 台服务器</span>
                  {selectedOfflineCount > 0 && (
                    <Badge variant="warning">含 {selectedOfflineCount} 台离线服务器</Badge>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {releases.length > 0 ? (
                    <Select
                      value={effectiveVersion}
                      onChange={setTargetVersion}
                      options={versionOptions}
                      disabled={batchUpgrade.isPending}
                      className="min-w-[170px]"
                      ariaLabel="批量升级目标版本"
                    />
                  ) : (
                    <span className="text-[12px] text-muted-foreground">暂无可用 Agent 发布包</span>
                  )}
                  <Button
                    variant="default"
                    size="sm"
                    disabled={!validSelectedIds.length || !effectiveVersion || batchUpgrade.isPending}
                    onClick={() => setConfirmBatchUpgradeOpen(true)}
                  >
                    {batchUpgrade.isPending ? (
                      <Loader2 className="animate-spin" />
                    ) : (
                      <ArrowUpCircle />
                    )}
                    批量升级 ({validSelectedIds.length})
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => setSelectedIds([])}>
                    取消选择
                  </Button>
                </div>
              </div>
              {selectedRelease && !selectedRelease.signed && (
                <div className="flex items-center gap-1.5 text-[12px] text-warning">
                  <ShieldAlert className="size-3.5 shrink-0" />
                  <span>
                    所选版本 <span className="tabular-mono font-semibold">{selectedRelease.version}</span>{' '}
                    未签名（signed=false），非开发环境主控将拒绝下发。
                  </span>
                </div>
              )}
            </div>
          )}

          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[36px] pr-0">
                    <Checkbox
                      ariaLabel="全选当前列表服务器"
                      disabled={!selectableFiltered.length || batchUpgrade.isPending}
                      checked={allFilteredSelected}
                      onChange={toggleSelectAllFiltered}
                    />
                  </TableHead>
                  <TableHead className="w-[16%]">服务器名称</TableHead>
                  <TableHead className="w-[11%] whitespace-nowrap">状态</TableHead>
                  <TableHead className="w-[18%]">系统 / Agent</TableHead>
                  <TableHead className="w-[16%]">本周期额度</TableHead>
                  <TableHead className="w-[14%]">CPU / 内存</TableHead>
                  <TableHead className="w-[12%]">实时速率</TableHead>
                  <TableHead className="w-[5%] whitespace-nowrap text-right">连接</TableHead>
                  <TableHead className="w-[8%] whitespace-nowrap text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={9} className="py-10 text-center text-muted-foreground">
                      没有匹配的服务器
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((n) => {
                    const st = n.status
                    const revOk = n.applied_rev === n.revision
                    const state = states.get(n.id)!
                    return (
                      <TableRow
                        key={n.id}
                        className="cursor-pointer"
                        onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
                      >
                        <TableCell className="pr-0" onClick={(e) => e.stopPropagation()}>
                          <Checkbox
                            ariaLabel={`选择服务器 ${n.name}`}
                            disabled={!selectable(n) || batchUpgrade.isPending}
                            checked={selectedSet.has(n.id)}
                            onChange={() => toggleSelect(n.id)}
                          />
                        </TableCell>
                        <TableCell>
                          <TwoLineCell
                            primary={
                              countryCodeToFlag(n.effective_country_code)
                                ? `${countryCodeToFlag(n.effective_country_code)} ${n.name}`
                                : n.name
                            }
                            primaryClassName="font-semibold text-foreground"
                            secondary={n.address}
                            secondaryClassName="tabular-mono"
                          />
                        </TableCell>
                        <TableCell>
                          {(() => {
                            const connState = getNodeConnectionState(n)
                            if (connState === 'online') {
                              return (
                                <Badge variant="success">
                                  <StatusDot variant="success" />
                                  在线
                                </Badge>
                              )
                            }
                            if (connState === 'pending') {
                              return (
                                <Badge variant="warning" title="尚未安装 Agent">
                                  <StatusDot variant="warning" />
                                  等待接入
                                </Badge>
                              )
                            }
                            return (
                              <Badge variant="destructive">
                                <StatusDot variant="destructive" />
                                离线
                              </Badge>
                            )
                          })()}
                          <div className="mt-1 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                            {getNodeConnectionState(n) === 'pending' ? (
                              <>
                                <span className="truncate">尚未安装 Agent</span>
                                <Link
                                  to="/nodes/$nodeId"
                                  params={{ nodeId: String(n.id) }}
                                  search={{ tab: 'settings' }}
                                  onClick={(e) => e.stopPropagation()}
                                  className="text-primary-ink hover:underline"
                                >
                                  安装命令
                                </Link>
                              </>
                            ) : (
                              <span className="truncate" title={`最近心跳：${fmtTime(n.last_seen_at)}`}>
                                {n.online ? '心跳正常' : `${fmtTime(n.last_seen_at, 'relative')}离线`}
                              </span>
                            )}
                            {n.quota_exceeded && n.quota_action === 'disable_inbounds' ? (
                              <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">
                                超额暂停
                              </Badge>
                            ) : null}
                            {getNodeConnectionState(n) !== 'pending' && !revOk ? (
                              <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                                同步中
                              </Badge>
                            ) : null}
                            {n.port_guard_state &&
                              n.port_guard_state !== 'off' &&
                              n.port_guard_state !== 'off_local' ? (
                                <Badge
                                  variant={formatPortGuardStateLabel(n.port_guard_state).variant}
                                  className="px-1.5 py-0 text-[10px]"
                                >
                                  端口{formatPortGuardStateLabel(n.port_guard_state).label}
                                </Badge>
                              ) : null}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div
                            className="truncate text-[12px] text-foreground"
                            title={n.sysinfo?.os || '等待握手'}
                          >
                            {n.sysinfo?.os || '等待握手'}
                          </div>
                          <div className="tabular-mono mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                            <span className="truncate">
                              {n.agent_version || '—'} · {n.sysinfo?.arch || '—'}
                            </span>
                            {state !== 'available' || n.upgrade_available ? <UpgradeStateBadge state={state} /> : null}
                          </div>
                        </TableCell>
                        <TableCell>
                          <QuotaProgressBar
                            compact
                            usedBytes={n.quota?.used_bytes ?? 0}
                            quotaBytes={n.quota?.quota_bytes ?? n.quota_bytes ?? 0}
                            exceeded={n.quota?.exceeded ?? Boolean(n.quota_exceeded)}
                            willExceedBeforeReset={n.quota?.will_exceed_before_reset}
                            estimatedExhaustedAt={n.quota?.estimated_exhausted_at}
                          />
                        </TableCell>
                        <TableCell className="tabular-mono text-[12px]">
                          {n.online && st ? (
                            <TwoLineCell
                              primary={`CPU ${fmtPct(st.cpu_pct)}`}
                              primaryClassName="tabular-mono text-[12px] font-medium"
                              secondary={`${fmtBytes(st.mem_used)} / ${fmtBytes(st.mem_total)}`}
                              secondaryClassName="tabular-mono"
                            />
                          ) : (
                            '—'
                          )}
                        </TableCell>
                        <TableCell className="tabular-mono text-[12px]">
                          {n.online && st ? (
                            <TwoLineCell
                              primary={`↑ ${fmtRate(st.net_rx_bps)}`}
                              primaryClassName="tabular-mono text-[12px] text-chart-up"
                              secondary={`↓ ${fmtRate(st.net_tx_bps)}`}
                              secondaryClassName="tabular-mono text-[12px] text-chart-down"
                            />
                          ) : (
                            '—'
                          )}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right">
                          {n.online && st ? st.proxy_conns : 0}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right" onClick={(e) => e.stopPropagation()}>
                          <Link
                            to="/nodes/$nodeId"
                            params={{ nodeId: String(n.id) }}
                            className="inline-flex h-[30px] items-center rounded-[6px] border border-border-strong bg-card px-2.5 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                          >
                            详情
                          </Link>
                        </TableCell>
                      </TableRow>
                    )
                  })
                )}
              </TableBody>
            </Table>
          </div>

          <NodesMobileList
            states={states}
            busy={batchUpgrade.isPending}
            filtered={filtered}
            selectedSet={selectedSet}
            toggleSelect={toggleSelect}
          />
        </Card>
      )}

      <CreateNodeDialog open={createOpen} onOpenChange={setCreateOpen} />
      <ReorderNodesDialog open={reorderOpen} onOpenChange={setReorderOpen} nodes={nodes} />
      <BatchUpgradeDialog
        open={batchDialogOpen}
        onOpenChange={setBatchDialogOpen}
        nodes={nodes}
        states={states}
        startBatch={startBatch}
        busy={batchUpgrade.isPending}
        targetVersion={effectiveVersion}
      />
      <ConfirmDialog
        open={confirmBatchUpgradeOpen}
        onOpenChange={setConfirmBatchUpgradeOpen}
        title="确认批量升级服务器"
        description={`将向已选中的 ${validSelectedIds.length} 台服务器下发目标版本 ${effectiveVersion || '—'} 的升级任务${
          selectedOfflineCount > 0 ? `（其中 ${selectedOfflineCount} 台离线服务器将被跳过）` : ''
        }，服务器升级期间将重启 Agent 服务。确认继续吗？`}
        confirmLabel="确认下发升级"
        loading={batchUpgrade.isPending}
        onConfirm={() => void handleBatchUpgrade()}
      />
    </div>
  )
}
