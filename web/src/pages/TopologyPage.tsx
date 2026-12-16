import { useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { RefreshCw, Server, WifiOff } from 'lucide-react'
import { toast } from 'sonner'
import {
  useTopology,
  useTopologyDestinations,
  useTopologySources,
  type TopologyLink,
  type TopologyLinkKind,
  type TopologyLinkStatus,
} from '@/api/topology'
import type { TopologySelection } from '@/lib/topology/types'
import {
  filterTopologyLinks,
  fmtBpsShort,
  fmtRelativeTime,
  mergeTopologyLinks,
} from '@/lib/topology/graph'
import { useUrlParam, useUrlSearchParam } from '@/lib/useUrlParams'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { CountryFlagIcon } from '@/components/topology/TopologyBadges'
import { TopologySummaryBar } from '@/components/topology/TopologySummaryBar'
import { TopologyToolbar } from '@/components/topology/TopologyToolbar'
import { TopologyGraphView } from '@/components/topology/TopologyGraphView'
import { TopologyLinksTable, TopologyMobileList } from '@/components/topology/TopologyLinksTable'
import { TopologyDetailPanel } from '@/components/topology/TopologyDetailPanel'
import { TopologyTraceBar } from '@/components/topology/TopologyTraceBar'

const VIEW_VALUES = ['graph', 'table'] as const
const STATUS_VALUES = ['all', 'ok', 'degraded', 'down', 'unknown', 'disabled'] as const
const KIND_VALUES = ['all', 'relay', 'forward', 'chain_outbound', 'ext_entry'] as const
const SRC_MODE_VALUES = ['user', 'region'] as const

function parseSelectionFromUrl(selStr: string, ruleStr: string): TopologySelection | null {
  if (!selStr) return null
  if (selStr.startsWith('s:')) {
    const id = Number(selStr.slice(2))
    return Number.isInteger(id) && id > 0 ? { kind: 'server', serverId: id } : null
  }
  if (selStr.startsWith('x:')) {
    const id = Number(selStr.slice(2))
    return Number.isInteger(id) && id > 0 ? { kind: 'ext', extEntryId: id } : null
  }
  if (selStr.startsWith('u:')) {
    const id = Number(selStr.slice(2))
    return Number.isInteger(id) && id > 0 ? { kind: 'user', userId: id } : null
  }
  if (selStr.startsWith('l:')) {
    const linkId = selStr.slice(2)
    return linkId ? { kind: 'link', linkId } : null
  }
  if (selStr.startsWith('e:')) {
    const edgeKey = selStr.slice(2)
    if (!edgeKey) return null
    return { kind: 'edge', edgeKey, activeLinkId: ruleStr || '' }
  }
  return null
}

function encodeSelectionForUrl(sel: TopologySelection | null): { sel: string; rule: string } {
  if (!sel) return { sel: '', rule: '' }
  if (sel.kind === 'server') return { sel: `s:${sel.serverId}`, rule: '' }
  if (sel.kind === 'ext') return { sel: `x:${sel.extEntryId}`, rule: '' }
  if (sel.kind === 'user') return { sel: `u:${sel.userId}`, rule: '' }
  if (sel.kind === 'link') return { sel: `l:${sel.linkId}`, rule: '' }
  return { sel: `e:${sel.edgeKey}`, rule: sel.activeLinkId }
}

export function TopologyPage() {
  const [search, setSearch, searchIme] = useUrlSearchParam('q')
  const [abnParam, setAbnParam] = useUrlParam('abn', '')
  const [status, setStatus] = useUrlParam<'all' | TopologyLinkStatus>('status', 'all', STATUS_VALUES)
  const [kind, setKind] = useUrlParam<'all' | TopologyLinkKind>('kind', 'all', KIND_VALUES)
  const [traceParam, setTraceParam] = useUrlParam('trace', '')
  const [view, setView] = useUrlParam<'graph' | 'table'>('view', 'graph', VIEW_VALUES)
  const [selParam, setSelParam] = useUrlParam('sel', '')
  const [ruleParam, setRuleParam] = useUrlParam('rule', '')
  const [sourcesParam, setSourcesParam] = useUrlParam('sources', '')
  const [sourceMode, setSourceMode] = useUrlParam<'user' | 'region'>('src_mode', 'user', SRC_MODE_VALUES)
  const [destsParam, setDestsParam] = useUrlParam('dests', '')

  const [autoRefresh, setAutoRefresh] = useState(true)
  const [pageVisible, setPageVisible] = useState(
    () => (typeof document === 'undefined' ? true : document.visibilityState === 'visible'),
  )
  const [panelCollapsed, setPanelCollapsed] = useState(false)
  const [expandAllEdges, setExpandAllEdges] = useState(false)
  const [isMobile, setIsMobile] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 767px)').matches
      : false,
  )

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
    const mq = window.matchMedia('(max-width: 767px)')
    const onChange = (ev: MediaQueryListEvent) => setIsMobile(ev.matches)
    setIsMobile(mq.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  useEffect(() => {
    const onVis = () => setPageVisible(document.visibilityState === 'visible')
    document.addEventListener('visibilitychange', onVis)
    return () => document.removeEventListener('visibilitychange', onVis)
  }, [])

  const onlyAbnormal = abnParam === '1'
  const showSources = sourcesParam === '1'
  const showDests = destsParam === '1'
  const traceSubNodeId = useMemo(() => {
    const n = Number(traceParam)
    return Number.isInteger(n) && n > 0 ? n : null
  }, [traceParam])

  const selected = useMemo(
    () => parseSelectionFromUrl(selParam, ruleParam),
    [selParam, ruleParam],
  )

  const handleSelect = (next: TopologySelection | null) => {
    const enc = encodeSelectionForUrl(next)
    setSelParam(enc.sel)
    setRuleParam(enc.rule)
    if (next) setPanelCollapsed(false)
  }

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape' && selected) {
        handleSelect(null)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected])

  const refetchIntervalMs: number | false = autoRefresh && pageVisible ? 5000 : false

  const needSources = showSources || selected?.kind === 'user'
  const topoQ = useTopology(refetchIntervalMs)
  const sourcesQ = useTopologySources(needSources, refetchIntervalMs)
  const destsQ = useTopologyDestinations(showDests, refetchIntervalMs)

  const data = topoQ.data
  const servers = useMemo(() => data?.servers ?? [], [data?.servers])
  const allLinks = useMemo(() => data?.links ?? [], [data?.links])
  const extEntries = useMemo(() => data?.ext_entries ?? [], [data?.ext_entries])
  const paths = useMemo(() => data?.paths ?? [], [data?.paths])

  const srvMap = useMemo(() => new Map(servers.map((s) => [s.id, s])), [servers])
  const extMap = useMemo(() => new Map(extEntries.map((x) => [x.id, x])), [extEntries])
  const pathMap = useMemo(() => new Map(paths.map((p) => [p.sub_node_id, p])), [paths])
  const linkMap = useMemo(() => new Map(allLinks.map((l) => [l.id, l])), [allLinks])

  const hasFilter = Boolean(
    search.trim() || onlyAbnormal || status !== 'all' || kind !== 'all' || traceSubNodeId != null,
  )

  const filteredLinks = useMemo(
    () =>
      filterTopologyLinks(allLinks, servers, extEntries, paths, {
        search,
        onlyAbnormal,
        status,
        kind,
        traceSubNodeId,
      }),
    [allLinks, servers, extEntries, paths, search, onlyAbnormal, status, kind, traceSubNodeId],
  )

  const allMergedEdges = useMemo(() => mergeTopologyLinks(filteredLinks), [filteredLinks])

  const { visibleEdges, foldedNormalCount } = useMemo(() => {
    if (allMergedEdges.length <= 22 || expandAllEdges || hasFilter) {
      return { visibleEdges: allMergedEdges, foldedNormalCount: 0 }
    }
    const important = allMergedEdges.filter((e) => e.status === 'down' || e.status === 'degraded')
    const normals = allMergedEdges.filter((e) => e.status !== 'down' && e.status !== 'degraded')
    const keepNormals = normals.slice(0, Math.max(0, 14 - important.length))
    return {
      visibleEdges: [...important, ...keepNormals],
      foldedNormalCount: Math.max(0, normals.length - keepNormals.length),
    }
  }, [allMergedEdges, expandAllEdges, hasFilter])

  const anomalyLinks = useMemo(
    () => filteredLinks.filter((l) => l.status === 'down' || l.status === 'degraded'),
    [filteredLinks],
  )

  const tracePath = traceSubNodeId != null ? pathMap.get(traceSubNodeId) ?? null : null

  const clearFilters = () => {
    setSearch('')
    setAbnParam('')
    setStatus('all')
    setKind('all')
    setTraceParam('')
  }

  const handleSelectLink = (link: TopologyLink) => {
    if (link.kind === 'ext_entry' && link.from.ext_entry_id != null) {
      handleSelect({ kind: 'ext', extEntryId: link.from.ext_entry_id })
    } else if (link.from.server_id != null && link.to.server_id != null) {
      handleSelect({
        kind: 'edge',
        edgeKey: `${link.from.server_id}->${link.to.server_id}`,
        activeLinkId: link.id,
      })
    } else {
      handleSelect({ kind: 'link', linkId: link.id })
    }
  }

  const handleManualRefresh = async () => {
    const tasks: Array<Promise<{ isError: boolean; error: unknown }>> = [topoQ.refetch()]
    if (needSources) tasks.push(sourcesQ.refetch())
    if (showDests) tasks.push(destsQ.refetch())
    const results = await Promise.all(tasks)
    const failed = results.find((r) => r.isError)
    if (failed) {
      const msg = failed.error instanceof Error ? failed.error.message : '请求失败'
      toast.error(`刷新失败：${msg}`)
    } else {
      toast.success('已刷新拓扑状态')
    }
  }

  const allOffline = servers.length > 0 && servers.every((s) => !s.online)
  const noForwardLinks = servers.length > 0 && allLinks.length === 0 && extEntries.length === 0

  return (
    <div className="flex flex-col gap-3.5" data-testid="topology-page">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="m-0 text-[22px] font-bold leading-tight tracking-[-0.025em] text-foreground">
            网络拓扑
          </h1>
          <p className="mt-0.5 text-[13px] text-muted-foreground">
            实时排查外部入口、转发链路与服务器健康状态，颜色仅表示状态
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <span className="tabular-mono text-[12px] text-muted-foreground" data-testid="topo-updated-at">
            {data?.collected_at ? `${fmtRelativeTime(data.collected_at)}更新` : '等待数据'}
          </span>
          <label className="inline-flex items-center gap-1.5 text-[12.5px] text-muted-foreground cursor-pointer select-none">
            <Switch
              checked={autoRefresh}
              onChange={setAutoRefresh}
              ariaLabel="5 秒自动刷新"
            />
            <span>自动刷新</span>
          </label>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void handleManualRefresh()}
            disabled={topoQ.isFetching}
          >
            <RefreshCw className={`size-3.5 ${topoQ.isFetching ? 'animate-spin' : ''}`} />
            <span>刷新</span>
          </Button>
        </div>
      </div>

      {/* Initial Loading Skeleton */}
      {topoQ.isLoading && !data ? (
        <div className="flex flex-col gap-3" aria-busy="true" aria-label="拓扑数据加载中">
          <Skeleton className="h-11 w-full rounded-[10px]" />
          <Skeleton className="h-9 w-full rounded-[8px]" />
          <Skeleton className="h-[380px] w-full rounded-[10px]" />
        </div>
      ) : topoQ.isError && !data ? (
        <ErrorState
          title="加载网络拓扑失败"
          message={
            topoQ.error instanceof Error
              ? topoQ.error.message
              : '无法获取拓扑聚合数据，请检查网络或主控状态后重试'
          }
          onRetry={() => void topoQ.refetch()}
        />
      ) : data && servers.length === 0 ? (
        <Card className="p-8">
          <EmptyState
            icon={<Server className="size-8" />}
            title="尚无服务器"
            description="添加并接入第一台服务器后，这里将自动展示服务器健康状态与转发拓扑。"
            action={
              <Link
                to="/nodes"
                className="inline-flex h-8 items-center rounded-[6px] bg-primary px-3 text-[13px] font-medium text-primary-foreground no-underline hover:bg-primary-hover"
              >
                前往添加服务器
              </Link>
            }
          />
        </Card>
      ) : data ? (
        <>
          {/* Summary Bar */}
          <TopologySummaryBar
            summary={data.summary}
            partialNodes={data.partial_nodes}
            stale={data.stale}
            refreshError={
              topoQ.isError
                ? topoQ.error instanceof Error
                  ? topoQ.error.message
                  : '请求超时'
                : null
            }
            activeStatus={status}
            onlyAbnormal={onlyAbnormal}
            onSelectStatus={(next) => {
              setAbnParam('')
              setStatus(next)
            }}
            onToggleAbnormal={() => {
              const next = !onlyAbnormal
              setAbnParam(next ? '1' : '')
              if (next) setStatus('all')
            }}
            onRetry={() => void topoQ.refetch()}
          />

          {allOffline && (
            <div
              role="status"
              className="flex items-center gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive"
            >
              <WifiOff className="size-4 shrink-0" />
              <span>当前全部服务器均已离线，请检查各服务器网络与 Agent 运行状态。</span>
            </div>
          )}

          {/* Toolbar */}
          <TopologyToolbar
            search={search}
            onSearchChange={setSearch}
            searchImeProps={searchIme}
            onlyAbnormal={onlyAbnormal}
            onToggleAbnormal={() => {
              const next = !onlyAbnormal
              setAbnParam(next ? '1' : '')
              if (next) setStatus('all')
            }}
            status={status}
            onStatusChange={(v) => {
              setAbnParam('')
              setStatus(v)
            }}
            kind={kind}
            onKindChange={setKind}
            traceSubNodeId={traceSubNodeId}
            onTraceChange={(id) => setTraceParam(id != null ? String(id) : '')}
            paths={paths}
            hasFilter={hasFilter}
            onClearFilters={clearFilters}
            view={view}
            onViewChange={setView}
          />

          {/* Case: Servers exist, but no forwarding links yet */}
          {noForwardLinks ? (
            <Card className="overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
                <div>
                  <h2 className="m-0 text-[15px] font-semibold text-foreground">
                    全部为直连服务器（尚无转发链路）
                  </h2>
                  <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                    配置端口转发、入站中转或链式出站后，这里将自动呈现多跳拓扑图。
                  </p>
                </div>
                <Link
                  to="/forwards"
                  className="inline-flex h-8 items-center rounded-[6px] bg-primary px-3 text-[12.5px] font-medium text-primary-foreground no-underline hover:bg-primary-hover"
                >
                  新建转发
                </Link>
              </div>
              <div className="w-full overflow-x-auto" data-allow-h-scroll="1">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>服务器</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>地址</TableHead>
                      <TableHead>Agent 版本</TableHead>
                      <TableHead>CPU / 内存</TableHead>
                      <TableHead>实时速率</TableHead>
                      <TableHead>活跃连接</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {servers.map((s) => (
                      <TableRow key={s.id}>
                        <TableCell>
                          <Link
                            to="/nodes/$nodeId"
                            params={{ nodeId: String(s.id) }}
                            className="inline-flex items-center gap-1.5 font-medium text-foreground hover:text-primary-ink"
                          >
                            <CountryFlagIcon code={s.country_code} />
                            <span>{s.name}</span>
                          </Link>
                        </TableCell>
                        <TableCell>
                          <Badge variant={s.online ? 'success' : 'destructive'}>
                            {s.online ? '在线' : '离线'}
                          </Badge>
                        </TableCell>
                        <TableCell className="tabular-mono">{s.address}</TableCell>
                        <TableCell className="tabular-mono">{s.agent_version || '—'}</TableCell>
                        <TableCell className="tabular-mono">
                          {s.online && (s.cpu_percent != null || s.mem_percent != null)
                            ? `${s.cpu_percent != null ? `${Math.round(s.cpu_percent)}%` : '—'} / ${s.mem_percent != null ? `${Math.round(s.mem_percent)}%` : '—'}`
                            : '—'}
                        </TableCell>
                        <TableCell className="tabular-mono">
                          {s.online && (s.up_bps != null || s.down_bps != null)
                            ? `↑${fmtBpsShort(s.up_bps)} ↓${fmtBpsShort(s.down_bps)}`
                            : '—'}
                        </TableCell>
                        <TableCell className="tabular-mono">
                          {s.online && s.connections != null
                            ? s.connections.toLocaleString('en-US')
                            : '—'}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </Card>
          ) : (
            <>
              {/* Desktop View (>=768px) */}
              {!isMobile ? (
              <div className="flex flex-col gap-3.5">
                {view === 'graph' ? (
                  <>
                    <TopologyGraphView
                      servers={servers}
                      allLinks={allLinks}
                      filteredLinks={filteredLinks}
                      hasFilter={hasFilter}
                      allMergedEdges={allMergedEdges}
                      visibleEdges={visibleEdges}
                      foldedNormalCount={foldedNormalCount}
                      expandAllEdges={expandAllEdges}
                      onToggleExpandAllEdges={() => setExpandAllEdges((v) => !v)}
                      extEntries={extEntries}
                      paths={paths}
                      tracePath={tracePath}
                      onClearTrace={() => setTraceParam('')}
                      selected={selected}
                      panelCollapsed={panelCollapsed}
                      onTogglePanelCollapsed={() => setPanelCollapsed((v) => !v)}
                      onSelect={handleSelect}
                      showSources={showSources}
                      onToggleShowSources={(v) => setSourcesParam(v ? '1' : '')}
                      sourceMode={sourceMode}
                      onSourceModeChange={setSourceMode}
                      sourcesData={sourcesQ.data}
                      sourcesLoading={sourcesQ.isLoading}
                      sourcesError={
                        sourcesQ.isError
                          ? sourcesQ.error instanceof Error
                            ? sourcesQ.error.message
                            : '请求失败'
                          : null
                      }
                      showDests={showDests}
                      onToggleShowDests={(v) => {
                        setDestsParam(v ? '1' : '')
                        if (v && selected) setPanelCollapsed(true)
                      }}
                      destsData={destsQ.data}
                      destsLoading={destsQ.isLoading}
                      destsError={
                        destsQ.isError
                          ? destsQ.error instanceof Error
                            ? destsQ.error.message
                            : '请求失败'
                          : null
                      }
                      refetchIntervalMs={refetchIntervalMs}
                    />

                    {/* Compact Anomaly Links Table below Graph */}
                    <Card className="overflow-hidden">
                      <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-2.5">
                        <h2 className="m-0 text-[15px] font-semibold text-foreground">
                          异常链路{anomalyLinks.length > 0 ? `（${anomalyLinks.length}）` : ''}
                        </h2>
                        <Button variant="outline" size="xs" onClick={() => setView('table')}>
                          查看全部 {filteredLinks.length} 条链路 →
                        </Button>
                      </div>
                      {anomalyLinks.length === 0 ? (
                        <div className="flex items-center gap-2 px-4 py-3 text-[13px] text-foreground-secondary">
                          <StatusDot variant="success" />
                          <strong className="font-semibold text-foreground">全部链路正常</strong>
                          <span className="text-muted-foreground">
                            当前筛选范围内无故障或高延迟链路
                          </span>
                        </div>
                      ) : (
                        <TopologyLinksTable
                          links={anomalyLinks}
                          srvMap={srvMap}
                          extMap={extMap}
                          selectedLinkId={
                            selected?.kind === 'edge'
                              ? selected.activeLinkId
                              : selected?.kind === 'link'
                                ? selected.linkId
                                : null
                          }
                          onSelectLink={handleSelectLink}
                        />
                      )}
                    </Card>
                  </>
                ) : (
                  <Card className="overflow-hidden">
                    <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-2.5">
                      <h2 className="m-0 text-[15px] font-semibold text-foreground">
                        全部链路（{filteredLinks.length}）
                      </h2>
                      <span className="text-[12px] text-muted-foreground">
                        点击列头排序，点击任意行查看详情与立即检测
                      </span>
                    </div>
                    {tracePath && (
                      <TopologyTraceBar
                        path={tracePath}
                        linkMap={linkMap}
                        srvMap={srvMap}
                        extMap={extMap}
                        onClear={() => setTraceParam('')}
                      />
                    )}
                    <div className="flex min-w-0 items-stretch">
                      <div className="min-w-0 flex-1">
                        <TopologyLinksTable
                          links={filteredLinks}
                          srvMap={srvMap}
                          extMap={extMap}
                          selectedLinkId={
                            selected?.kind === 'edge'
                              ? selected.activeLinkId
                              : selected?.kind === 'link'
                                ? selected.linkId
                                : null
                          }
                          onSelectLink={handleSelectLink}
                        />
                      </div>
                      {selected && !panelCollapsed && (
                        <TopologyDetailPanel
                          selected={selected}
                          srvMap={srvMap}
                          extMap={extMap}
                          pathMap={pathMap}
                          allLinks={allLinks}
                          allMergedEdges={allMergedEdges}
                          sourceUsers={sourcesQ.data?.users ?? []}
                          sourcesLoading={sourcesQ.isLoading}
                          sourcesLoaded={Boolean(sourcesQ.data)}
                          sourcesPartialNodes={sourcesQ.data?.partial_nodes ?? []}
                          refetchIntervalMs={refetchIntervalMs}
                          maxHeightPx={580}
                          onClose={() => handleSelect(null)}
                          onPickEdgeRule={(edgeKey, linkId) =>
                            handleSelect({ kind: 'edge', edgeKey, activeLinkId: linkId })
                          }
                          onSelectLink={handleSelectLink}
                          onSelectServer={(serverId) =>
                            handleSelect({ kind: 'server', serverId })
                          }
                        />
                      )}
                    </div>
                  </Card>
                )}
              </div>
              ) : (
              /* Mobile View (<768px) */
              <div className="flex flex-col gap-3">
                {tracePath && (
                  <Card className="overflow-hidden">
                    <TopologyTraceBar
                      path={tracePath}
                      linkMap={linkMap}
                      srvMap={srvMap}
                      extMap={extMap}
                      onClear={() => setTraceParam('')}
                    />
                  </Card>
                )}
                <TopologyMobileList
                  links={filteredLinks}
                  srvMap={srvMap}
                  extMap={extMap}
                  onSelectLink={handleSelectLink}
                />
                {selected && !panelCollapsed && (
                  <TopologyDetailPanel
                    selected={selected}
                    srvMap={srvMap}
                    extMap={extMap}
                    pathMap={pathMap}
                    allLinks={allLinks}
                    allMergedEdges={allMergedEdges}
                    sourceUsers={sourcesQ.data?.users ?? []}
                    sourcesLoading={sourcesQ.isLoading}
                    sourcesLoaded={Boolean(sourcesQ.data)}
                    sourcesPartialNodes={sourcesQ.data?.partial_nodes ?? []}
                    refetchIntervalMs={refetchIntervalMs}
                    maxHeightPx={844}
                    onClose={() => handleSelect(null)}
                    onPickEdgeRule={(edgeKey, linkId) =>
                      handleSelect({ kind: 'edge', edgeKey, activeLinkId: linkId })
                    }
                    onSelectLink={handleSelectLink}
                    onSelectServer={(serverId) => handleSelect({ kind: 'server', serverId })}
                  />
                )}
              </div>
              )}
            </>
          )}
        </>
      ) : null}
    </div>
  )
}
