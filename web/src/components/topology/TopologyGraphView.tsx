import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ChevronRight, Copy, ExternalLink, HelpCircle, Minus, Plus } from 'lucide-react'
import { toast } from 'sonner'
import type {
  TopologyDestinationsResponse,
  TopologyExtEntry,
  TopologyLink,
  TopologyLinkStatus,
  TopologyPath,
  TopologyServer,
  TopologySourcesResponse,
  TopologySourceUser,
} from '@/api/topology'
import type {
  ExtEntriesByServer,
  MergedTopologyEdge,
  TopologySelection,
} from '@/lib/topology/types'
import {
  computeTopologyColumns,
  estimateLabelPx,
  fmtBpsShort,
  groupExternalTargetLinks,
  layoutTopologyGraph,
  linkStatusStrokeVar,
  MIN_READABLE_SCALE,
  resolveUserEdgeDisplay,
} from '@/lib/topology/graph'
import { copyText } from '@/lib/clipboard'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Switch } from '@/components/ui/switch'
import { cn } from '@/lib/utils'
import { CountryFlagIcon } from './TopologyBadges'
import { TopologySourcesPanel } from './TopologySourcesPanel'
import { TopologyDestsPanel } from './TopologyDestsPanel'
import { TopologyDetailPanel } from './TopologyDetailPanel'
import { TopologyTraceBar } from './TopologyTraceBar'

let cachedMeasureCtx: CanvasRenderingContext2D | null | undefined

function measureCanvasLabelPx(text: string, bold: boolean): number {
  if (typeof document === 'undefined') return estimateLabelPx(text, bold)
  if (cachedMeasureCtx === undefined) {
    try {
      const c = document.createElement('canvas')
      cachedMeasureCtx = c.getContext('2d')
    } catch {
      cachedMeasureCtx = null
    }
  }
  if (!cachedMeasureCtx) return estimateLabelPx(text, bold)
  cachedMeasureCtx.font = `${bold ? '600' : '500'} 11px "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`
  return cachedMeasureCtx.measureText(text).width
}

function selectionKey(sel: TopologySelection | null): string {
  if (!sel) return ''
  if (sel.kind === 'server') return `s:${sel.serverId}`
  if (sel.kind === 'ext') return `x:${sel.extEntryId}`
  if (sel.kind === 'user') return `u:${sel.userId}`
  if (sel.kind === 'link') return `l:${sel.linkId}`
  return `e:${sel.edgeKey}:${sel.activeLinkId}`
}

interface TopologyGraphViewProps {
  servers: TopologyServer[]
  allLinks: TopologyLink[]
  filteredLinks: TopologyLink[]
  hasFilter: boolean
  allMergedEdges: MergedTopologyEdge[]
  visibleEdges: MergedTopologyEdge[]
  foldedNormalCount: number
  expandAllEdges: boolean
  onToggleExpandAllEdges: () => void
  extEntries: TopologyExtEntry[]
  paths: TopologyPath[]
  tracePath: TopologyPath | null
  onClearTrace: () => void
  selected: TopologySelection | null
  panelCollapsed: boolean
  onTogglePanelCollapsed: () => void
  onSelect: (sel: TopologySelection | null) => void
  showSources: boolean
  onToggleShowSources: (v: boolean) => void
  sourceMode: 'user' | 'region'
  onSourceModeChange: (m: 'user' | 'region') => void
  sourcesData: TopologySourcesResponse | undefined
  sourcesLoading: boolean
  sourcesError: string | null
  showDests: boolean
  onToggleShowDests: (v: boolean) => void
  destsData: TopologyDestinationsResponse | undefined
  destsLoading: boolean
  destsError: string | null
  refetchIntervalMs: number | false
}

export function TopologyGraphView({
  servers,
  allLinks,
  filteredLinks,
  hasFilter,
  allMergedEdges,
  visibleEdges,
  foldedNormalCount,
  expandAllEdges,
  onToggleExpandAllEdges,
  extEntries,
  paths,
  tracePath,
  onClearTrace,
  selected,
  panelCollapsed,
  onTogglePanelCollapsed,
  onSelect,
  showSources,
  onToggleShowSources,
  sourceMode,
  onSourceModeChange,
  sourcesData,
  sourcesLoading,
  sourcesError,
  showDests,
  onToggleShowDests,
  destsData,
  destsLoading,
  destsError,
  refetchIntervalMs,
}: TopologyGraphViewProps) {
  const stageRef = useRef<HTMLDivElement>(null)
  const [stageWidth, setStageWidth] = useState(1100)
  const [customScale, setCustomScale] = useState<number | null>(null)
  const [hoveredUserId, setHoveredUserId] = useState<number | null>(null)
  const [hasMoreRight, setHasMoreRight] = useState(false)
  const [fontReadyTick, setFontReadyTick] = useState(0)
  const panRef = useRef<{
    x: number
    y: number
    sl: number
    st: number
    moved: boolean
  } | null>(null)
  const lastScrolledSelKeyRef = useRef<string>('')

  // Re-measure SVG edge labels once IBM Plex Mono finishes loading
  useEffect(() => {
    if (typeof document === 'undefined' || !('fonts' in document)) return
    let cancelled = false
    void document.fonts.ready.then(() => {
      if (!cancelled) setFontReadyTick((t) => t + 1)
    })
    return () => {
      cancelled = true
    }
  }, [])

  const srvMap = useMemo(() => new Map(servers.map((s) => [s.id, s])), [servers])
  const extMap = useMemo(() => new Map(extEntries.map((x) => [x.id, x])), [extEntries])
  const pathMap = useMemo(() => new Map(paths.map((p) => [p.sub_node_id, p])), [paths])
  const linkMap = useMemo(() => new Map(allLinks.map((l) => [l.id, l])), [allLinks])

  const extByTargetSrv = useMemo<ExtEntriesByServer>(() => {
    const m: ExtEntriesByServer = new Map()
    for (const x of extEntries) {
      const list = m.get(x.target_server_id) ?? []
      list.push(x)
      m.set(x.target_server_id, list)
    }
    return m
  }, [extEntries])

  const { srvErrCounts, srvWarnCounts } = useMemo(() => {
    const errs = new Map<number, number>()
    const warns = new Map<number, number>()
    for (const l of allLinks) {
      if (l.kind === 'ext_entry') continue
      if (l.status === 'down') {
        if (l.from.server_id != null) errs.set(l.from.server_id, (errs.get(l.from.server_id) ?? 0) + 1)
        if (l.to.server_id != null) errs.set(l.to.server_id, (errs.get(l.to.server_id) ?? 0) + 1)
      } else if (l.status === 'degraded') {
        if (l.from.server_id != null) warns.set(l.from.server_id, (warns.get(l.from.server_id) ?? 0) + 1)
        if (l.to.server_id != null) warns.set(l.to.server_id, (warns.get(l.to.server_id) ?? 0) + 1)
      }
    }
    return { srvErrCounts: errs, srvWarnCounts: warns }
  }, [allLinks])

  const extTargetLinksByServer = useMemo(
    () => groupExternalTargetLinks(filteredLinks),
    [filteredLinks],
  )

  const { columns, standaloneServers } = useMemo(
    () =>
      computeTopologyColumns(servers, visibleEdges, {
        allLinks,
        extEntries,
        extTargetLinksByServer,
        tracePath,
        hasFilter,
      }),
    [servers, visibleEdges, allLinks, extEntries, extTargetLinksByServer, tracePath, hasFilter],
  )

  const sourceUsers = useMemo(() => sourcesData?.users ?? [], [sourcesData?.users])
  const activeUserId = hoveredUserId ?? (selected?.kind === 'user' ? selected.userId : null)
  const activeUser: TopologySourceUser | null = useMemo(
    () => (activeUserId != null ? sourceUsers.find((u) => u.user_id === activeUserId) ?? null : null),
    [activeUserId, sourceUsers],
  )

  const { activeUserSrvSet, activeUserEntrySrvId, activeUserAmbigRelayIds, activeUserExtIds } =
    useMemo(() => {
      if (!activeUser) {
        return {
          activeUserSrvSet: null,
          activeUserEntrySrvId: null,
          activeUserAmbigRelayIds: new Set<number>(),
          activeUserExtIds: new Set<number>(),
        }
      }
      const s = new Set<number>()
      const ambigRelays = new Set<number>()
      const extIds = new Set<number>()
      let entryId: number | null = null
      for (const r of activeUser.routes) {
        for (const lid of r.link_ids) {
          if (lid.startsWith('ext:')) {
            const eid = Number(lid.slice(4))
            if (Number.isInteger(eid) && eid > 0) extIds.add(eid)
          }
        }
        if (r.ambiguous) {
          s.add(r.first_server_id)
          ambigRelays.add(r.first_server_id)
          s.add(r.landing_server_id)
          continue
        }
        s.add(r.first_server_id)
        if (entryId == null) entryId = r.first_server_id
        s.add(r.landing_server_id)
        for (const lid of r.link_ids) {
          const l = linkMap.get(lid)
          if (l) {
            if (l.from.server_id != null) s.add(l.from.server_id)
            if (l.to.server_id != null) s.add(l.to.server_id)
          }
        }
      }
      return {
        activeUserSrvSet: s,
        activeUserEntrySrvId: entryId,
        activeUserAmbigRelayIds: ambigRelays,
        activeUserExtIds: extIds,
      }
    }, [activeUser, linkMap])

  const [viewportHeight, setViewportHeight] = useState(() => window.innerHeight)
  useEffect(() => {
    const resize = () => setViewportHeight(window.innerHeight)
    window.addEventListener('resize', resize)
    return () => window.removeEventListener('resize', resize)
  }, [])

  const compact = stageWidth < 920
  const layout = useMemo(() => {
    // fontReadyTick triggers re-measurement after webfont finishes loading
    void fontReadyTick
    const hintServerIds = new Set(activeUserAmbigRelayIds)
    if (activeUserEntrySrvId != null) hintServerIds.add(activeUserEntrySrvId)
    return layoutTopologyGraph(
      columns,
      visibleEdges,
      extByTargetSrv,
      srvErrCounts,
      srvWarnCounts,
      { compact, hintServerIds, extTargetLinksByServer, measureTextPx: measureCanvasLabelPx },
    )
  }, [columns, visibleEdges, extByTargetSrv, srvErrCounts, srvWarnCounts, compact, activeUserEntrySrvId, activeUserAmbigRelayIds, extTargetLinksByServer, fontReadyTick])

  // Track stage container width via ResizeObserver (never resets user scroll!)
  useEffect(() => {
    const el = stageRef.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const update = () => {
      if (el.clientWidth > 0) setStageWidth(el.clientWidth)
      setHasMoreRight(
        el.scrollWidth > el.clientWidth + 4 && el.scrollLeft + el.clientWidth < el.scrollWidth - 4,
      )
    }
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const maxStageH = Math.max(580, viewportHeight - 200)
  const effectiveScale = useMemo(() => {
    if (customScale != null) return customScale
    const fitW = (stageWidth - 24) / Math.max(200, layout.bounds.maxX)
    const fitH = (maxStageH - 16) / layout.bounds.maxY
    return Math.min(1.04, Math.max(0.74, fitH), Math.max(0.1, fitW))
  }, [customScale, stageWidth, layout.bounds.maxX, layout.bounds.maxY, maxStageH])

  const scaledW = Math.ceil(layout.bounds.maxX * effectiveScale)
  const scaledH = Math.ceil(layout.bounds.maxY * effectiveScale)
  const stageH = Math.max(showSources || showDests || selected ? 340 : 180, Math.min(maxStageH, scaledH + 16))
  const padX = Math.max(12, Math.floor((stageWidth - scaledW) / 2))
  const padY = Math.max(6, Math.floor((stageH - scaledH) / 2))

  const hasFoldBanner = foldedNormalCount > 0 || (expandAllEdges && allMergedEdges.length > 22)
  const extraBottomH = (hasFoldBanner ? 40 : 0) + (standaloneServers.length > 0 ? 44 : 0)
  const sidePanelMaxH = Math.max(340, stageH + extraBottomH)

  const updateScrollHint = useCallback(() => {
    const el = stageRef.current
    if (!el) return
    setHasMoreRight(
      el.scrollWidth > el.clientWidth + 4 && el.scrollLeft + el.clientWidth < el.scrollWidth - 4,
    )
  }, [])

  useEffect(() => {
    updateScrollHint()
  }, [scaledW, stageWidth, showSources, showDests, selected, panelCollapsed, updateScrollHint])

  // Auto-scroll ONLY when selection changes (NOT during 5s background refresh!)
  useEffect(() => {
    const key = selectionKey(selected)
    if (!key || key === lastScrolledSelKeyRef.current) {
      if (!key) lastScrolledSelKeyRef.current = ''
      return
    }
    lastScrolledSelKeyRef.current = key
    const el = stageRef.current
    if (!el || !selected) return

    let tx: number | null = null
    let ty: number | null = null
    if (selected.kind === 'server') {
      const r = layout.nodeRects.get(selected.serverId)
      if (r) {
        tx = padX + r.cx * effectiveScale
        ty = padY + r.cy * effectiveScale
      }
    } else if (selected.kind === 'ext') {
      const ext = extMap.get(selected.extEntryId)
      const r = ext ? layout.nodeRects.get(ext.target_server_id) : undefined
      if (r) {
        tx = padX + r.cx * effectiveScale
        ty = padY + r.cy * effectiveScale
      }
    } else if (selected.kind === 'user') {
      const u = sourceUsers.find((x) => x.user_id === selected.userId)
      const firstId = u?.routes[0]?.first_server_id ?? u?.routes[0]?.landing_server_id
      const r = firstId != null ? layout.nodeRects.get(firstId) : undefined
      if (r) {
        tx = padX + r.x * effectiveScale + 110
        ty = padY + r.cy * effectiveScale
      }
    } else if (selected.kind === 'link') {
      const l = linkMap.get(selected.linkId)
      const sid = l?.from.server_id ?? l?.to.server_id
      const r = sid != null ? layout.nodeRects.get(sid) : undefined
      if (r) {
        tx = padX + r.cx * effectiveScale
        ty = padY + r.cy * effectiveScale
      }
    } else if (selected.kind === 'edge') {
      const eg = layout.edgeGeoms.find((x) => x.edge.key === selected.edgeKey)
      if (eg) {
        tx = padX + (eg.labelBox.x + eg.labelBox.w / 2) * effectiveScale
        ty = padY + (eg.labelBox.y + eg.labelBox.h / 2) * effectiveScale
      }
    }

    if (tx != null && ty != null) {
      el.scrollLeft = Math.max(0, Math.round(tx - el.clientWidth / 2))
      el.scrollTop = Math.max(0, Math.round(ty - stageH / 2))
      updateScrollHint()
    }
  }, [selected, layout, extMap, linkMap, sourceUsers, padX, padY, effectiveScale, stageH, updateScrollHint])

  const showDetailPanel = Boolean(selected) && !panelCollapsed
  const showDestPanel = showDests && !showDetailPanel

  const selNodeId = selected?.kind === 'server' ? selected.serverId : null
  const selExtId = selected?.kind === 'ext' ? selected.extEntryId : null
  const selEdgeKey = selected?.kind === 'edge' ? selected.edgeKey : null

  type Target = { node: number } | { edge: string }
  const [hover, setHover] = useState<Target | null>(null)
  const [focus, setFocus] = useState<Target | null>(null)
  const interaction = (target: Target) => ({
    onMouseEnter: () => setHover(target),
    onMouseLeave: () => setHover(null),
    onFocus: (event: React.FocusEvent) => {
      if (event.target.matches(':focus-visible')) setFocus(target)
    },
    onBlur: () => setFocus(null),
  })
  const highlighted = useMemo(() => {
    const target = hover ?? focus ?? (selEdgeKey ? { edge: selEdgeKey } : selNodeId != null ? { node: selNodeId } : null)
    if (!target || activeUser) return null
    const edges = new Set<string>()
    const nodes = new Set<number>()
    const selectedEdge = 'edge' in target ? visibleEdges.find(e => e.key === target.edge) : null
    if (selectedEdge) edges.add(selectedEdge.key)
    // Walk upstream and downstream separately, never turning into sibling branches.
    for (const upstream of [true, false]) {
      const start = 'node' in target ? target.node : upstream ? selectedEdge?.fromServerId : selectedEdge?.toServerId
      if (start == null || !layout.nodeRects.has(start)) return null
      const queue = new Set([start])
      for (const id of queue) {
        nodes.add(id)
        for (const e of visibleEdges) {
          if (id !== (upstream ? e.toServerId : e.fromServerId)) continue
          edges.add(e.key)
          queue.add(upstream ? e.fromServerId : e.toServerId)
        }
      }
    }
    return { edges, nodes }
  }, [hover, focus, selEdgeKey, selNodeId, activeUser, visibleEdges, layout])

  const statusPillStyle = (st: TopologyLinkStatus, isSel: boolean) => {
    const bg =
      st === 'down'
        ? 'var(--destructive-soft)'
        : st === 'degraded'
          ? 'var(--warning-soft)'
          : 'var(--card)'
    const bd = isSel
      ? 'var(--primary)'
      : st === 'down'
        ? 'var(--destructive-border)'
        : st === 'degraded'
          ? 'var(--warning-border)'
          : 'var(--border-strong)'
    const fg =
      st === 'down'
        ? 'var(--destructive)'
        : st === 'degraded'
          ? 'var(--warning)'
          : 'var(--foreground-secondary)'
    return { bg, bd, fg }
  }

  return (
    <Card className="overflow-hidden" data-testid="topology-graph-card">
      {/* Graph Card Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="m-0 text-[15px] font-semibold tracking-[-0.01em] text-foreground">
            转发拓扑
          </h2>
          <div className="flex flex-wrap items-center gap-2.5 text-[12px] text-muted-foreground">
            <span className="inline-flex items-center gap-1">
              <StatusDot variant="success" />
              正常
            </span>
            <span className="inline-flex items-center gap-1">
              <StatusDot variant="warning" />
              质量下降
            </span>
            <span className="inline-flex items-center gap-1">
              <StatusDot variant="destructive" />
              故障
            </span>
            <span className="inline-flex items-center gap-1">
              <StatusDot variant="muted" />
              未检测
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="inline-flex items-center gap-1.5 text-[12.5px] text-muted-foreground cursor-pointer select-none">
            <Switch
              checked={showSources}
              onChange={(v) => {
                setHoveredUserId(null)
                onToggleShowSources(v)
              }}
              ariaLabel="显示访客来源"
            />
            <span>显示访客来源</span>
          </label>

          <label className="inline-flex items-center gap-1.5 text-[12.5px] text-muted-foreground cursor-pointer select-none">
            <Switch
              checked={showDests}
              onChange={onToggleShowDests}
              ariaLabel="显示目的服务"
            />
            <span>显示目的服务</span>
          </label>

          <div className="inline-flex items-center gap-1">
            <Button
              variant="outline"
              size="xs"
              aria-label="缩小"
              onClick={() =>
                setCustomScale(Math.max(Math.min(MIN_READABLE_SCALE, effectiveScale), effectiveScale * 0.9))
              }
            >
              <Minus className="size-3.5" />
            </Button>
            <Button
              variant="outline"
              size="xs"
              aria-label="放大"
              onClick={() => setCustomScale(Math.min(1.6, effectiveScale * 1.15))}
            >
              <Plus className="size-3.5" />
            </Button>
            <Button variant="outline" size="xs" onClick={() => setCustomScale(null)}>
              适应
            </Button>
            {selected && (
              <Button variant="outline" size="xs" onClick={onTogglePanelCollapsed}>
                {panelCollapsed ? '展开详情' : '收起右侧'}
              </Button>
            )}
          </div>
        </div>
      </div>

      {/* Optional Path Trace Bar */}
      {tracePath && (
        <TopologyTraceBar
          path={tracePath}
          linkMap={linkMap}
          srvMap={srvMap}
          extMap={extMap}
          onClear={onClearTrace}
        />
      )}

      {/* Workspace: [Left Sources List] + [Center Graph Stage] + [Right Detail or Dest List] */}
      <div className="flex min-w-0 items-stretch">
        {showSources && (
          <TopologySourcesPanel
            data={sourcesData}
            isLoading={sourcesLoading}
            error={sourcesError}
            mode={sourceMode}
            onModeChange={(m) => {
              setHoveredUserId(null)
              onSourceModeChange(m)
            }}
            selected={selected}
            srvMap={srvMap}
            allMergedEdges={allMergedEdges}
            allLinks={allLinks}
            onSelectUser={(uid) => {
              setHoveredUserId(null)
              onSelect({ kind: 'user', userId: uid })
            }}
            onHoverUser={setHoveredUserId}
            onClearFilter={() => onSelect(null)}
            maxHeightPx={sidePanelMaxH}
          />
        )}

        <div className="flex min-w-0 flex-1 flex-col">
          <div className="relative min-w-0">
            <div
              ref={stageRef}
              data-testid="topology-graph-stage"
              data-allow-h-scroll="1"
              style={{ height: `${stageH}px` }}
              onScroll={updateScrollHint}
              onPointerDown={(ev) => {
                const target = ev.target as HTMLElement
                if (
                  target !== stageRef.current &&
                  !target.hasAttribute('data-stage-bg')
                ) {
                  return
                }
                const el = stageRef.current!
                panRef.current = {
                  x: ev.clientX,
                  y: ev.clientY,
                  sl: el.scrollLeft,
                  st: el.scrollTop,
                  moved: false,
                }
                el.setPointerCapture(ev.pointerId)
              }}
              onPointerMove={(ev) => {
                if (!panRef.current || !stageRef.current) return
                if (Math.hypot(ev.clientX - panRef.current.x, ev.clientY - panRef.current.y) > 3) {
                  panRef.current.moved = true
                }
                stageRef.current.scrollLeft = panRef.current.sl - (ev.clientX - panRef.current.x)
                stageRef.current.scrollTop = panRef.current.st - (ev.clientY - panRef.current.y)
                updateScrollHint()
              }}
              onPointerUp={() => {
                if (!panRef.current) return
                const moved = panRef.current.moved
                panRef.current = null
                if (!moved && selected) onSelect(null)
              }}
              className="relative overflow-auto bg-muted/40 select-none cursor-grab active:cursor-grabbing"
            >
              <div
                data-stage-bg="1"
                style={{
                  width: `${Math.max(stageWidth, scaledW + 24)}px`,
                  height: `${Math.max(stageH, scaledH + 16)}px`,
                }}
                className="relative min-h-full min-w-full overflow-clip"
              >
                <div
                  data-testid="topology-graph-world"
                  style={{
                    transform: `translate3d(${padX}px, ${padY}px, 0) scale(${effectiveScale})`,
                    transformOrigin: '0 0',
                  }}
                  className="absolute left-0 top-0"
                >
                  {/* SVG Edges (Lines Layer + Labels Layer strictly above lines) */}
                  <svg
                    width={layout.bounds.maxX}
                    height={layout.bounds.maxY}
                    className="pointer-events-none absolute left-0 top-0 overflow-visible"
                    aria-label="拓扑线路"
                  >
                    <defs>
                      {(['ok', 'degraded', 'down', 'unknown', 'disabled'] as const).map((st) => (
                        <marker
                          key={st}
                          id={`topo-arr-${st}`}
                          viewBox="0 0 10 10"
                          refX="8"
                          refY="5"
                          markerWidth="6"
                          markerHeight="6"
                          orient="auto-start-reverse"
                        >
                          <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill={linkStatusStrokeVar(st)} />
                        </marker>
                      ))}
                    </defs>

                    {/* Layer 1: Curves */}
                    <g>
                      {layout.edgeGeoms.map((eg) => {
                        const e = eg.edge
                        const { status: effStatus, isUserRelated } = resolveUserEdgeDisplay(
                          eg,
                          activeUser,
                          layout.gutter,
                          measureCanvasLabelPx,
                        )
                        const col = linkStatusStrokeVar(effStatus)
                        const isSel = highlighted?.edges.has(e.key) ?? false
                        const op = (highlighted && !isSel) || !isUserRelated ? 0.18 : 1
                        const dash =
                          effStatus === 'unknown'
                            ? '5 4'
                            : effStatus === 'disabled'
                              ? '2 3'
                              : undefined
                        const start = eg.curves[0][0]
                        const box = eg.labelBox
                        const d = `M${start.x},${start.y}` + eg.curves.map(([p, a, b, end]) => {
                          // Leave a real gap even when the pill is translucent. Only the last
                          // subpath ends with an arrow; the pill handles clicks in the gap.
                          if (p.y === box.y + box.h / 2 && p.y === end.y &&
                              Math.min(p.x, end.x) <= box.x && Math.max(p.x, end.x) >= box.x + box.w) {
                            const left = box.x, right = left + box.w
                            return ` H${p.x < end.x ? left : right} M${p.x < end.x ? right : left},${end.y} H${end.x}`
                          }
                          return ` C${a.x},${a.y} ${b.x},${b.y} ${end.x},${end.y}`
                        }).join('')

                        return (
                          <g key={`line-${e.key}`} opacity={op} data-edge-status={effStatus}>
                            <path
                              d={d}
                              fill="none"
                              {...interaction({ edge: e.key })}
                              data-testid={`edge-hit-${e.key}`}
                              stroke="transparent"
                              strokeWidth={12}
                              pointerEvents="stroke"
                              className="cursor-pointer"
                              onClick={(ev) => {
                                ev.stopPropagation()
                                onSelect({
                                  kind: 'edge',
                                  edgeKey: e.key,
                                  activeLinkId: e.primary.id,
                                })
                              }}
                            />
                            <path
                              d={d}
                              fill="none"
                              stroke={col}
                              strokeWidth={isSel ? 2.4 : effStatus === 'down' ? 2 : 1.5}
                              strokeDasharray={dash}
                              markerEnd={`url(#topo-arr-${effStatus})`}
                            />
                          </g>
                        )
                      })}
                    </g>

                    {/* Layer 2: Label Pills */}
                    <g>
                      {layout.edgeGeoms.map((eg) => {
                        const e = eg.edge
                        const {
                          status: effStatus,
                          labelBox: lb,
                          isUserRelated,
                        } = resolveUserEdgeDisplay(
                          eg,
                          activeUser,
                          layout.gutter,
                          measureCanvasLabelPx,
                        )
                        const isSel = highlighted?.edges.has(e.key) ?? false
                        const op = (highlighted && !isSel) || !isUserRelated ? 0.18 : 1
                        const { bg, bd, fg } = statusPillStyle(effStatus, isSel)
                        const hasFault = effStatus === 'down'
                        const textX = hasFault ? lb.x + 20 + (lb.w - 24) / 2 : lb.x + lb.w / 2

                        return (
                          <g
                            key={`lbl-${e.key}`}
                            {...interaction({ edge: e.key })}
                            role="button"
                            tabIndex={0}
                            aria-label={`${srvMap.get(e.fromServerId)?.name} 到 ${srvMap.get(e.toServerId)?.name}：${lb.fullText}`}
                            onKeyDown={(ev) => {
                              if (ev.key !== 'Enter' && ev.key !== ' ') return
                              ev.preventDefault()
                              onSelect({ kind: 'edge', edgeKey: e.key, activeLinkId: e.primary.id })
                            }}
                            opacity={op}
                            data-testid={`edge-label-${e.key}`}
                            data-eff-status={effStatus}
                            className="pointer-events-auto cursor-pointer"
                            onClick={(ev) => {
                              ev.stopPropagation()
                              onSelect({
                                kind: 'edge',
                                edgeKey: e.key,
                                activeLinkId: e.primary.id,
                              })
                            }}
                          >
                            <title>{lb.fullText}</title>
                            <rect
                              x={lb.x}
                              y={lb.y}
                              width={lb.w}
                              height={lb.h}
                              rx={4}
                              fill="var(--card)"
                            />
                            <rect
                              x={lb.x}
                              y={lb.y}
                              width={lb.w}
                              height={lb.h}
                              rx={4}
                              fill={bg}
                              stroke={bd}
                              strokeWidth={isSel ? 1.5 : 1}
                            />
                            {hasFault && (
                              <g transform={`translate(${lb.x + 10}, ${lb.y + lb.h / 2})`}>
                                <circle r={5} fill="var(--destructive)" />
                                <path
                                  d="M-2 -2 L2 2 M2 -2 L-2 2"
                                  stroke="#fff"
                                  strokeWidth={1.4}
                                  strokeLinecap="round"
                                />
                              </g>
                            )}
                            <text
                              x={textX}
                              y={lb.y + lb.h / 2 + 3.8}
                              textAnchor="middle"
                              fontSize={11}
                              fontFamily="var(--font-mono)"
                              fontWeight={effStatus === 'down' || effStatus === 'degraded' ? 600 : 500}
                              fill={fg}
                            >
                              {lb.text}
                            </text>
                          </g>
                        )
                      })}
                    </g>
                  </svg>

                  {/* Column Headers */}
                  {layout.columns.map((col) => (
                    <div
                      key={col.key}
                      style={{ left: `${col.x}px`, top: `${col.headerY}px`, width: `${col.w}px` }}
                      className="pointer-events-none absolute flex items-center justify-between whitespace-nowrap text-[12px] font-semibold text-muted-foreground"
                    >
                      <span>{col.title}</span>
                      <span className="tabular-mono text-muted-subtle">{col.servers.length}</span>
                    </div>
                  ))}

                  {/* Server Cards with Attached External Entry Strips */}
                  {[...layout.nodeRects.values()].map((r) => {
                    const s = r.server
                    const isSel = selNodeId === s.id
                    const ownWarn = s.online && s.alerts.length > 0
                    const errCnt = srvErrCounts.get(s.id) ?? 0
                    const warnCnt = srvWarnCounts.get(s.id) ?? 0
                    const dimByEdge = highlighted && !highlighted.nodes.has(s.id)
                    const dimByUser = activeUserSrvSet != null && !activeUserSrvSet.has(s.id)
                    const isUserEntryHere = activeUserEntrySrvId === s.id
                    const isAmbigRelayHere = activeUserAmbigRelayIds.has(s.id)
                    const extList = extByTargetSrv.get(s.id) ?? []
                    const extTargetList = extTargetLinksByServer.get(s.id) ?? []
                    const extTargetDown = extTargetList.filter((l) => l.status === 'down').length
                    const extTargetDeg = extTargetList.filter((l) => l.status === 'degraded').length
                    const extTargetSelected =
                      selected?.kind === 'link' &&
                      extTargetList.some((l) => l.id === selected.linkId)

                    return (
                      <div
                        key={s.id}
                        role="button"
                        tabIndex={0}
                        {...interaction({ node: s.id })}
                        data-testid={`server-card-${s.id}`}
                        style={{
                          left: `${r.x}px`,
                          top: `${r.y}px`,
                          width: `${r.w}px`,
                          height: `${r.h}px`,
                        }}
                        onClick={(ev) => {
                          ev.stopPropagation()
                          onSelect({ kind: 'server', serverId: s.id })
                        }}
                        onKeyDown={(ev) => {
                          if (ev.key === 'Enter' || ev.key === ' ') {
                            ev.preventDefault()
                            onSelect({ kind: 'server', serverId: s.id })
                          }
                        }}
                        className={cn(
                          'absolute flex flex-col justify-center gap-[2px] overflow-hidden rounded-[8px] border bg-card px-2 py-[4px] shadow-[var(--shadow-card)] cursor-pointer select-text',
                          !s.online
                            ? 'border-dashed border-border-strong opacity-70 shadow-[inset_3px_0_0_var(--muted-subtle)]'
                            : ownWarn
                              ? 'border-warning-border shadow-[inset_3px_0_0_var(--warning)]'
                              : 'border-border-strong hover:border-primary',
                          (isSel || highlighted?.nodes.has(s.id)) && 'border-primary ring-2 ring-primary-border',
                          (dimByEdge || dimByUser) && 'opacity-25',
                        )}
                      >
                        {extList.length > 0 && (
                          <div className="mb-0.5 flex flex-col gap-0.5">
                            {extList.slice(0, 2).map((x) => {
                              const isUserExt = activeUser != null && activeUserExtIds.has(x.id)
                              const dimUserExt = activeUser != null && !isUserExt
                              return (
                                <div
                                  key={x.id}
                                  role="button"
                                  tabIndex={0}
                                  data-testid={`ext-attach-${x.id}`}
                                  onClick={(ev) => {
                                    ev.stopPropagation()
                                    onSelect({ kind: 'ext', extEntryId: x.id })
                                  }}
                                  onKeyDown={(ev) => {
                                    if (ev.key === 'Enter' || ev.key === ' ') {
                                      ev.preventDefault()
                                      ev.stopPropagation()
                                      onSelect({ kind: 'ext', extEntryId: x.id })
                                    }
                                  }}
                                  title={`${x.name} ${x.host}:${x.port} → :${x.target_port}（外部服务器没有 Agent，无法检测）`}
                                  className={cn(
                                    'flex items-center justify-between gap-1 rounded-[5px] border border-dashed px-1.5 py-0.5 text-[10.5px] tracking-[-0.02em] transition-colors cursor-pointer',
                                    selExtId === x.id || isUserExt
                                      ? 'border-primary bg-primary-soft font-semibold text-primary-ink'
                                      : 'border-border-strong bg-muted/60 text-foreground-secondary hover:border-primary hover:bg-primary-soft',
                                    dimUserExt && 'opacity-30',
                                  )}
                                >
                                  <span className="tabular-mono min-w-0 truncate">
                                    外部 {x.host}:{x.port}→:{x.target_port}
                                  </span>
                                  <HelpCircle
                                    className="size-3 shrink-0 text-muted-subtle"
                                    aria-label="未检测"
                                  />
                                </div>
                              )
                            })}
                            {extList.length > 2 && (
                              <div className="rounded-[5px] border border-dashed border-border-strong bg-muted/60 px-1.5 py-0.5 text-center text-[11px] text-muted-foreground">
                                另外 {extList.length - 2} 个外部入口
                              </div>
                            )}
                          </div>
                        )}

                        <div className="flex min-w-0 items-center justify-between gap-1.5 leading-snug">
                          <div className="flex min-w-0 flex-1 items-center gap-1.5">
                            <StatusDot
                              variant={!s.online ? 'muted' : ownWarn ? 'warning' : 'success'}
                            />
                            <CountryFlagIcon code={s.country_code} />
                            <span className="truncate text-[12.5px] font-semibold text-foreground">
                              {s.name}
                            </span>
                          </div>
                          {s.agent_version && (
                            <span className="tabular-mono shrink-0 text-[11px] text-muted-subtle">
                              {s.agent_version}
                            </span>
                          )}
                        </div>

                        <div className="flex min-w-0 items-center justify-between gap-1.5 text-[11.5px] leading-snug text-muted-foreground">
                          <span className="tabular-mono inline-flex min-w-0 items-center gap-0.5">
                            <span
                              className="truncate"
                              title={s.address}
                              data-testid={`server-addr-${s.id}`}
                            >
                              {s.address}
                            </span>
                            <button
                              type="button"
                              aria-label={`复制 ${s.address}`}
                              title="复制地址"
                              onClick={(ev) => {
                                ev.stopPropagation()
                                void copyText(s.address).then((ok) => {
                                  if (ok) toast.success(`已复制 ${s.address}`)
                                })
                              }}
                              className="inline-flex shrink-0 cursor-pointer text-muted-subtle hover:text-primary-ink"
                            >
                              <Copy className="size-3" />
                            </button>
                          </span>
                          <span className="tabular-mono shrink-0">
                            {s.online
                              ? s.connections != null
                                ? `${s.connections.toLocaleString('en-US')} 连接`
                                : '—'
                              : '离线'}
                          </span>
                        </div>

                        <div className="flex min-w-0 items-center justify-between gap-1 text-[11px] leading-snug tracking-[-0.02em] text-muted-foreground">
                          <span className="tabular-mono truncate">
                            {s.online && (s.up_bps != null || s.down_bps != null)
                              ? `↑${fmtBpsShort(s.up_bps)} ↓${fmtBpsShort(s.down_bps)}`
                              : '—'}
                          </span>
                          <span className="tabular-mono shrink-0">
                            {s.online
                              ? `CPU${s.cpu_percent != null ? `${Math.round(s.cpu_percent)}%` : '—'} 内存${s.mem_percent != null ? `${Math.round(s.mem_percent)}%` : '—'}`
                              : '—'}
                          </span>
                        </div>

                        {(isUserEntryHere ||
                          isAmbigRelayHere ||
                          !s.online ||
                          s.alerts.length > 0 ||
                          (s.online && (errCnt > 0 || warnCnt > 0))) && (
                          <div className="mt-0.5 flex min-h-[18px] flex-nowrap items-center gap-1 overflow-hidden">
                            {isUserEntryHere && (
                              <Badge variant="teal" className="px-1.5 py-0 text-[10.5px]">
                                从这里进入
                              </Badge>
                            )}
                            {!isUserEntryHere && isAmbigRelayHere && (
                              <Badge variant="default" className="px-1.5 py-0 text-[10.5px]">
                                经此中转 · 入口不确定
                              </Badge>
                            )}
                            {!s.online && (
                              <Badge variant="destructive" className="px-1.5 py-0 text-[10.5px]">
                                离线
                              </Badge>
                            )}
                            {s.online &&
                              s.alerts.slice(0, 1).map((a) => (
                                <Badge key={a.code} variant="warning" className="px-1.5 py-0 text-[10.5px]">
                                  {a.text}
                                </Badge>
                              ))}
                            {s.online && errCnt > 0 && (
                              <span className="whitespace-nowrap text-[11.5px] font-medium text-destructive">
                                {errCnt} 条链路故障
                              </span>
                            )}
                            {s.online && errCnt === 0 && warnCnt > 0 && (
                              <span className="whitespace-nowrap text-[11.5px] font-medium text-warning">
                                {warnCnt} 条链路质量下降
                              </span>
                            )}
                          </div>
                        )}

                        {extTargetList.length > 0 && (
                          <button
                            type="button"
                            data-testid={`ext-target-strip-${s.id}`}
                            onClick={(ev) => {
                              ev.stopPropagation()
                              onSelect({ kind: 'link', linkId: extTargetList[0].id })
                            }}
                            className={cn(
                              'mt-0.5 flex items-center justify-between gap-1 rounded-[5px] border px-1.5 py-0.5 text-[11px] transition-colors cursor-pointer',
                              extTargetSelected
                                ? 'border-primary bg-primary-soft font-semibold text-primary-ink'
                                : extTargetDown > 0
                                  ? 'border-destructive-border bg-destructive-soft text-destructive'
                                  : extTargetDeg > 0
                                    ? 'border-warning-border bg-warning-soft text-warning'
                                    : 'border-border bg-muted text-foreground-secondary hover:border-primary',
                            )}
                          >
                            <span className="inline-flex min-w-0 items-center gap-1 truncate">
                              <ExternalLink className="size-3 shrink-0" />
                              <span className="truncate">
                                {extTargetList.length} 条转发到外部地址
                                {extTargetDown > 0 ? ` · ${extTargetDown} 故障` : ''}
                              </span>
                            </span>
                          </button>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            </div>

            {/* Right-edge horizontal scroll hint */}
            {hasMoreRight && (
              <div className="pointer-events-none absolute inset-y-0 right-0 flex w-10 items-center justify-end bg-gradient-to-r from-transparent to-card/90 pr-1.5">
                <button
                  type="button"
                  aria-label="向右滚动查看更多服务器"
                  title="向右滚动查看更多"
                  onClick={() => stageRef.current?.scrollBy({ left: 260, behavior: 'smooth' })}
                  className="pointer-events-auto inline-flex size-6 items-center justify-center rounded-full border border-border-strong bg-card text-foreground-secondary shadow-sm hover:border-primary hover:text-primary-ink cursor-pointer"
                >
                  <ChevronRight className="size-3.5" />
                </button>
              </div>
            )}
          </div>

          {/* Fold Banner (40+ servers / >22 edges) */}
          {hasFoldBanner && (
            <div className="flex items-center justify-between gap-2 border-t border-border bg-card px-3.5 py-1.5 text-[12px] text-muted-foreground">
              <span>
                {foldedNormalCount > 0 ? (
                  <>
                    为保持图面清晰，已折叠{' '}
                    <strong className="font-semibold text-foreground">{foldedNormalCount}</strong>{' '}
                    条正常链路（完整列表可在「链路表」查看）
                  </>
                ) : (
                  <>当前已展开全部 {allMergedEdges.length} 条链路</>
                )}
              </span>
              <Button variant="outline" size="xs" onClick={onToggleExpandAllEdges}>
                {foldedNormalCount > 0 ? '展开全部链路' : '折叠正常链路'}
              </Button>
            </div>
          )}

          {/* Standalone Servers Strip */}
          {standaloneServers.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 border-t border-border bg-muted px-3.5 py-1.5 text-[12px] text-muted-foreground">
              <span className="font-semibold text-foreground-secondary">
                独立服务器（无转发链路）：
              </span>
              {standaloneServers.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => onSelect({ kind: 'server', serverId: s.id })}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-[6px] border px-2 py-0.5 text-[12px] transition-colors cursor-pointer',
                    selNodeId === s.id
                      ? 'border-primary bg-primary-soft text-primary-ink'
                      : 'border-border bg-card text-foreground hover:border-primary-border',
                  )}
                >
                  <StatusDot variant={s.online ? 'success' : 'muted'} />
                  <CountryFlagIcon code={s.country_code} />
                  <span>{s.name}</span>
                  <span className="tabular-mono text-muted-foreground">
                    {fmtBpsShort(
                      s.up_bps != null || s.down_bps != null
                        ? (s.up_bps ?? 0) + (s.down_bps ?? 0)
                        : null,
                    )}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Right Slot: Detail Panel OR Destination Services List (never simultaneous) */}
        {showDetailPanel && selected && (
          <TopologyDetailPanel
            selected={selected}
            srvMap={srvMap}
            extMap={extMap}
            pathMap={pathMap}
            allLinks={allLinks}
            allMergedEdges={allMergedEdges}
            sourceUsers={sourceUsers}
            sourcesLoading={sourcesLoading}
            sourcesLoaded={Boolean(sourcesData)}
            sourcesPartialNodes={sourcesData?.partial_nodes ?? []}
            refetchIntervalMs={refetchIntervalMs}
            maxHeightPx={sidePanelMaxH}
            onClose={() => onSelect(null)}
            onPickEdgeRule={(edgeKey, linkId) =>
              onSelect({ kind: 'edge', edgeKey, activeLinkId: linkId })
            }
            onSelectLink={(link) => {
              if (link.kind === 'ext_entry' && link.from.ext_entry_id != null) {
                onSelect({ kind: 'ext', extEntryId: link.from.ext_entry_id })
              } else if (link.from.server_id != null && link.to.server_id != null) {
                onSelect({
                  kind: 'edge',
                  edgeKey: `${link.from.server_id}->${link.to.server_id}`,
                  activeLinkId: link.id,
                })
              } else {
                onSelect({ kind: 'link', linkId: link.id })
              }
            }}
            onSelectServer={(serverId) => onSelect({ kind: 'server', serverId })}
          />
        )}
        {showDestPanel && (
          <TopologyDestsPanel
            data={destsData}
            isLoading={destsLoading}
            error={destsError}
            onClose={() => onToggleShowDests(false)}
            maxHeightPx={sidePanelMaxH}
          />
        )}
      </div>
    </Card>
  )
}
