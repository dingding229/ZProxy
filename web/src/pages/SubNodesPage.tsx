import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { toast } from 'sonner'
import {
  ArrowDown,
  ArrowDownToLine,
  ArrowUp,
  ArrowUpToLine,
  Eye,
  EyeOff,
  GripVertical,
  Info,
  ListTree,
  Pencil,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  X,
} from 'lucide-react'
import {
  useBatchSubNodesVisible,
  useReorderSubNodes,
  useSubNodes,
  useUpdateSubNode,
  type SubNode,
  type SubNodeKind,
} from '@/api/subNodes'
import { useNodes } from '@/api/nodes'
import { usePlans } from '@/api/plans'
import { ApiError } from '@/api/http'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import {
  buildSubNodeReorderPayload,
  buildVisibleRankMap,
  canDropSubNode,
  dropSubNodeInSegment,
  groupSubNodesByServer,
  moveSubNodeInSegment,
  moveSubNodeInServerGroup,
  partitionSubNodes,
} from '@/lib/subNodeOrder'
import { RegenerateSubNodeNamesDialog } from '@/pages/subNodes/RegenerateSubNodeNamesDialog'

type SubNodesViewMode = 'global' | 'grouped'

const VIEW_MODE_STORAGE_KEY = 'zproxy.sub_nodes.view_mode'

function readStoredViewMode(): SubNodesViewMode {
  try {
    const raw = window.localStorage.getItem(VIEW_MODE_STORAGE_KEY)
    if (raw === 'grouped' || raw === 'global') return raw
  } catch {
    // ignore storage access errors
  }
  return 'global'
}

function formatSubNodeEndpoint(sn: SubNode): string {
  if (sn.kind === 'external') {
    const rawHost = sn.ext_entry_host || '-'
    const host = rawHost.includes(':') && !rawHost.startsWith('[') ? `[${rawHost}]` : rawHost
    const port =
      sn.ext_entry_port_end && sn.ext_entry_port_end > sn.ext_entry_port
        ? `${sn.ext_entry_port}-${sn.ext_entry_port_end}`
        : sn.ext_entry_port > 0
          ? String(sn.ext_entry_port)
          : '-'
    return `${host}:${port}`
  }
  if (sn.kind === 'relay') {
    const host = sn.relay_node_address || '-'
    const port =
      sn.forward_port_end && sn.forward_port_end > sn.forward_port
        ? `${sn.forward_port}-${sn.forward_port_end}`
        : sn.forward_port > 0
          ? String(sn.forward_port)
          : '-'
    return `${host}:${port}`
  }
  const host = sn.node_address || '-'
  const port =
    sn.inbound_port_end && sn.inbound_port_end > sn.inbound_port
      ? `${sn.inbound_port}-${sn.inbound_port_end}`
      : sn.inbound_port > 0
        ? String(sn.inbound_port)
        : '端口范围'
  return `${host}:${port}`
}

export function SubNodesPage() {
  const subNodesQ = useSubNodes()
  const nodesQ = useNodes()
  const plansQ = usePlans()
  const updateMut = useUpdateSubNode()
  const reorderMut = useReorderSubNodes()
  const batchVisibleMut = useBatchSubNodesVisible()

  const [viewMode, setViewMode] = useState<SubNodesViewMode>(readStoredViewMode)
  const [nodeFilter, setNodeFilter] = useState('')
  const [kindFilter, setKindFilter] = useState<'' | SubNodeKind>('')
  const [visibleFilter, setVisibleFilter] = useState<'' | 'visible' | 'hidden'>('')
  const [keyword, setKeyword] = useState('')
  const [dragId, setDragId] = useState<number | null>(null)
  const [dragOverId, setDragOverId] = useState<number | null>(null)
  const [editingId, setEditingId] = useState<number | null>(null)
  const [editingValue, setEditingValue] = useState('')
  const [savingNameId, setSavingNameId] = useState<number | null>(null)
  const [regenOpen, setRegenOpen] = useState(false)
  const navigate = useNavigate()
  const cancelEditRef = useRef(false)

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    if (params.get('regen') === '1') {
      setRegenOpen(true)
      void navigate({ to: '/sub-nodes', replace: true })
    }
  }, [navigate])

  const handleViewModeChange = (mode: SubNodesViewMode) => {
    setViewMode(mode)
    try {
      window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, mode)
    } catch {
      // ignore storage access errors
    }
  }

  const planNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const p of plansQ.data ?? []) m.set(p.id, p.name)
    return m
  }, [plansQ.data])

  const allSubNodes = useMemo(() => subNodesQ.data ?? [], [subNodesQ.data])

  const visibleRankById = useMemo(() => buildVisibleRankMap(allSubNodes), [allSubNodes])

  const filteredSubNodes = useMemo(() => {
    const kw = keyword.trim().toLowerCase()
    const nid = nodeFilter ? Number(nodeFilter) : 0
    return allSubNodes.filter((sn) => {
      if (nid > 0 && sn.node_id !== nid && sn.relay_node_id !== nid) return false
      if (kindFilter && sn.kind !== kindFilter) return false
      if (visibleFilter === 'visible' && !sn.visible) return false
      if (visibleFilter === 'hidden' && sn.visible) return false
      if (kw) {
        const hay = [
          sn.name,
          sn.default_name,
          sn.display_name,
          sn.node_name,
          sn.inbound_name,
          sn.inbound_tag,
          sn.protocol,
          sn.relay_node_name,
          sn.forward_name,
          formatSubNodeEndpoint(sn),
        ]
          .join(' ')
          .toLowerCase()
        if (!hay.includes(kw)) return false
      }
      return true
    })
  }, [allSubNodes, nodeFilter, kindFilter, visibleFilter, keyword])

  // 全局顺序按「显示段在上、隐藏段在下」分段，段内按 sort 排序
  const filteredPartition = useMemo(
    () => partitionSubNodes(filteredSubNodes),
    [filteredSubNodes],
  )

  // 按组内最靠前节点的全局分段位置排列各服务器分组，每组内同样显示在上、隐藏在下
  const grouped = useMemo(() => groupSubNodesByServer(filteredSubNodes), [filteredSubNodes])

  const stats = useMemo(() => {
    let direct = 0
    let relay = 0
    let external = 0
    let hidden = 0
    for (const sn of allSubNodes) {
      if (sn.kind === 'direct') direct++
      else if (sn.kind === 'relay') relay++
      else external++
      if (!sn.visible) hidden++
    }
    return { total: allSubNodes.length, direct, relay, external, hidden }
  }, [allSubNodes])

  const handleToggleVisible = async (sn: SubNode, visible: boolean) => {
    try {
      await updateMut.mutateAsync({ id: sn.id, visible })
      if (visible) {
        toast.success('已设为在订阅中显示')
      } else if (sn.plan_ids.length > 0) {
        toast.warning(
          `已有 ${sn.plan_ids.length} 个套餐包含此节点，隐藏后这些套餐的用户将不再获得该节点`,
        )
      } else {
        toast.success('已隐藏（所有用户订阅均不再输出此节点）')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '更新显示状态失败')
    }
  }

  const startEditName = (sn: SubNode) => {
    cancelEditRef.current = false
    setEditingId(sn.id)
    setEditingValue(sn.name)
  }

  const cancelEditName = () => {
    cancelEditRef.current = true
    setEditingId(null)
    setEditingValue('')
  }

  const commitEditName = async (sn: SubNode) => {
    if (cancelEditRef.current) {
      cancelEditRef.current = false
      return
    }
    if (savingNameId === sn.id || editingId !== sn.id) return
    const trimmed = editingValue.trim()
    if (trimmed === sn.name) {
      setEditingId(null)
      return
    }
    setSavingNameId(sn.id)
    try {
      await updateMut.mutateAsync({ id: sn.id, name: trimmed })
      setEditingId(null)
      toast.success(trimmed ? '订阅节点名称已更新' : '已恢复默认名称')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存名称失败')
    } finally {
      setSavingNameId(null)
    }
  }

  const handleResetName = async (sn: SubNode) => {
    if (savingNameId === sn.id) return
    setSavingNameId(sn.id)
    try {
      await updateMut.mutateAsync({ id: sn.id, name: '' })
      if (editingId === sn.id) {
        setEditingId(null)
        setEditingValue('')
      }
      toast.success('已恢复默认名称')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '恢复默认名称失败')
    } finally {
      setSavingNameId(null)
    }
  }

  const handleBatchGroupVisible = async (items: SubNode[], visible: boolean) => {
    const ids = items.map((x) => x.id)
    if (ids.length === 0) return
    try {
      await batchVisibleMut.mutateAsync({ ids, visible })
      if (visible) {
        toast.success(`已显示 ${ids.length} 个订阅节点`)
      } else {
        const affectedPlans = new Set<number>()
        for (const item of items) {
          if (item.visible) {
            for (const pid of item.plan_ids) affectedPlans.add(pid)
          }
        }
        if (affectedPlans.size > 0) {
          toast.warning(
            `已隐藏 ${ids.length} 个订阅节点（已有 ${affectedPlans.size} 个套餐包含其中节点，隐藏后这些套餐的用户将不再获得这些节点）`,
          )
        } else {
          toast.success(`已隐藏 ${ids.length} 个订阅节点`)
        }
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '批量更新失败')
    }
  }

  const persistOrder = async (ordered: SubNode[]) => {
    const payload = buildSubNodeReorderPayload(ordered)
    try {
      await reorderMut.mutateAsync(payload)
      toast.success('订阅节点排序已保存')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存排序失败')
    }
  }

  const handleMoveGlobal = (id: number, targetSegmentIdx: number) => {
    const next = moveSubNodeInSegment(allSubNodes, id, targetSegmentIdx)
    if (!next) return
    void persistOrder(next)
  }

  // 分组视图内同段上移/下移：在界面实际顺序中与同服务器同段相邻节点交换位置
  const handleMoveInGroup = (groupSegmentItems: SubNode[], segmentIdx: number, delta: -1 | 1) => {
    const next = moveSubNodeInServerGroup(allSubNodes, groupSegmentItems, segmentIdx, delta)
    if (!next) return
    void persistOrder(next)
  }

  const handleDropOn = (targetId: number) => {
    if (hasFilter || dragId === null || dragId === targetId) {
      setDragId(null)
      setDragOverId(null)
      return
    }
    const next = dropSubNodeInSegment(allSubNodes, dragId, targetId)
    setDragId(null)
    setDragOverId(null)
    if (!next) return
    void persistOrder(next)
  }

  const hasFilter = Boolean(nodeFilter || kindFilter || visibleFilter || keyword.trim())

  const renderHiddenDivider = (count: number) => (
    <div
      data-subnode-hidden-divider=""
      className="flex items-center gap-2 bg-muted/50 px-3 py-1.5 text-[11.5px] font-medium text-muted-foreground"
    >
      <EyeOff className="size-3.5 shrink-0 opacity-75" />
      <span>已隐藏（{count}）</span>
    </div>
  )

  const renderSubNodeRow = (
    sn: SubNode,
    opts: {
      showServerBadge: boolean
      showTopBottom: boolean
      canMoveUp: boolean
      canMoveDown: boolean
      onMoveUp: () => void
      onMoveDown: () => void
      onMoveTop?: () => void
      onMoveBottom?: () => void
    },
  ) => {
    const visibleRank = visibleRankById.get(sn.id)
    const isDragging = dragId === sn.id
    const isOver = dragOverId === sn.id && canDropSubNode(allSubNodes, dragId, sn.id)
    const isEditing = editingId === sn.id
    const isSavingName = savingNameId === sn.id
    const fallbackName =
      sn.default_name || sn.inbound_name || sn.inbound_tag || `#${sn.inbound_id}`
    const displayName = sn.display_name || sn.name || fallbackName
    const nameTitle =
      sn.name && sn.name !== displayName
        ? `原始模板：${sn.name}（点击修改）`
        : '点击修改订阅节点名称'

    return (
      <div
        key={sn.id}
        data-subnode-row=""
        data-subnode-id={sn.id}
        data-subnode-visible={sn.visible ? 'true' : 'false'}
        data-subnode-server={sn.node_name || `服务器 #${sn.node_id}`}
        draggable={!hasFilter && !reorderMut.isPending && !isEditing}
        onDragStart={() => {
          if (hasFilter) return
          setDragId(sn.id)
        }}
        onDragOver={(e) => {
          if (hasFilter || !canDropSubNode(allSubNodes, dragId, sn.id)) {
            if (dragOverId === sn.id) setDragOverId(null)
            return
          }
          e.preventDefault()
          setDragOverId(sn.id)
        }}
        onDragLeave={() => {
          if (dragOverId === sn.id) setDragOverId(null)
        }}
        onDrop={(e) => {
          if (hasFilter || !canDropSubNode(allSubNodes, dragId, sn.id)) {
            setDragId(null)
            setDragOverId(null)
            return
          }
          e.preventDefault()
          handleDropOn(sn.id)
        }}
        onDragEnd={() => {
          setDragId(null)
          setDragOverId(null)
        }}
        className={[
          'flex flex-wrap items-center gap-x-2 gap-y-2 px-3 py-2.5 text-[12.5px] transition-colors md:grid md:items-center md:gap-x-2.5',
          opts.showServerBadge
            ? 'md:grid-cols-[20px_30px_136px_50px_116px_minmax(0,1fr)_auto]'
            : 'md:grid-cols-[20px_50px_116px_minmax(0,1fr)_auto]',
          !sn.visible ? 'bg-muted/40 opacity-75' : 'bg-card',
          isDragging ? 'opacity-40' : '',
          isOver ? 'ring-2 ring-primary/50' : '',
        ]
          .filter(Boolean)
          .join(' ')}
      >
        <span
          className={
            hasFilter
              ? 'shrink-0 cursor-not-allowed text-muted-foreground/40'
              : 'shrink-0 cursor-grab text-muted-foreground hover:text-foreground'
          }
          title={hasFilter ? '清除筛选后可拖拽排序' : '拖拽调整顺序'}
        >
          <GripVertical className="size-4" />
        </span>

        {opts.showServerBadge && (
          <span
            data-subnode-rank=""
            className="tabular-mono shrink-0 text-left text-[11px] font-medium text-muted-foreground md:text-right"
          >
            {sn.visible && visibleRank !== undefined ? `#${visibleRank}` : '—'}
          </span>
        )}

        {opts.showServerBadge && (
          <div className="min-w-0 max-w-[150px] md:max-w-none">
            <Badge
              className="inline-flex max-w-full items-center gap-1 text-[11px]"
              title={sn.node_name || `服务器 #${sn.node_id}`}
            >
              <Server className="size-3 shrink-0" />
              <span className="truncate">{sn.node_name || `服务器 #${sn.node_id}`}</span>
            </Badge>
          </div>
        )}

        <div className="shrink-0">
          <Badge
            variant={sn.kind === 'direct' ? 'teal' : sn.kind === 'external' ? 'warning' : 'default'}
            className="text-[11px]"
          >
            {sn.kind === 'direct' ? '直连' : sn.kind === 'external' ? '外部' : '中转'}
          </Badge>
        </div>

        <div className="min-w-0 shrink-0">
          <ProtocolBadge protocol={sn.protocol} />
        </div>

        <div className="min-w-0 basis-full md:basis-auto">
          <div className="flex flex-wrap items-center gap-1.5">
            {isEditing ? (
              <div className="flex w-full max-w-[360px] items-center gap-1 sm:w-auto sm:min-w-[240px]">
                <Input
                  autoFocus
                  value={editingValue}
                  maxLength={64}
                  disabled={isSavingName}
                  placeholder={fallbackName}
                  aria-label={`编辑订阅节点 ${sn.id} 名称`}
                  className="h-7 text-[12.5px]"
                  onChange={(e) => setEditingValue(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault()
                      void commitEditName(sn)
                    } else if (e.key === 'Escape') {
                      e.preventDefault()
                      cancelEditName()
                    }
                  }}
                  onBlur={() => void commitEditName(sn)}
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  disabled={isSavingName}
                  title="取消编辑 (Esc)"
                  aria-label="取消编辑"
                  onMouseDown={(e) => {
                    e.preventDefault()
                    cancelEditName()
                  }}
                >
                  <X className="size-3.5" />
                </Button>
              </div>
            ) : (
              <button
                type="button"
                data-subnode-name-btn=""
                onClick={() => startEditName(sn)}
                title={nameTitle}
                className="group -ml-1 inline-flex max-w-full cursor-pointer items-center gap-1.5 rounded-[5px] px-1 py-0.5 text-left transition-colors hover:bg-muted/70"
              >
                <span className="truncate font-medium text-foreground">{displayName}</span>
                <Pencil className="size-3 shrink-0 text-muted-foreground opacity-70 transition-opacity group-hover:text-foreground group-hover:opacity-100" />
              </button>
            )}
            {sn.name && !isEditing && (
              <>
                <Badge variant="teal" className="text-[10px]">
                  已自定义
                </Badge>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  disabled={isSavingName}
                  onClick={() => void handleResetName(sn)}
                  className="h-5 px-1.5 text-[11px] text-muted-foreground hover:text-foreground"
                  title={`恢复默认名称：${fallbackName}`}
                >
                  <RotateCcw className="size-3" />
                  恢复默认
                </Button>
              </>
            )}
            {sn.kind === 'relay' && (
              <span className="text-[11.5px] text-muted-foreground">
                经 {sn.relay_node_name || `服务器 #${sn.relay_node_id}`}
                {sn.forward_name ? ` (${sn.forward_name})` : ''}
              </span>
            )}
            {sn.kind === 'external' && (
              <>
                <span className="text-[11.5px] text-muted-foreground">
                  外部 {sn.ext_entry_name || `#${sn.ext_entry_id ?? ''}`}
                  {sn.ext_entry_target_forward_id
                    ? ` → ${sn.relay_node_name || `服务器 #${sn.relay_node_id}`} 中转 → ${sn.node_name || `服务器 #${sn.node_id}`}`
                    : ` → ${sn.node_name || `服务器 #${sn.node_id}`}`}
                </span>
                {sn.ext_entry_user_id && (
                  <Badge variant="default" className="text-[10px]">
                    仅 {sn.ext_entry_user_name || `用户 #${sn.ext_entry_user_id}`}
                  </Badge>
                )}
              </>
            )}
            {(!sn.inbound_enabled ||
              !sn.node_enabled ||
              (sn.kind === 'relay' && (!sn.forward_enabled || !sn.relay_node_enabled)) ||
              (sn.kind === 'external' &&
                (!sn.ext_entry_enabled ||
                  (Boolean(sn.ext_entry_target_forward_id) &&
                    (!sn.forward_enabled || !sn.relay_node_enabled))))) && (
              <Badge variant="warning" className="text-[10px]">
                已停用
              </Badge>
            )}
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11.5px] text-muted-foreground">
            <span className="tabular-mono">{formatSubNodeEndpoint(sn)}</span>
            <span className="tabular-mono">排序 {sn.sort}</span>
            {sn.plan_ids.length > 0 ? (
              <span className="flex flex-wrap items-center gap-1">
                {sn.plan_ids.slice(0, 4).map((pid) => (
                  <Badge key={pid} className="text-[10px]">
                    {planNameMap.get(pid) ?? `套餐 #${pid}`}
                  </Badge>
                ))}
                {sn.plan_ids.length > 4 && (
                  <Badge className="text-[10px]">+{sn.plan_ids.length - 4}</Badge>
                )}
              </span>
            ) : (
              <span className="text-[11px] text-muted-foreground/80">未分配套餐</span>
            )}
          </div>
        </div>

        <div className="ml-auto flex shrink-0 items-center gap-2 md:ml-0 md:justify-self-end">
          <div className="flex items-center gap-0.5">
            {opts.showTopBottom && opts.onMoveTop && (
              <Button
                variant="ghost"
                size="xs"
                disabled={hasFilter || !opts.canMoveUp || reorderMut.isPending}
                onClick={opts.onMoveTop}
                title="移到顶部"
                aria-label="移到顶部"
              >
                <ArrowUpToLine className="size-3.5" />
              </Button>
            )}
            <Button
              variant="ghost"
              size="xs"
              disabled={hasFilter || !opts.canMoveUp || reorderMut.isPending}
              onClick={opts.onMoveUp}
              title="上移"
              aria-label="上移"
            >
              <ArrowUp className="size-3.5" />
            </Button>
            <Button
              variant="ghost"
              size="xs"
              disabled={hasFilter || !opts.canMoveDown || reorderMut.isPending}
              onClick={opts.onMoveDown}
              title="下移"
              aria-label="下移"
            >
              <ArrowDown className="size-3.5" />
            </Button>
            {opts.showTopBottom && opts.onMoveBottom && (
              <Button
                variant="ghost"
                size="xs"
                disabled={hasFilter || !opts.canMoveDown || reorderMut.isPending}
                onClick={opts.onMoveBottom}
                title="移到底部"
                aria-label="移到底部"
              >
                <ArrowDownToLine className="size-3.5" />
              </Button>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            <Switch
              checked={sn.visible}
              disabled={updateMut.isPending}
              onChange={(v) => void handleToggleVisible(sn, v)}
              ariaLabel={`切换订阅节点 ${sn.id} 显示状态`}
            />
            <span className="w-[28px] text-[11.5px] text-muted-foreground">
              {sn.visible ? '显示' : '隐藏'}
            </span>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">订阅节点</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            每个入站的直连入口与每条中转转发各为一个订阅节点；支持点击名称自定义（可使用与命名模板相同的占位符，如{' '}
            <code className="rounded bg-muted px-1 py-0.5 text-[11.5px]">{'{flag}'}</code>、
            <code className="rounded bg-muted px-1 py-0.5 text-[11.5px]">{'{entry}'}</code>、
            <code className="rounded bg-muted px-1 py-0.5 text-[11.5px]">{'{landing}'}</code>、
            <code className="rounded bg-muted px-1 py-0.5 text-[11.5px]">{'{protocol}'}</code>
            ）、跨服务器全局排序、全局隐藏与按套餐分配。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted-foreground">
          <Badge className="tabular-mono">总计 {stats.total}</Badge>
          <Badge variant="teal" className="tabular-mono">
            直连 {stats.direct}
          </Badge>
          <Badge className="tabular-mono">中转 {stats.relay}</Badge>
          {stats.hidden > 0 && (
            <Badge variant="warning" className="tabular-mono">
              已隐藏 {stats.hidden}
            </Badge>
          )}
        </div>
      </div>

      <Card>
        <CardContent className="flex flex-col gap-2.5 py-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <SegmentedControl
              value={viewMode}
              onChange={handleViewModeChange}
              items={[
                { value: 'global', label: '全局顺序' },
                { value: 'grouped', label: '按服务器分组' },
              ]}
            />
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
                placeholder="搜索服务器、入站、中转服务器、协议或地址…"
                className="pl-8"
              />
            </div>
            <Select
              value={nodeFilter}
              onChange={(v) => setNodeFilter(v)}
              options={[
                { value: '', label: '全部服务器' },
                ...(nodesQ.data ?? []).map((n) => ({ value: String(n.id), label: n.name })),
              ]}
              className="w-[160px]"
              ariaLabel="按服务器筛选"
            />
            <Select
              value={kindFilter}
              onChange={(v) => setKindFilter(v as '' | SubNodeKind)}
              options={[
                { value: '', label: '全部类型' },
                { value: 'direct', label: '直连' },
                { value: 'relay', label: '中转' },
                { value: 'external', label: '外部' },
              ]}
              className="w-[120px]"
              ariaLabel="按类型筛选"
            />
            <Select
              value={visibleFilter}
              onChange={(v) => setVisibleFilter(v as '' | 'visible' | 'hidden')}
              options={[
                { value: '', label: '全部状态' },
                { value: 'visible', label: '仅显示' },
                { value: 'hidden', label: '仅隐藏' },
              ]}
              className="w-[120px]"
              ariaLabel="按显示状态筛选"
            />
            {hasFilter && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setNodeFilter('')
                  setKindFilter('')
                  setVisibleFilter('')
                  setKeyword('')
                }}
              >
                清空筛选
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              className="ml-auto"
              onClick={() => setRegenOpen(true)}
            >
              <RefreshCw className="size-3.5" />
              重新生成名称
            </Button>
          </div>
          {hasFilter && (
            <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
              <Info className="size-3.5 shrink-0" />
              <span>清除筛选后可拖拽排序</span>
            </div>
          )}
        </CardContent>
      </Card>

      {subNodesQ.isLoading ? (
        <div className="flex flex-col gap-3">
          <Skeleton className="h-[140px]" />
          <Skeleton className="h-[140px]" />
          <SlowLoadHint loading={subNodesQ.isLoading} onRetry={() => void subNodesQ.refetch()} />
        </div>
      ) : subNodesQ.isError ? (
        <ErrorState
          message={subNodesQ.error instanceof ApiError ? subNodesQ.error.message : '加载订阅节点失败'}
          onRetry={() => void subNodesQ.refetch()}
        />
      ) : filteredSubNodes.length === 0 ? (
        <Card>
          <CardContent className="py-10">
            <EmptyState
              icon={<ListTree />}
              title={hasFilter ? '没有匹配的订阅节点' : '还没有任何订阅节点'}
              description={
                hasFilter
                  ? '请调整筛选条件后重试。'
                  : '创建入站或中转转发后，系统会自动生成对应的订阅节点。'
              }
            />
          </CardContent>
        </Card>
      ) : viewMode === 'global' ? (
        <Card>
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ListTree className="size-4 text-muted-foreground" />
                <CardTitle className="text-[14px]">全局订阅顺序</CardTitle>
                <Badge className="tabular-mono text-[11px]">
                  {filteredSubNodes.length} 个订阅节点
                </Badge>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  variant="outline"
                  size="xs"
                  disabled={batchVisibleMut.isPending}
                  onClick={() => void handleBatchGroupVisible(filteredSubNodes, true)}
                >
                  <Eye className="size-3" />
                  全部显示
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={batchVisibleMut.isPending}
                  onClick={() => void handleBatchGroupVisible(filteredSubNodes, false)}
                >
                  <EyeOff className="size-3" />
                  全部隐藏
                </Button>
              </div>
            </div>
            <CardDescription>
              支持跨服务器拖拽或点击置顶/上下移/置底调整全局顺序；套餐列表、用户门户与订阅输出均严格按此顺序展示。
            </CardDescription>
          </CardHeader>
          <CardContent className="pt-1">
            <div className="flex flex-col divide-y divide-border overflow-hidden rounded-[8px] border border-border">
              {filteredPartition.visible.map((sn, segIdx) =>
                renderSubNodeRow(sn, {
                  showServerBadge: true,
                  showTopBottom: true,
                  canMoveUp: segIdx > 0,
                  canMoveDown: segIdx < filteredPartition.visible.length - 1,
                  onMoveUp: () => handleMoveGlobal(sn.id, segIdx - 1),
                  onMoveDown: () => handleMoveGlobal(sn.id, segIdx + 1),
                  onMoveTop: () => handleMoveGlobal(sn.id, 0),
                  onMoveBottom: () =>
                    handleMoveGlobal(sn.id, filteredPartition.visible.length - 1),
                }),
              )}
              {filteredPartition.hidden.length > 0 && (
                <>
                  {renderHiddenDivider(filteredPartition.hidden.length)}
                  {filteredPartition.hidden.map((sn, segIdx) =>
                    renderSubNodeRow(sn, {
                      showServerBadge: true,
                      showTopBottom: true,
                      canMoveUp: segIdx > 0,
                      canMoveDown: segIdx < filteredPartition.hidden.length - 1,
                      onMoveUp: () => handleMoveGlobal(sn.id, segIdx - 1),
                      onMoveDown: () => handleMoveGlobal(sn.id, segIdx + 1),
                      onMoveTop: () => handleMoveGlobal(sn.id, 0),
                      onMoveBottom: () =>
                        handleMoveGlobal(sn.id, filteredPartition.hidden.length - 1),
                    }),
                  )}
                </>
              )}
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="flex flex-col gap-4">
          {grouped.map((g) => (
            <Card key={g.nodeId}>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Server className="size-4 text-muted-foreground" />
                    <CardTitle className="text-[14px]">{g.nodeName}</CardTitle>
                    <Badge className="tabular-mono text-[11px]">{g.items.length} 个订阅节点</Badge>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={batchVisibleMut.isPending}
                      onClick={() => void handleBatchGroupVisible(g.items, true)}
                    >
                      <Eye className="size-3" />
                      全部显示
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={batchVisibleMut.isPending}
                      onClick={() => void handleBatchGroupVisible(g.items, false)}
                    >
                      <EyeOff className="size-3" />
                      全部隐藏
                    </Button>
                  </div>
                </div>
                <CardDescription>
                  分组按组内最靠前节点的全局位置排列；组内上下移会在全局顺序中与同组相邻节点交换位置，跨服务器排序请切换至「全局顺序」。
                </CardDescription>
              </CardHeader>
              <CardContent className="pt-1">
                <div className="flex flex-col divide-y divide-border overflow-hidden rounded-[8px] border border-border">
                  {g.visible.map((sn, segIdx) =>
                    renderSubNodeRow(sn, {
                      showServerBadge: false,
                      showTopBottom: false,
                      canMoveUp: segIdx > 0,
                      canMoveDown: segIdx < g.visible.length - 1,
                      onMoveUp: () => handleMoveInGroup(g.visible, segIdx, -1),
                      onMoveDown: () => handleMoveInGroup(g.visible, segIdx, 1),
                    }),
                  )}
                  {g.hidden.length > 0 && (
                    <>
                      {renderHiddenDivider(g.hidden.length)}
                      {g.hidden.map((sn, segIdx) =>
                        renderSubNodeRow(sn, {
                          showServerBadge: false,
                          showTopBottom: false,
                          canMoveUp: segIdx > 0,
                          canMoveDown: segIdx < g.hidden.length - 1,
                          onMoveUp: () => handleMoveInGroup(g.hidden, segIdx, -1),
                          onMoveDown: () => handleMoveInGroup(g.hidden, segIdx, 1),
                        }),
                      )}
                    </>
                  )}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <RegenerateSubNodeNamesDialog open={regenOpen} onOpenChange={setRegenOpen} />
    </div>
  )
}
