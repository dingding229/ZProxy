import { useMemo, useRef, useState } from 'react'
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
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'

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
  const cancelEditRef = useRef(false)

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

  const globalIndexById = useMemo(() => {
    const m = new Map<number, number>()
    allSubNodes.forEach((sn, idx) => m.set(sn.id, idx))
    return m
  }, [allSubNodes])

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

  // 按组内最靠前节点的全局位置排列各服务器分组，组内保持全局顺序
  const grouped = useMemo(() => {
    const map = new Map<number, { nodeId: number; nodeName: string; items: SubNode[] }>()
    for (const sn of filteredSubNodes) {
      const g = map.get(sn.node_id) ?? {
        nodeId: sn.node_id,
        nodeName: sn.node_name || `节点 #${sn.node_id}`,
        items: [],
      }
      g.items.push(sn)
      map.set(sn.node_id, g)
    }
    return Array.from(map.values())
  }, [filteredSubNodes])

  const stats = useMemo(() => {
    let direct = 0
    let relay = 0
    let hidden = 0
    for (const sn of allSubNodes) {
      if (sn.kind === 'direct') direct++
      else relay++
      if (!sn.visible) hidden++
    }
    return { total: allSubNodes.length, direct, relay, hidden }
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
    const payload = ordered.map((item, idx) => ({ id: item.id, sort: (idx + 1) * 10 }))
    try {
      await reorderMut.mutateAsync(payload)
      toast.success('订阅节点排序已保存')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存排序失败')
    }
  }

  const handleMoveGlobal = (id: number, targetIdx: number) => {
    const idx = allSubNodes.findIndex((x) => x.id === id)
    if (idx < 0 || targetIdx < 0 || targetIdx >= allSubNodes.length || idx === targetIdx) return
    const next = [...allSubNodes]
    const [moved] = next.splice(idx, 1)
    next.splice(targetIdx, 0, moved)
    void persistOrder(next)
  }

  // 分组视图内上移/下移：在全局顺序中与同组上一个/下一个节点交换位置
  const handleMoveInGroup = (groupItems: SubNode[], groupIdx: number, delta: -1 | 1) => {
    const targetGroupIdx = groupIdx + delta
    if (targetGroupIdx < 0 || targetGroupIdx >= groupItems.length) return
    const aIdx = allSubNodes.findIndex((x) => x.id === groupItems[groupIdx].id)
    const bIdx = allSubNodes.findIndex((x) => x.id === groupItems[targetGroupIdx].id)
    if (aIdx < 0 || bIdx < 0 || aIdx === bIdx) return
    const next = [...allSubNodes]
    const tmp = next[aIdx]
    next[aIdx] = next[bIdx]
    next[bIdx] = tmp
    void persistOrder(next)
  }

  const handleDropOn = (targetId: number) => {
    if (hasFilter || dragId === null || dragId === targetId) {
      setDragId(null)
      setDragOverId(null)
      return
    }
    const fromIdx = allSubNodes.findIndex((x) => x.id === dragId)
    const toIdx = allSubNodes.findIndex((x) => x.id === targetId)
    setDragId(null)
    setDragOverId(null)
    if (fromIdx < 0 || toIdx < 0) return
    const next = [...allSubNodes]
    const [moved] = next.splice(fromIdx, 1)
    next.splice(toIdx, 0, moved)
    void persistOrder(next)
  }

  const hasFilter = Boolean(nodeFilter || kindFilter || visibleFilter || keyword.trim())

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
    const globalIdx = globalIndexById.get(sn.id) ?? -1
    const isDragging = dragId === sn.id
    const isOver = dragOverId === sn.id && dragId !== sn.id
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
        data-subnode-server={sn.node_name || `节点 #${sn.node_id}`}
        draggable={!hasFilter && !reorderMut.isPending && !isEditing}
        onDragStart={() => {
          if (hasFilter) return
          setDragId(sn.id)
        }}
        onDragOver={(e) => {
          if (hasFilter) return
          e.preventDefault()
          setDragOverId(sn.id)
        }}
        onDragLeave={() => {
          if (dragOverId === sn.id) setDragOverId(null)
        }}
        onDrop={(e) => {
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
          <span className="tabular-mono shrink-0 text-left text-[11px] font-medium text-muted-foreground md:text-right">
            #{globalIdx >= 0 ? globalIdx + 1 : '-'}
          </span>
        )}

        {opts.showServerBadge && (
          <div className="min-w-0 max-w-[150px] md:max-w-none">
            <Badge
              className="inline-flex max-w-full items-center gap-1 text-[11px]"
              title={sn.node_name || `节点 #${sn.node_id}`}
            >
              <Server className="size-3 shrink-0" />
              <span className="truncate">{sn.node_name || `节点 #${sn.node_id}`}</span>
            </Badge>
          </div>
        )}

        <div className="shrink-0">
          <Badge variant={sn.kind === 'direct' ? 'teal' : 'default'} className="text-[11px]">
            {sn.kind === 'direct' ? '直连' : '中转'}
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
                经 {sn.relay_node_name || `节点 #${sn.relay_node_id}`}
                {sn.forward_name ? ` (${sn.forward_name})` : ''}
              </span>
            )}
            {(!sn.inbound_enabled ||
              !sn.node_enabled ||
              (sn.kind === 'relay' && (!sn.forward_enabled || !sn.relay_node_enabled))) && (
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
                placeholder="搜索节点、入站、中转节点、协议或地址…"
                className="pl-8"
              />
            </div>
            <Select
              value={nodeFilter}
              onChange={(v) => setNodeFilter(v)}
              options={[
                { value: '', label: '全部节点' },
                ...(nodesQ.data ?? []).map((n) => ({ value: String(n.id), label: n.name })),
              ]}
              className="w-[160px]"
              ariaLabel="按节点筛选"
            />
            <Select
              value={kindFilter}
              onChange={(v) => setKindFilter(v as '' | SubNodeKind)}
              options={[
                { value: '', label: '全部类型' },
                { value: 'direct', label: '直连' },
                { value: 'relay', label: '中转' },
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
              <div className="flex items-center gap-1.5">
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
            <div className="flex flex-col divide-y divide-border rounded-[8px] border border-border">
              {filteredSubNodes.map((sn) => {
                const globalIdx = globalIndexById.get(sn.id) ?? -1
                return renderSubNodeRow(sn, {
                  showServerBadge: true,
                  showTopBottom: true,
                  canMoveUp: globalIdx > 0,
                  canMoveDown: globalIdx >= 0 && globalIdx < allSubNodes.length - 1,
                  onMoveUp: () => handleMoveGlobal(sn.id, globalIdx - 1),
                  onMoveDown: () => handleMoveGlobal(sn.id, globalIdx + 1),
                  onMoveTop: () => handleMoveGlobal(sn.id, 0),
                  onMoveBottom: () => handleMoveGlobal(sn.id, allSubNodes.length - 1),
                })
              })}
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
                  <div className="flex items-center gap-1.5">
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
                <div className="flex flex-col divide-y divide-border rounded-[8px] border border-border">
                  {g.items.map((sn, groupIdx) =>
                    renderSubNodeRow(sn, {
                      showServerBadge: false,
                      showTopBottom: false,
                      canMoveUp: groupIdx > 0,
                      canMoveDown: groupIdx < g.items.length - 1,
                      onMoveUp: () => handleMoveInGroup(g.items, groupIdx, -1),
                      onMoveDown: () => handleMoveInGroup(g.items, groupIdx, 1),
                    }),
                  )}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
