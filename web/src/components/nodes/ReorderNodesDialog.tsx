import { useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowDown,
  ArrowDownToLine,
  ArrowUp,
  ArrowUpToLine,
  Globe,
  GripVertical,
  Loader2,
  SortAsc,
} from 'lucide-react'
import { toast } from 'sonner'
import { useQueryClient } from '@tanstack/react-query'
import { ApiError } from '@/api/http'
import { nodeKeys, useReorderNodes, type NodeItem } from '@/api/nodes'
import { getNodeConnectionState } from '@/lib/nodeStatus'
import { countryCodeToFlag } from '@/lib/protocols'
import { useModalDirty } from '@/lib/useDirtyForm'
import {
  dropNodeById,
  hasNodeOrderChanged,
  mergeNodeOrderWithFreshList,
  moveNodeByIndex,
  sortNodesByName,
  sortNodesByRegion,
} from '@/lib/nodeOrder'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { StatusDot } from '@/components/ui/badge'

export function ReorderNodesDialog({
  open,
  onOpenChange,
  nodes,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  nodes: NodeItem[]
}) {
  const qc = useQueryClient()
  const reorderMut = useReorderNodes()

  const [baselineIds, setBaselineIds] = useState<number[]>([])
  const [draftIds, setDraftIds] = useState<number[]>([])
  const [dragId, setDragId] = useState<number | null>(null)
  const [dragOverId, setDragOverId] = useState<number | null>(null)
  const prevOpenRef = useRef(false)

  // 合并草稿顺序与后台轮询得到的最新节点数据：保留用户拖动顺序，同时实时更新在线状态等字段
  const { ordered: displayNodes } = useMemo(
    () => mergeNodeOrderWithFreshList(draftIds, nodes),
    [draftIds, nodes],
  )
  const currentIds = useMemo(() => displayNodes.map((n) => n.id), [displayNodes])

  const { dirty, rebaseline } = useModalDirty(open, currentIds)
  const hasChanged = useMemo(
    () => hasNodeOrderChanged(baselineIds, currentIds),
    [baselineIds, currentIds],
  )

  // 仅在弹窗由关转开时初始化基线与草稿，编辑期间后台刷新节点列表绝不重置草稿顺序
  useEffect(() => {
    const wasOpen = prevOpenRef.current
    prevOpenRef.current = open
    if (open && !wasOpen) {
      const initIds = nodes.map((n) => n.id)
      setBaselineIds(initIds)
      setDraftIds(initIds)
      setDragId(null)
      setDragOverId(null)
      rebaseline()
    }
  }, [open, nodes, rebaseline])

  const dragIdx = useMemo(
    () => (dragId === null ? -1 : displayNodes.findIndex((n) => n.id === dragId)),
    [dragId, displayNodes],
  )

  const applyOrdered = (next: NodeItem[] | null) => {
    if (!next) return
    setDraftIds(next.map((n) => n.id))
  }

  const handleMove = (fromIdx: number, toIdx: number) => {
    applyOrdered(moveNodeByIndex(displayNodes, fromIdx, toIdx))
  }

  const handleDrop = (targetId: number) => {
    if (dragId === null || dragId === targetId) {
      setDragId(null)
      setDragOverId(null)
      return
    }
    const next = dropNodeById(displayNodes, dragId, targetId)
    setDragId(null)
    setDragOverId(null)
    applyOrdered(next)
  }

  const handleQuickSortByName = () => {
    applyOrdered(sortNodesByName(displayNodes))
  }

  const handleQuickSortByRegion = () => {
    applyOrdered(sortNodesByRegion(displayNodes))
  }

  const handleSave = async () => {
    if (!hasChanged || reorderMut.isPending) return
    try {
      await reorderMut.mutateAsync(currentIds)
      toast.success('服务器顺序已保存')
      rebaseline()
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        toast.error(err.message || '服务器列表已变化，请刷新后重新排序')
        const latest = await qc.fetchQuery<NodeItem[]>({ queryKey: nodeKeys.all }).catch(() => null)
        if (latest) {
          const latestIds = latest.map((n) => n.id)
          setBaselineIds(latestIds)
          setDraftIds(latestIds)
          rebaseline()
        }
        return
      }
      toast.error(err instanceof ApiError ? err.message : '保存服务器顺序失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="调整服务器顺序"
      description="影响面板里各处服务器的显示顺序，不影响用户订阅中的顺序"
      wide
      dirty={dirty && hasChanged}
      footer={({ requestClose }) => (
        <>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={reorderMut.isPending}
            onClick={requestClose}
          >
            取消
          </Button>
          <Button
            type="button"
            variant="default"
            size="sm"
            disabled={!hasChanged || reorderMut.isPending}
            onClick={() => void handleSave()}
          >
            {reorderMut.isPending && <Loader2 className="size-3.5 animate-spin" />}
            保存顺序
          </Button>
        </>
      )}
    >
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={reorderMut.isPending || displayNodes.length < 2}
              onClick={handleQuickSortByName}
            >
              <SortAsc className="size-3.5" />
              按名称
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={reorderMut.isPending || displayNodes.length < 2}
              onClick={handleQuickSortByRegion}
            >
              <Globe className="size-3.5" />
              按地区
            </Button>
          </div>
          <span className="tabular-mono text-[11.5px] text-muted-foreground">
            共 {displayNodes.length} 台服务器
          </span>
        </div>

        <div
          data-node-reorder-list=""
          className="flex flex-col divide-y divide-border overflow-hidden rounded-[8px] border border-border"
        >
          {displayNodes.map((n, idx) => {
            const flag = countryCodeToFlag(n.effective_country_code)
            const isDragging = dragId === n.id
            const isOver = dragOverId === n.id && dragId !== null && dragId !== n.id
            const insertAfter = isOver && dragIdx >= 0 && dragIdx < idx
            const insertBefore = isOver && dragIdx >= 0 && dragIdx > idx
            const canUp = idx > 0
            const canDown = idx < displayNodes.length - 1

            return (
              <div
                key={n.id}
                data-node-reorder-row=""
                data-node-reorder-id={n.id}
                tabIndex={0}
                draggable={!reorderMut.isPending}
                onKeyDown={(e) => {
                  if (reorderMut.isPending) return
                  if (e.altKey && e.key === 'ArrowUp' && canUp) {
                    e.preventDefault()
                    handleMove(idx, idx - 1)
                  } else if (e.altKey && e.key === 'ArrowDown' && canDown) {
                    e.preventDefault()
                    handleMove(idx, idx + 1)
                  }
                }}
                onDragStart={(e) => {
                  if (reorderMut.isPending) return
                  e.dataTransfer.effectAllowed = 'move'
                  e.dataTransfer.setData('text/plain', String(n.id))
                  setDragId(n.id)
                }}
                onDragOver={(e) => {
                  if (reorderMut.isPending || dragId === null || dragId === n.id) return
                  e.preventDefault()
                  setDragOverId(n.id)
                }}
                onDragLeave={() => {
                  if (dragOverId === n.id) setDragOverId(null)
                }}
                onDrop={(e) => {
                  e.preventDefault()
                  handleDrop(n.id)
                }}
                onDragEnd={() => {
                  setDragId(null)
                  setDragOverId(null)
                }}
                className={[
                  'flex items-center gap-2 bg-card px-2.5 py-2 text-[12.5px] transition-colors outline-none focus-visible:bg-muted/50 sm:px-3',
                  isDragging ? 'opacity-40' : '',
                  insertBefore ? 'border-t-2 border-t-primary' : '',
                  insertAfter ? 'border-b-2 border-b-primary' : '',
                ]
                  .filter(Boolean)
                  .join(' ')}
              >
                <span
                  className="hidden shrink-0 cursor-grab text-muted-foreground hover:text-foreground sm:inline-flex"
                  title="拖拽调整顺序"
                  aria-hidden="true"
                >
                  <GripVertical className="size-4" />
                </span>

                <span className="tabular-mono w-6 shrink-0 text-right text-[11px] font-medium text-muted-foreground">
                  #{idx + 1}
                </span>

                <div className="min-w-0 flex-1">
                  <div className="flex min-w-0 items-center gap-1.5">
                    {flag && (
                      <span className="shrink-0 text-[13px] leading-none" aria-hidden="true">
                        {flag}
                      </span>
                    )}
                    <span className="truncate font-semibold text-foreground" title={n.name}>
                      {n.name}
                    </span>
                    <StatusDot variant={
                        getNodeConnectionState(n) === 'online'
                          ? 'success'
                          : getNodeConnectionState(n) === 'pending'
                            ? 'warning'
                            : 'destructive'
                      } />
                    <span className="sr-only">{{ online: '在线', pending: '等待接入', offline: '离线' }[getNodeConnectionState(n)]}</span>
                  </div>
                  <div
                    className="tabular-mono mt-0.5 truncate text-[11px] text-muted-foreground"
                    title={n.address}
                  >
                    {n.address}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-0.5">
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    disabled={!canUp || reorderMut.isPending}
                    onClick={() => handleMove(idx, 0)}
                    title="移到顶部"
                    aria-label="移到顶部"
                  >
                    <ArrowUpToLine className="size-3.5" />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    disabled={!canUp || reorderMut.isPending}
                    onClick={() => handleMove(idx, idx - 1)}
                    title="上移"
                    aria-label="上移"
                  >
                    <ArrowUp className="size-3.5" />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    disabled={!canDown || reorderMut.isPending}
                    onClick={() => handleMove(idx, idx + 1)}
                    title="下移"
                    aria-label="下移"
                  >
                    <ArrowDown className="size-3.5" />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    disabled={!canDown || reorderMut.isPending}
                    onClick={() => handleMove(idx, displayNodes.length - 1)}
                    title="移到底部"
                    aria-label="移到底部"
                  >
                    <ArrowDownToLine className="size-3.5" />
                  </Button>
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </Dialog>
  )
}
