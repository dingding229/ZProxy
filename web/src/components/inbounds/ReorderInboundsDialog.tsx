import { useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowDown,
  ArrowDownToLine,
  ArrowUp,
  ArrowUpToLine,
  GripVertical,
  Hash,
  Layers,
  Loader2,
  SortAsc,
} from 'lucide-react'
import { toast } from 'sonner'
import { useQueryClient } from '@tanstack/react-query'
import { ApiError } from '@/api/http'
import {
  inboundKeys,
  listNodeInbounds,
  useNodeInbounds,
  useReorderInbounds,
} from '@/api/inbounds'
import type { Inbound, NodeItem } from '@/api/types'
import { formatInboundListen, getInboundDisplayName } from '@/lib/protocols'
import { useModalDirty } from '@/lib/useDirtyForm'
import {
  dropInboundById,
  hasInboundOrderChanged,
  mergeInboundOrderWithFreshList,
  moveInboundByIndex,
  sortInboundsByName,
  sortInboundsByPort,
  sortInboundsByProtocol,
} from '@/lib/inboundOrder'
import { Dialog } from '@/components/ui/dialog'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'

export function ReorderInboundsDialog({
  open,
  onOpenChange,
  nodes,
  initialNodeId,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  nodes: NodeItem[]
  initialNodeId: number
}) {
  const qc = useQueryClient()
  const reorderMut = useReorderInbounds()

  const [selectedNodeId, setSelectedNodeId] = useState<number>(initialNodeId)
  const [pendingSwitchNodeId, setPendingSwitchNodeId] = useState<number | null>(null)
  const [baselineIds, setBaselineIds] = useState<number[]>([])
  const [draftIds, setDraftIds] = useState<number[]>([])
  const [dragId, setDragId] = useState<number | null>(null)
  const [dragOverId, setDragOverId] = useState<number | null>(null)
  const initNodeRef = useRef<number>(0)
  const prevOpenRef = useRef(false)

  useEffect(() => {
    const wasOpen = prevOpenRef.current
    prevOpenRef.current = open
    if (open && !wasOpen) {
      const target = initialNodeId || nodes[0]?.id || 0
      setSelectedNodeId(target)
      setPendingSwitchNodeId(null)
      setBaselineIds([])
      setDraftIds([])
      setDragId(null)
      setDragOverId(null)
      initNodeRef.current = 0
    }
  }, [open, initialNodeId, nodes])

  const nodeInboundsQ = useNodeInbounds(selectedNodeId, { enabled: open && selectedNodeId > 0 })
  const freshInbounds = useMemo<Inbound[]>(
    () => nodeInboundsQ.data?.inbounds ?? [],
    [nodeInboundsQ.data?.inbounds],
  )

  const { ordered: displayInbounds } = useMemo(
    () => mergeInboundOrderWithFreshList(draftIds, freshInbounds),
    [draftIds, freshInbounds],
  )
  const currentIds = useMemo(() => displayInbounds.map((it) => it.id), [displayInbounds])

  const { dirty, rebaseline } = useModalDirty(open, currentIds)
  const hasChanged = useMemo(
    () => baselineIds.length > 0 && hasInboundOrderChanged(baselineIds, currentIds),
    [baselineIds, currentIds],
  )

  useEffect(() => {
    if (!open || !nodeInboundsQ.data) return
    if (initNodeRef.current === selectedNodeId) return
    initNodeRef.current = selectedNodeId
    const initIds = freshInbounds.map((it) => it.id)
    setBaselineIds(initIds)
    setDraftIds(initIds)
    setDragId(null)
    setDragOverId(null)
    rebaseline()
  }, [open, selectedNodeId, nodeInboundsQ.data, freshInbounds, rebaseline])

  const dragIdx = useMemo(
    () => (dragId === null ? -1 : displayInbounds.findIndex((it) => it.id === dragId)),
    [dragId, displayInbounds],
  )

  const applyOrdered = (next: Inbound[] | null) => {
    if (!next) return
    setDraftIds(next.map((it) => it.id))
  }

  const handleMove = (fromIdx: number, toIdx: number) => {
    applyOrdered(moveInboundByIndex(displayInbounds, fromIdx, toIdx))
  }

  const handleDrop = (targetId: number) => {
    if (dragId === null || dragId === targetId) {
      setDragId(null)
      setDragOverId(null)
      return
    }
    const next = dropInboundById(displayInbounds, dragId, targetId)
    setDragId(null)
    setDragOverId(null)
    applyOrdered(next)
  }

  const switchNodeImmediately = (nextNodeId: number) => {
    setSelectedNodeId(nextNodeId)
    setBaselineIds([])
    setDraftIds([])
    setDragId(null)
    setDragOverId(null)
    initNodeRef.current = 0
  }

  const handleSelectNode = (val: string) => {
    const nextNodeId = Number(val)
    if (!Number.isInteger(nextNodeId) || nextNodeId === selectedNodeId) return
    if (hasChanged) {
      setPendingSwitchNodeId(nextNodeId)
      return
    }
    switchNodeImmediately(nextNodeId)
  }

  const handleSave = async () => {
    if (!hasChanged || reorderMut.isPending || selectedNodeId <= 0) return
    try {
      await reorderMut.mutateAsync({ nodeId: selectedNodeId, ids: currentIds })
      toast.success('入站顺序已保存')
      setBaselineIds(currentIds)
      rebaseline()
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        toast.error(err.message || '该服务器的入站列表已变化，请刷新后重新排序')
        const latest = await qc
          .fetchQuery({
            queryKey: inboundKeys.byNode(selectedNodeId),
            queryFn: () => listNodeInbounds(selectedNodeId),
          })
          .catch(() => null)
        if (latest) {
          const latestIds = latest.inbounds.map((it) => it.id)
          setBaselineIds(latestIds)
          setDraftIds(latestIds)
          rebaseline()
        }
        return
      }
      toast.error(err instanceof ApiError ? err.message : '保存入站顺序失败')
    }
  }

  return (
    <>
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        title="调整入站顺序"
        description="影响面板各处该服务器入站的显示顺序，不影响用户订阅中的节点顺序，也不会重启服务器监听。"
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
            <div className="flex flex-wrap items-center gap-2">
              <div className="w-[180px]">
                <Select
                  value={String(selectedNodeId)}
                  onChange={handleSelectNode}
                  options={nodes.map((n) => ({ value: String(n.id), label: n.name }))}
                  ariaLabel="选择排序服务器"
                  disabled={reorderMut.isPending}
                />
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={reorderMut.isPending || displayInbounds.length < 2}
                  onClick={() => applyOrdered(sortInboundsByName(displayInbounds))}
                >
                  <SortAsc className="size-3.5" />
                  按名称
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={reorderMut.isPending || displayInbounds.length < 2}
                  onClick={() => applyOrdered(sortInboundsByProtocol(displayInbounds))}
                >
                  <Layers className="size-3.5" />
                  按协议
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={reorderMut.isPending || displayInbounds.length < 2}
                  onClick={() => applyOrdered(sortInboundsByPort(displayInbounds))}
                >
                  <Hash className="size-3.5" />
                  按端口
                </Button>
              </div>
            </div>
            <span className="tabular-mono text-[11.5px] text-muted-foreground">
              共 {displayInbounds.length} 个入站
            </span>
          </div>

          {nodeInboundsQ.isLoading ? (
            <div className="flex flex-col gap-2">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : displayInbounds.length === 0 ? (
            <div className="rounded-[8px] border border-border bg-muted/30 py-8 text-center text-[13px] text-muted-foreground">
              该服务器暂无入站配置
            </div>
          ) : (
            <div
              data-inbound-reorder-list=""
              className="flex flex-col divide-y divide-border overflow-hidden rounded-[8px] border border-border"
            >
              {displayInbounds.map((ib, idx) => {
                const displayName = getInboundDisplayName(ib)
                const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings, ib.public_port)
                const isDragging = dragId === ib.id
                const isOver = dragOverId === ib.id && dragId !== null && dragId !== ib.id
                const insertAfter = isOver && dragIdx >= 0 && dragIdx < idx
                const insertBefore = isOver && dragIdx >= 0 && dragIdx > idx
                const canUp = idx > 0
                const canDown = idx < displayInbounds.length - 1

                return (
                  <div
                    key={ib.id}
                    data-inbound-reorder-row=""
                    data-inbound-reorder-id={ib.id}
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
                      e.dataTransfer.setData('text/plain', String(ib.id))
                      setDragId(ib.id)
                    }}
                    onDragOver={(e) => {
                      if (reorderMut.isPending || dragId === null || dragId === ib.id) return
                      e.preventDefault()
                      setDragOverId(ib.id)
                    }}
                    onDragLeave={() => {
                      if (dragOverId === ib.id) setDragOverId(null)
                    }}
                    onDrop={(e) => {
                      e.preventDefault()
                      handleDrop(ib.id)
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
                    <GripVertical
                      className="size-4 shrink-0 cursor-grab text-muted-foreground active:cursor-grabbing"
                      aria-hidden="true"
                    />
                    <span className="tabular-mono w-5 shrink-0 text-right text-[11.5px] text-muted-foreground">
                      {idx + 1}
                    </span>
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      <span className="min-w-0 truncate font-medium text-foreground" title={displayName}>
                        {displayName}
                      </span>
                      <ProtocolBadge protocol={ib.protocol} />
                      <span className="tabular-mono hidden shrink-0 text-[11.5px] text-muted-foreground sm:inline">
                        {listen.primary}
                      </span>
                      {!ib.enabled && (
                        <Badge className="shrink-0 text-[10.5px]">已停用</Badge>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-0.5">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        title="置顶"
                        aria-label={`将 ${displayName} 置顶`}
                        disabled={reorderMut.isPending || !canUp}
                        onClick={() => handleMove(idx, 0)}
                      >
                        <ArrowUpToLine className="size-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        title="上移"
                        aria-label={`将 ${displayName} 上移`}
                        disabled={reorderMut.isPending || !canUp}
                        onClick={() => handleMove(idx, idx - 1)}
                      >
                        <ArrowUp className="size-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        title="下移"
                        aria-label={`将 ${displayName} 下移`}
                        disabled={reorderMut.isPending || !canDown}
                        onClick={() => handleMove(idx, idx + 1)}
                      >
                        <ArrowDown className="size-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        title="置底"
                        aria-label={`将 ${displayName} 置底`}
                        disabled={reorderMut.isPending || !canDown}
                        onClick={() => handleMove(idx, displayInbounds.length - 1)}
                      >
                        <ArrowDownToLine className="size-3.5" />
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </Dialog>

      <ConfirmDialog
        open={pendingSwitchNodeId !== null}
        onOpenChange={(v) => {
          if (!v) setPendingSwitchNodeId(null)
        }}
        title="放弃当前排序修改？"
        description="当前服务器的入站顺序尚未保存，切换服务器将丢失这些修改。"
        confirmLabel="放弃并切换"
        onConfirm={() => {
          if (pendingSwitchNodeId !== null) {
            switchNodeImmediately(pendingSwitchNodeId)
          }
          setPendingSwitchNodeId(null)
        }}
      />
    </>
  )
}
