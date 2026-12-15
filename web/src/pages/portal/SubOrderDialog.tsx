import { useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowDown,
  ArrowDownToLine,
  ArrowUp,
  ArrowUpToLine,
  GripVertical,
  ListOrdered,
  Loader2,
  RotateCcw,
  Save,
  Search,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  usePortalSubOrder,
  useResetPortalSubOrder,
  useUpdatePortalSubOrder,
  type SubOrderItem,
} from '@/api/subOrder'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'

const ROW_HEIGHT = 56
const OVERSCAN = 10
const VIEWPORT_HEIGHT = 420

function formatProtoLabel(proto: string): string {
  switch (proto.toLowerCase()) {
    case 'vless':
      return 'VLESS'
    case 'vmess':
      return 'VMess'
    case 'trojan':
      return 'Trojan'
    case 'ss2022':
      return 'SS2022'
    case 'shadowsocks':
      return 'SS'
    case 'hysteria2':
      return 'HY2'
    case 'anytls':
      return 'AnyTLS'
    case 'snell':
      return 'Snell'
    case 'socks5':
      return 'SOCKS5'
    case 'http':
      return 'HTTP'
    default:
      return proto.toUpperCase() || '—'
  }
}

export function SubOrderDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const orderQ = usePortalSubOrder(open)
  const updateMut = useUpdatePortalSubOrder()
  const resetMut = useResetPortalSubOrder()

  const [draft, setDraft] = useState<SubOrderItem[]>([])
  const [initialKeys, setInitialKeys] = useState<string[]>([])
  const [search, setSearch] = useState('')
  const [draggingKey, setDraggingKey] = useState<string | null>(null)
  const [dragOverKey, setDragOverKey] = useState<string | null>(null)
  const [resetOpen, setResetOpen] = useState(false)
  const [scrollTop, setScrollTop] = useState(0)
  const scrollRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!open) return
    setSearch('')
    setDraggingKey(null)
    setDragOverKey(null)
    setScrollTop(0)
    if (scrollRef.current) {
      scrollRef.current.scrollTop = 0
    }
  }, [open])

  useEffect(() => {
    if (!open || !orderQ.data) return
    const items = orderQ.data.items
    setDraft(items)
    setInitialKeys(items.map((it) => it.key))
  }, [open, orderQ.data])

  const isDirty = useMemo(() => {
    if (!open || draft.length !== initialKeys.length) return false
    for (let i = 0; i < draft.length; i++) {
      if (draft[i].key !== initialKeys[i]) return true
    }
    return false
  }, [open, draft, initialKeys])

  const trimmedSearch = search.trim().toLowerCase()
  const isFiltering = trimmedSearch.length > 0

  // 保留每条记录在完整列表中的真实索引，过滤模式下仍可精确执行上移/下移/置顶/置底
  const visibleEntries = useMemo(() => {
    const out: Array<{ item: SubOrderItem; index: number }> = []
    for (let i = 0; i < draft.length; i++) {
      const it = draft[i]
      if (
        !trimmedSearch ||
        it.name.toLowerCase().includes(trimmedSearch) ||
        it.source_name.toLowerCase().includes(trimmedSearch) ||
        it.type.toLowerCase().includes(trimmedSearch) ||
        it.server_host.toLowerCase().includes(trimmedSearch)
      ) {
        out.push({ item: it, index: i })
      }
    }
    return out
  }, [draft, trimmedSearch])

  const totalHeight = visibleEntries.length * ROW_HEIGHT
  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN)
  const endIdx = Math.min(
    visibleEntries.length,
    Math.ceil((scrollTop + VIEWPORT_HEIGHT) / ROW_HEIGHT) + OVERSCAN,
  )
  const windowEntries = visibleEntries.slice(startIdx, endIdx)

  const moveIndexTo = (fromIdx: number, toIdx: number) => {
    if (fromIdx === toIdx || fromIdx < 0 || toIdx < 0 || fromIdx >= draft.length || toIdx >= draft.length) {
      return
    }
    setDraft((prev) => {
      const next = [...prev]
      const [moved] = next.splice(fromIdx, 1)
      next.splice(toIdx, 0, moved)
      return next
    })
  }

  const handleDropOnKey = (targetKey: string) => {
    setDragOverKey(null)
    if (isFiltering || !draggingKey || draggingKey === targetKey) {
      setDraggingKey(null)
      return
    }
    const fromIdx = draft.findIndex((x) => x.key === draggingKey)
    const toIdx = draft.findIndex((x) => x.key === targetKey)
    setDraggingKey(null)
    moveIndexTo(fromIdx, toIdx)
  }

  const handleSave = async () => {
    if (draft.length === 0) return
    try {
      const updated = await updateMut.mutateAsync(draft.map((x) => x.key))
      setDraft(updated.items)
      setInitialKeys(updated.items.map((x) => x.key))
      toast.success('节点排序已保存，订阅将按新顺序输出')
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存节点排序失败')
    }
  }

  const handleReset = async () => {
    try {
      await resetMut.mutateAsync()
      setResetOpen(false)
      toast.success('已恢复默认节点顺序')
      await orderQ.refetch()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '恢复默认顺序失败')
    }
  }

  const busy = updateMut.isPending || resetMut.isPending
  const customized = Boolean(orderQ.data?.customized)

  return (
    <>
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        wide
        dirty={isDirty}
        closeable={!busy}
        title="调整订阅节点顺序"
        description="拖拽或使用右侧按钮自由调整 ZProxy 与外部节点的输出顺序，保存后所有订阅客户端均按此顺序生效"
        footer={({ requestClose }) => (
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy || !customized}
              onClick={() => setResetOpen(true)}
            >
              <RotateCcw className="size-3.5" />
              恢复默认
            </Button>
            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={requestClose} disabled={busy}>
                取消
              </Button>
              <Button
                type="button"
                variant="default"
                size="sm"
                disabled={busy || draft.length === 0 || !isDirty}
                onClick={() => void handleSave()}
              >
                {updateMut.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <Save className="size-3.5" />
                )}
                保存顺序
              </Button>
            </div>
          </div>
        )}
      >
        {orderQ.isLoading && draft.length === 0 ? (
          <div className="flex flex-col gap-2.5 py-2">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-12 w-full" />
            <Skeleton className="h-12 w-full" />
            <Skeleton className="h-12 w-full" />
          </div>
        ) : orderQ.isError ? (
          <ErrorState
            title="加载订阅节点列表失败"
            message={orderQ.error instanceof Error ? orderQ.error.message : '请稍后重试'}
            onRetry={() => void orderQ.refetch()}
          />
        ) : draft.length === 0 ? (
          <EmptyState
            icon={<ListOrdered />}
            title="暂无可排序的订阅节点"
            description="当前账号没有可用的 ZProxy 节点或已启用的外部节点。"
          />
        ) : (
          <div className="flex flex-col gap-3">
            {/* 工具栏：搜索 + 数量/状态提示 */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="relative min-w-[200px] flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={search}
                  onChange={(e) => {
                    setSearch(e.target.value)
                    setScrollTop(0)
                    if (scrollRef.current) scrollRef.current.scrollTop = 0
                  }}
                  placeholder="搜索节点名、来源或协议…"
                  className="pl-8 pr-8 text-[12.5px]"
                  aria-label="搜索订阅节点"
                />
                {search && (
                  <button
                    type="button"
                    aria-label="清除搜索"
                    onClick={() => setSearch('')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
                  >
                    <X className="size-3.5" />
                  </button>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted-foreground">
                <span>共 {draft.length} 个节点</span>
                {customized && <Badge variant="teal">已自定义顺序</Badge>}
                {isDirty && <Badge variant="warning">未保存</Badge>}
              </div>
            </div>

            {isFiltering && (
              <div className="rounded-[6px] border border-border bg-muted/35 px-3 py-1.5 text-[11.5px] text-muted-foreground">
                筛选结果 {visibleEntries.length} 条；清除搜索后可拖拽排序（仍可使用右侧按钮快速调整位置）。
              </div>
            )}

            {/* 虚拟化滚动列表（支持 500+ 节点流畅渲染） */}
            {visibleEntries.length === 0 ? (
              <div className="rounded-[8px] border border-border bg-muted/20 py-10 text-center text-[13px] text-muted-foreground">
                没有匹配「{search.trim()}」的节点
              </div>
            ) : (
              <div
                ref={scrollRef}
                onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
                style={{ height: Math.min(VIEWPORT_HEIGHT, Math.max(ROW_HEIGHT * 2, totalHeight + 2)) }}
                className="overflow-y-auto overflow-x-hidden rounded-[8px] border border-border bg-card"
                data-testid="sub-order-list"
              >
                <div style={{ height: totalHeight, position: 'relative' }}>
                  {windowEntries.map(({ item, index }, offset) => {
                    const top = (startIdx + offset) * ROW_HEIGHT
                    const isDragging = draggingKey === item.key
                    const isDragOver = dragOverKey === item.key && draggingKey !== item.key
                    const isFirst = index === 0
                    const isLast = index === draft.length - 1
                    return (
                      <div
                        key={item.key}
                        draggable={!isFiltering}
                        onDragStart={(e) => {
                          if (isFiltering) return
                          setDraggingKey(item.key)
                          e.dataTransfer.effectAllowed = 'move'
                          try {
                            e.dataTransfer.setData('text/plain', item.key)
                          } catch {
                            // ignore
                          }
                        }}
                        onDragOver={(e) => {
                          if (isFiltering || !draggingKey) return
                          e.preventDefault()
                          if (dragOverKey !== item.key) setDragOverKey(item.key)
                        }}
                        onDragLeave={() => {
                          if (dragOverKey === item.key) setDragOverKey(null)
                        }}
                        onDrop={(e) => {
                          e.preventDefault()
                          handleDropOnKey(item.key)
                        }}
                        onDragEnd={() => {
                          setDraggingKey(null)
                          setDragOverKey(null)
                        }}
                        style={{
                          position: 'absolute',
                          top,
                          left: 0,
                          right: 0,
                          height: ROW_HEIGHT,
                        }}
                        className={cn(
                          'flex items-center gap-2 border-b border-border px-2.5 transition-colors select-none',
                          !isFiltering && 'cursor-grab active:cursor-grabbing',
                          isDragging && 'opacity-45 bg-muted/60',
                          isDragOver && 'border-t-2 border-t-primary bg-primary-soft/40',
                          !isDragging && !isDragOver && 'hover:bg-muted/30',
                        )}
                      >
                        <GripVertical
                          className={cn(
                            'size-4 shrink-0 text-muted-subtle',
                            isFiltering && 'opacity-30',
                          )}
                        />
                        <span className="tabular-mono w-7 shrink-0 text-right text-[11.5px] text-muted-foreground">
                          #{index + 1}
                        </span>

                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span
                              className="truncate text-[13px] font-medium text-foreground"
                              title={item.name}
                            >
                              {item.name}
                            </span>
                          </div>
                          <div className="mt-0.5 flex items-center gap-1.5 min-w-0">
                            <Badge
                              variant={item.source === 'zproxy' ? 'teal' : 'default'}
                              className="max-w-[140px] truncate px-1.5 py-0 text-[10px] leading-4"
                              title={item.source === 'zproxy' ? 'ZProxy' : `外部·${item.source_name}`}
                            >
                              {item.source === 'zproxy' ? 'ZProxy' : `外部·${item.source_name}`}
                            </Badge>
                            <Badge variant="default" className="shrink-0 px-1.5 py-0 text-[10px] leading-4">
                              {formatProtoLabel(item.type)}
                            </Badge>
                            {item.server_host && (
                              <span className="hidden truncate tabular-mono text-[11px] text-muted-subtle sm:inline">
                                {item.server_host}
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-0.5">
                          <button
                            type="button"
                            disabled={isFirst}
                            aria-label={`置顶 ${item.name}`}
                            title="移到顶部"
                            onClick={() => moveIndexTo(index, 0)}
                            className="inline-flex size-7 items-center justify-center rounded-[5px] text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
                          >
                            <ArrowUpToLine className="size-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={isFirst}
                            aria-label={`上移 ${item.name}`}
                            title="上移一位"
                            onClick={() => moveIndexTo(index, index - 1)}
                            className="inline-flex size-7 items-center justify-center rounded-[5px] text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
                          >
                            <ArrowUp className="size-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={isLast}
                            aria-label={`下移 ${item.name}`}
                            title="下移一位"
                            onClick={() => moveIndexTo(index, index + 1)}
                            className="inline-flex size-7 items-center justify-center rounded-[5px] text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
                          >
                            <ArrowDown className="size-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={isLast}
                            aria-label={`置底 ${item.name}`}
                            title="移到底部"
                            onClick={() => moveIndexTo(index, draft.length - 1)}
                            className="inline-flex size-7 items-center justify-center rounded-[5px] text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
                          >
                            <ArrowDownToLine className="size-3.5" />
                          </button>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
          </div>
        )}
      </Dialog>

      <ConfirmDialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title="恢复默认节点顺序"
        description="确定清除已保存的自定义节点顺序吗？恢复后将按系统默认顺序与外部节点输出位置排列。"
        confirmLabel="确认恢复默认"
        onConfirm={() => void handleReset()}
        loading={resetMut.isPending}
      />
    </>
  )
}
