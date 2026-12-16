import { useCallback, useEffect, useMemo, useState } from 'react'
import { ArrowDown, ArrowRight, CheckCircle2, Info } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  regenerateSubNodeNames,
  useRegenerateSubNodeNames,
  type RegenerateSubNodeItem,
} from '@/api/subNodes'
import {
  computeRegenSummary,
  initRegenSelection,
  toggleIncludeCustom,
  toggleRegenItem,
} from '@/lib/subNodeRegen'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'

interface RegenerateSubNodeNamesDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function RegenerateSubNodeNamesDialog({
  open,
  onOpenChange,
}: RegenerateSubNodeNamesDialogProps) {
  const applyMut = useRegenerateSubNodeNames()
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [items, setItems] = useState<RegenerateSubNodeItem[]>([])
  const [selectedIds, setSelectedIds] = useState<Set<number>>(() => new Set())

  const loadPreview = useCallback(async () => {
    setLoading(true)
    setLoadError(null)
    try {
      const res = await regenerateSubNodeNames({ dry_run: true })
      setItems(res.items)
      setSelectedIds(initRegenSelection(res.items))
    } catch (err) {
      setLoadError(err instanceof ApiError ? err.message : '加载名称预览失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (open) {
      void loadPreview()
    }
  }, [open, loadPreview])

  const summary = useMemo(() => computeRegenSummary(items, selectedIds), [items, selectedIds])

  const handleToggleIncludeCustom = (checked: boolean) => {
    setSelectedIds((prev) => toggleIncludeCustom(items, prev, checked))
  }

  const handleToggleOne = (id: number) => {
    setSelectedIds((prev) => toggleRegenItem(prev, id))
  }

  const handleApply = async () => {
    if (summary.selectedCount === 0) return
    try {
      const res = await applyMut.mutateAsync({
        dry_run: false,
        ids: summary.selectedIds,
      })
      const cascadeNote =
        res.cascaded_items.length > 0 ? `（含 ${res.cascaded_items.length} 个同入站连带更新）` : ''
      toast.success(`已重新生成 ${res.updated_count} 个订阅节点名称${cascadeNote}`)
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '重新生成名称失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      closeable={!applyMut.isPending}
      title="重新生成订阅节点名称"
      description="按当前命名模板与服务器生效地区重新生成名称。客户端更新订阅后生效。"
      footer={({ requestClose }) => (
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <span className="text-[12px] text-muted-foreground">客户端更新订阅后生效</span>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={applyMut.isPending}
              onClick={requestClose}
            >
              取消
            </Button>
            <Button
              variant="default"
              size="sm"
              disabled={loading || applyMut.isPending || summary.selectedCount === 0}
              onClick={() => void handleApply()}
            >
              {applyMut.isPending
                ? '重新生成中…'
                : `重新生成（${summary.selectedCount}）`}
            </Button>
          </div>
        </div>
      )}
    >
      <div className="flex min-w-0 flex-col gap-3">
        {loading ? (
          <div className="flex flex-col gap-2 py-2">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-12 w-full" />
            <Skeleton className="h-12 w-full" />
          </div>
        ) : loadError ? (
          <ErrorState message={loadError} onRetry={() => void loadPreview()} />
        ) : summary.changedItems.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 rounded-[10px] border border-border bg-muted/30 px-4 py-8 text-center">
            <CheckCircle2 className="size-6 text-emerald-500" />
            <p className="m-0 text-[13.5px] font-medium text-foreground">
              所有名称都已符合当前规则
            </p>
          </div>
        ) : (
          <>
            {summary.customChangedItems.length > 0 && (
              <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3 py-2">
                <div className="min-w-0 text-[12.5px] font-medium text-foreground">
                  同时覆盖自定义名称（{summary.customChangedItems.length} 个）
                </div>
                <Switch
                  checked={summary.allCustomSelected}
                  onChange={handleToggleIncludeCustom}
                  ariaLabel="同时覆盖自定义名称"
                />
              </div>
            )}

            <div className="max-h-[360px] overflow-y-auto rounded-[8px] border border-border divide-y divide-border">
              {summary.changedItems.map((it) => {
                const checked = selectedIds.has(it.id)
                return (
                  <label
                    key={it.id}
                    className="flex cursor-pointer items-start gap-2.5 px-3 py-2.5 transition-colors hover:bg-muted/40"
                  >
                    <input
                      type="checkbox"
                      className="mt-1 size-4 shrink-0 cursor-pointer rounded border-border"
                      checked={checked}
                      onChange={() => handleToggleOne(it.id)}
                    />
                    <div className="flex min-w-0 flex-1 flex-col gap-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge
                          variant={
                            it.kind === 'relay'
                              ? 'info'
                              : it.kind === 'external'
                                ? 'warning'
                                : 'default'
                          }
                          className="text-[10.5px]"
                        >
                          {it.kind === 'relay'
                            ? '中转'
                            : it.kind === 'external'
                              ? '外部'
                              : '直连'}
                        </Badge>
                        {it.custom && (
                          <Badge variant="warning" className="text-[10.5px]">
                            自定义
                          </Badge>
                        )}
                      </div>
                      <div className="flex min-w-0 flex-col gap-0.5 text-[12.5px] sm:flex-row sm:flex-wrap sm:items-center sm:gap-1.5">
                        <span className="min-w-0 break-all text-muted-foreground line-through decoration-muted-foreground/50">
                          {it.old_name}
                        </span>
                        <ArrowRight className="hidden size-3.5 shrink-0 text-muted-foreground sm:inline-block" />
                        <ArrowDown className="inline-block size-3 shrink-0 text-muted-foreground sm:hidden" />
                        <span className="min-w-0 break-all font-medium text-foreground">
                          {it.new_name}
                        </span>
                      </div>
                    </div>
                  </label>
                )
              })}
            </div>
          </>
        )}

        {!loading && !loadError && summary.inboundCustomCount > 0 && (
          <div className="flex items-start gap-1.5 text-[12px] text-muted-foreground">
            <Info className="mt-0.5 size-3.5 shrink-0" />
            <span>
              另有 {summary.inboundCustomCount}{' '}
              个订阅节点的入站名为自定义，不会自动更新；如需修改请前往入站详情。
            </span>
          </div>
        )}
      </div>
    </Dialog>
  )
}
