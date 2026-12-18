import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { splitExtNodes, toggleExtSelection } from '@/lib/extNodeSelection'
import { useEditExtNodes, usePortalExtSourceNodes, type ExtSourceItem } from '@/api/extSources'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { ExtSourceNodesTable } from './ExtSourceNodesTable'

export function ExtSourceNodesDialog({
  source,
  onClose,
}: {
  source: ExtSourceItem | null
  onClose: () => void
}) {
  const open = source !== null
  const nodesQ = usePortalExtSourceNodes(source?.id ?? null, open)

  const edit = useEditExtNodes()
  const [selected, setSelected] = useState<string[]>([])
  const [confirm, setConfirm] = useState<string[]>([])
  const [expanded, setExpanded] = useState(false)
  const { active, removed, eligible } = splitExtNodes(nodesQ.data ?? [])
  const visible = expanded ? removed : active
  const validKeys = new Set(expanded ? removed.map((n) => n.key) : eligible)

  const submit = async (keys: string[], restore: boolean) => {
    if (!source || !keys.length || edit.isPending) return
    try {
      await edit.mutateAsync({ id: source.id, action: restore ? 'restore' : 'remove', keys })
      toast.success(`已${restore ? '恢复' : '移除'} ${keys.length} 个节点`)
      if (restore && keys.length === removed.length) setExpanded(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '节点更新失败，请重试')
      void nodesQ.refetch()
    } finally {
      setConfirm([])
      setSelected([])
    }
  }

  return (
    <>
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && !edit.isPending && !confirm.length) onClose()
      }}
      wide
      title={source ? `解析节点预览 · ${source.name}` : '解析节点预览'}
      description={
        source
          ? `${source.kind === 'url' ? `订阅链接${source.url_host ? `（${source.url_host}）` : ''}` : '手动节点'} · 有效 ${eligible.length} 个，跳过 ${active.length - eligible.length} 行`
          : undefined
      }
      footer={
        <Button variant="outline" disabled={edit.isPending} onClick={onClose}>
          关闭
        </Button>
      }
    >
      {nodesQ.isLoading ? (
        <div className="flex flex-col gap-2.5 py-2">
          <Skeleton className="h-8 w-44" />
          <Skeleton className="h-44 w-full" />
        </div>
      ) : nodesQ.isError ? (
        <ErrorState
          title="加载节点预览失败"
          message={nodesQ.error instanceof Error ? nodesQ.error.message : '请稍后重试'}
          onRetry={() => void nodesQ.refetch()}
        />
      ) : (
        <div className="flex flex-col gap-3">
          <Button size="sm" variant="outline" className="self-start" aria-expanded={expanded}
            disabled={edit.isPending || (!expanded && !removed.length)}
            onClick={() => { setExpanded(!expanded); setSelected([]) }}>
            已移除 {removed.length} 个 · {expanded ? '返回有效节点' : '展开查看'}
          </Button>
          <ExtSourceNodesTable key={String(expanded)} nodes={visible} maxHeightClass="max-h-[45vh]" edit={{
            restore: expanded, busy: edit.isPending,
            selected: new Set(selected.filter((k) => validKeys.has(k))),
            toggle: (keys, checked) => setSelected((prev) => toggleExtSelection(prev, keys, checked)),
            act: (keys) => expanded ? void submit(keys, true) : setConfirm(keys),
          }} />
        </div>
      )}
    </Dialog>
    <ConfirmDialog
      open={confirm.length > 0}
      onOpenChange={(next) => { if (!next) setConfirm([]) }}
      title={`删除 ${confirm.length} 个节点？`}
      description={`节点将从个人订阅和节点排序中移除，来源保留。${source?.kind === 'url' ? '刷新订阅后仍会排除这些节点。' : '手动内容将同步更新。'}可在「已移除」中恢复。`}
      confirmLabel="确认删除"
      loading={edit.isPending}
      onConfirm={() => void submit(confirm, false)}
    />
    </>
  )
}
