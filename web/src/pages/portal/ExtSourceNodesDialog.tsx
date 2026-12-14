import { usePortalExtSourceNodes, type ExtSourceItem } from '@/api/extSources'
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

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose()
      }}
      wide
      title={source ? `解析节点预览 · ${source.name}` : '解析节点预览'}
      description={
        source
          ? `${source.kind === 'url' ? `订阅链接${source.url_host ? `（${source.url_host}）` : ''}` : '手动节点'} · 有效 ${source.node_count} 个${source.skipped_count > 0 ? `，跳过 ${source.skipped_count} 个` : ''}`
          : undefined
      }
      footer={
        <Button variant="outline" onClick={onClose}>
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
        <ExtSourceNodesTable nodes={nodesQ.data ?? []} maxHeightClass="max-h-[420px]" />
      )}
    </Dialog>
  )
}
