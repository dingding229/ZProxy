import { CheckCircle2, Code2, Info, XCircle } from 'lucide-react'
import type { SubPreviewNode, UserSubTarget } from '@/api/subscriptions'
import { cn } from '@/lib/utils'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'

export type PreviewFilter = 'all' | 'included' | 'filtered'

export function UserSubPreviewTab({
  targets,
  previewTarget,
  onPreviewTargetChange,
  previewFilter,
  onPreviewFilterChange,
  showRawContent,
  onToggleRawContent,
  isLoading,
  isError,
  error,
  onRetry,
  fallback,
  targetName,
  rawContent,
  previewNodes,
  visiblePreviewNodes,
  includedCount,
  filteredCount,
}: {
  targets: UserSubTarget[]
  previewTarget: string
  onPreviewTargetChange: (name: string) => void
  previewFilter: PreviewFilter
  onPreviewFilterChange: (v: PreviewFilter) => void
  showRawContent: boolean
  onToggleRawContent: () => void
  isLoading: boolean
  isError: boolean
  error: unknown
  onRetry: () => void
  fallback?: string
  targetName?: string
  rawContent?: string
  previewNodes: SubPreviewNode[]
  visiblePreviewNodes: SubPreviewNode[]
  includedCount: number
  filteredCount: number
}) {
  return (
    <div className="flex flex-col gap-3.5">
      {/* Preview Target Selector */}
      <div className="flex flex-wrap gap-1.5">
        {targets.map((t) => {
          const active = previewTarget === t.name
          return (
            <button
              key={t.name}
              type="button"
              onClick={() => onPreviewTargetChange(t.name)}
              className={cn(
                'inline-flex cursor-pointer items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[12px] transition-colors',
                !t.implemented && 'border-dashed',
                active
                  ? 'border-primary bg-primary-soft font-semibold text-primary-ink'
                  : 'border-border bg-background text-foreground-secondary hover:border-border-strong hover:bg-muted',
              )}
            >
              <span>{t.display_name}</span>
              {!t.implemented && (
                <span className="text-[10px] text-muted-foreground">回退 URI</span>
              )}
            </button>
          )
        })}
      </div>

      {isLoading ? (
        <div className="flex flex-col gap-2">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-32 w-full" />
        </div>
      ) : isError ? (
        <ErrorState
          title="加载订阅预览失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={onRetry}
        />
      ) : (
        <>
          {fallback && (
            <div className="flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2 text-[12px] text-primary-ink">
              <Info className="mt-0.5 size-4 shrink-0" />
              <span>
                目标格式 <code className="tabular-mono font-semibold">{previewTarget}</code> 暂未原生实现，已自动回退为{' '}
                <code className="tabular-mono font-semibold">{fallback}</code> 格式输出。
              </span>
            </div>
          )}

          {/* Summary & Filter Controls */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5">
            <div className="flex flex-wrap items-center gap-2 text-[12px]">
              <span className="text-muted-foreground">
                共展开 <strong className="tabular-mono text-foreground">{previewNodes.length}</strong> 个节点
              </span>
              <Badge variant="success" className="tabular-mono text-[11px]">
                包含 {includedCount}
              </Badge>
              {filteredCount > 0 && (
                <Badge variant="warning" className="tabular-mono text-[11px]">
                  过滤 {filteredCount}
                </Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <SegmentedControl
                value={previewFilter}
                onChange={onPreviewFilterChange}
                items={[
                  { value: 'all', label: '全部' },
                  { value: 'included', label: `已包含 (${includedCount})` },
                  { value: 'filtered', label: `已过滤 (${filteredCount})` },
                ]}
              />
              {rawContent !== undefined && (
                <Button variant="outline" size="xs" onClick={onToggleRawContent}>
                  <Code2 className="size-3.5" />
                  {showRawContent ? '隐藏原始内容' : '查看原始内容'}
                </Button>
              )}
            </div>
          </div>

          {/* Desktop Preview Table */}
          <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>节点名称</TableHead>
                  <TableHead>入口</TableHead>
                  <TableHead>协议</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>说明 / 过滤原因</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visiblePreviewNodes.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                      {previewNodes.length === 0
                        ? '该用户暂无可展开的启用节点（请检查服务器/入站启用状态与用户授权）'
                        : '当前筛选条件下没有匹配节点'}
                    </TableCell>
                  </TableRow>
                ) : (
                  visiblePreviewNodes.map((n, idx) => (
                    <TableRow
                      key={`${n.name}-${n.entry}-${idx}`}
                      className={!n.included ? 'bg-muted/30 opacity-80' : undefined}
                    >
                      <TableCell className="font-medium text-foreground">{n.name}</TableCell>
                      <TableCell className="whitespace-nowrap">
                        {n.entry === 'relay' ? (
                          <Badge variant="info" className="text-[11px]">
                            中转{n.relay_node ? ` · ${n.relay_node}` : ''}
                          </Badge>
                        ) : n.entry === 'external' ? (
                          <Badge variant="warning" className="text-[11px]">
                            外部{n.relay_node ? ` · ${n.relay_node}` : ''}
                          </Badge>
                        ) : (
                          <Badge className="text-[11px]">直连</Badge>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <ProtocolBadge protocol={n.protocol} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {n.included ? (
                          <span className="inline-flex items-center gap-1 text-[12px] font-medium text-success">
                            <CheckCircle2 className="size-3.5" />
                            已包含
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[12px] font-medium text-warning">
                            <XCircle className="size-3.5" />
                            已过滤
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="text-[12px] text-muted-foreground">
                        {n.reason || '—'}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>

          {/* Mobile Preview Cards */}
          <div className="flex flex-col gap-2 md:hidden">
            {visiblePreviewNodes.length === 0 ? (
              <div className="rounded-[8px] border border-border py-6 text-center text-[12px] text-muted-foreground">
                {previewNodes.length === 0 ? '暂无可展开的启用节点' : '没有匹配的节点'}
              </div>
            ) : (
              visiblePreviewNodes.map((n, idx) => (
                <div
                  key={`${n.name}-${n.entry}-${idx}`}
                  className={cn(
                    'flex flex-col gap-1.5 rounded-[8px] border border-border p-3',
                    !n.included ? 'bg-muted/40 opacity-85' : 'bg-card',
                  )}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-[13px] font-semibold text-foreground">{n.name}</span>
                    {n.included ? (
                      <Badge variant="success" className="shrink-0 text-[10px]">
                        已包含
                      </Badge>
                    ) : (
                      <Badge variant="warning" className="shrink-0 text-[10px]">
                        已过滤
                      </Badge>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <ProtocolBadge protocol={n.protocol} />
                    {n.entry === 'relay' ? (
                      <Badge variant="info" className="text-[10px]">
                        中转{n.relay_node ? ` · ${n.relay_node}` : ''}
                      </Badge>
                    ) : n.entry === 'external' ? (
                      <Badge variant="warning" className="text-[10px]">
                        外部{n.relay_node ? ` · ${n.relay_node}` : ''}
                      </Badge>
                    ) : (
                      <Badge className="text-[10px]">直连</Badge>
                    )}
                  </div>
                  {n.reason && (
                    <div className="text-[12px] text-muted-foreground">{n.reason}</div>
                  )}
                </div>
              ))
            )}
          </div>

          {/* Raw Output Preview */}
          {showRawContent && rawContent !== undefined && (
            <div className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/40 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-semibold text-foreground">
                  实际输出内容（target={targetName || previewTarget}）
                </span>
                <CopyButton value={rawContent} label="复制内容" />
              </div>
              <pre className="tabular-mono m-0 max-h-64 overflow-y-auto overflow-x-hidden whitespace-pre-wrap break-all rounded-[6px] border border-border bg-card p-3 text-[11px] leading-relaxed text-foreground">
                {rawContent || '（输出为空）'}
              </pre>
            </div>
          )}
        </>
      )}
    </div>
  )
}
