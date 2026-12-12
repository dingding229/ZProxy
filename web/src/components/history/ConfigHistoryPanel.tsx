import { useMemo, useState } from 'react'
import { ArrowRight, Diff, History, RefreshCw, RotateCcw } from 'lucide-react'
import { toast } from 'sonner'
import {
  useConfigHistoryDetail,
  useConfigHistoryList,
  useConfigHistoryTypes,
  useRollbackConfigHistory,
  type ConfigHistoryFilter,
  type ConfigHistoryItem,
  type JSONDiffEntry,
} from '@/api/configHistory'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { useUrlIntParam, useUrlParam, useUrlSearchParam } from '@/lib/useUrlParams'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Dialog } from '@/components/ui/dialog'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Select } from '@/components/ui/select'
import { Input } from '@/components/ui/input'
import { IpWithGeo } from '@/components/IpWithGeo'

const ACTION_LABEL: Record<string, string> = {
  create: '创建',
  update: '修改',
  delete: '删除',
  rollback: '回滚',
}

function actionBadgeVariant(action: string): 'default' | 'success' | 'warning' | 'destructive' | 'info' {
  switch (action) {
    case 'create':
      return 'success'
    case 'delete':
      return 'destructive'
    case 'rollback':
      return 'warning'
    default:
      return 'info'
  }
}

function formatDiffValue(v: unknown): string {
  if (v === undefined) return '—'
  if (v === null) return 'null'
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  try {
    return JSON.stringify(v)
  } catch {
    return String(v)
  }
}

function DiffRow({ entry }: { entry: JSONDiffEntry }) {
  const toneClass =
    entry.kind === 'added'
      ? 'bg-success-soft border-success-border'
      : entry.kind === 'removed'
        ? 'bg-destructive-soft border-destructive-border'
        : 'bg-warning-soft border-warning-border'
  const badgeVariant =
    entry.kind === 'added' ? 'success' : entry.kind === 'removed' ? 'destructive' : 'warning'
  const kindLabel =
    entry.kind === 'added' ? '新增' : entry.kind === 'removed' ? '删除' : '变更'

  return (
    <div className={`rounded-[8px] border p-2.5 text-[12px] ${toneClass}`}>
      <div className="mb-1.5 flex flex-wrap items-center gap-2">
        <Badge variant={badgeVariant}>{kindLabel}</Badge>
        <code className="tabular-mono font-semibold text-foreground">{entry.path}</code>
      </div>
      {entry.kind === 'added' ? (
        <div className="tabular-mono break-all text-success">
          + {formatDiffValue(entry.after)}
        </div>
      ) : entry.kind === 'removed' ? (
        <div className="tabular-mono break-all text-destructive">
          - {formatDiffValue(entry.before)}
        </div>
      ) : (
        <div className="flex flex-col gap-1 sm:flex-row sm:items-start sm:gap-2">
          <div className="tabular-mono min-w-0 flex-1 break-all rounded bg-destructive-soft px-2 py-1 text-destructive">
            {formatDiffValue(entry.before)}
          </div>
          <ArrowRight className="mt-1 hidden h-3.5 w-3.5 shrink-0 text-muted-foreground sm:block" />
          <div className="tabular-mono min-w-0 flex-1 break-all rounded bg-success-soft px-2 py-1 text-success">
            {formatDiffValue(entry.after)}
          </div>
        </div>
      )}
    </div>
  )
}

export interface ConfigHistoryPanelProps {
  /** 固定对象类型（对象详情页嵌入时传入） */
  objectType?: string
  /** 固定对象 ID（对象详情页嵌入时传入） */
  objectId?: string
  /** 是否显示顶部筛选栏（默认全局模式显示，单对象模式可精简） */
  compact?: boolean
}

export function ConfigHistoryPanel({
  objectType,
  objectId,
  compact = false,
}: ConfigHistoryPanelProps) {
  const [urlType, setUrlType] = useUrlParam('type', '')
  const [urlAction, setUrlAction] = useUrlParam<string>('action', '', [
    '',
    'create',
    'update',
    'delete',
    'rollback',
  ])
  const [urlObjId, setUrlObjId, objIdIme] = useUrlSearchParam('obj')
  const [urlLimit, setUrlLimit] = useUrlIntParam('limit', 50, 10)

  const [localType, setLocalType] = useState(objectType ?? '')
  const [localAction, setLocalAction] = useState('')
  const [localObjId, setLocalObjId] = useState(objectId ?? '')
  const [localLimit, setLocalLimit] = useState(30)

  const selectedType = compact ? localType : urlType
  const setSelectedType = compact ? setLocalType : setUrlType
  const selectedAction = compact ? localAction : urlAction
  const setSelectedAction = compact ? setLocalAction : setUrlAction
  const searchObjectId = compact ? localObjId : urlObjId
  const setSearchObjectId = compact ? setLocalObjId : setUrlObjId
  const limit = compact ? localLimit : urlLimit
  const setLimit = compact ? setLocalLimit : setUrlLimit
  const [detailId, setDetailId] = useState<number | null>(null)
  const [showRawJson, setShowRawJson] = useState(false)
  const [rollbackTarget, setRollbackTarget] = useState<{
    item: ConfigHistoryItem
    target: 'before' | 'after'
  } | null>(null)

  const typesQ = useConfigHistoryTypes()
  const filter = useMemo<ConfigHistoryFilter>(
    () => ({
      object_type: objectType || selectedType || undefined,
      object_id: objectId || searchObjectId.trim() || undefined,
      action: selectedAction || undefined,
      limit,
    }),
    [objectType, selectedType, objectId, searchObjectId, selectedAction, limit],
  )

  const listQ = useConfigHistoryList(filter)
  const detailQ = useConfigHistoryDetail(detailId)
  const rollbackMut = useRollbackConfigHistory()

  const items = listQ.data?.items ?? []
  const hasMore = listQ.data?.has_more ?? false
  const types = typesQ.data ?? []

  const handleConfirmRollback = async () => {
    if (!rollbackTarget) return
    try {
      const res = await rollbackMut.mutateAsync({
        id: rollbackTarget.item.id,
        target: rollbackTarget.target,
      })
      toast.success(
        res.message ||
          (res.recreated
            ? `已回滚并重建对象（新 ID：${res.object_id}）`
            : '配置已回滚并生效'),
      )
      setRollbackTarget(null)
      setDetailId(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '回滚失败')
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border bg-card px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            {!objectType && (
              <Select
                aria-label="筛选对象类型"
                value={selectedType}
                onChange={(v) => {
                  setSelectedType(v)
                  setLimit(compact ? 30 : 50)
                }}
                className="w-[140px]"
                options={[
                  { value: '', label: '全部类型' },
                  ...types.map((t) => ({ value: t.type, label: t.label })),
                ]}
              />
            )}
            <Select
              aria-label="筛选操作类型"
              value={selectedAction}
              onChange={(v) => {
                setSelectedAction(v)
                setLimit(compact ? 30 : 50)
              }}
              className="w-[120px]"
              options={[
                { value: '', label: '全部操作' },
                { value: 'create', label: '创建' },
                { value: 'update', label: '修改' },
                { value: 'delete', label: '删除' },
                { value: 'rollback', label: '回滚' },
              ]}
            />
            {!objectId && !compact && (
              <Input
                aria-label="按对象 ID 筛选"
                placeholder="对象 ID（可选）"
                value={searchObjectId}
                onChange={(e) => {
                  setSearchObjectId(e.target.value)
                  setLimit(compact ? 30 : 50)
                }}
                {...(compact ? {} : objIdIme)}
                className="w-full sm:w-[140px]"
              />
            )}
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void listQ.refetch()}
            disabled={listQ.isFetching}
          >
            <RefreshCw className={listQ.isFetching ? 'animate-spin' : ''} />
            刷新
          </Button>
        </div>

        {listQ.isLoading && items.length === 0 ? (
          <CardContent className="flex flex-col gap-3">
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        ) : listQ.isError ? (
          <CardContent>
            <ErrorState
              title="加载变更历史失败"
              message={listQ.error instanceof Error ? listQ.error.message : '请稍后重试'}
              onRetry={() => void listQ.refetch()}
            />
          </CardContent>
        ) : items.length === 0 ? (
          <CardContent className="p-0">
            <EmptyState
              icon={<History />}
              title="暂无配置变更记录"
              description="创建、修改或删除配置后将自动记录快照，并支持一键对比与回滚。"
            />
          </CardContent>
        ) : (
          <>
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[152px] whitespace-nowrap">时间</TableHead>
                  {!objectType && <TableHead className="w-[96px]">对象类型</TableHead>}
                  {!objectId && <TableHead className="w-[180px]">对象</TableHead>}
                  <TableHead className="w-[92px]">操作</TableHead>
                  <TableHead className="w-[96px]">操作者</TableHead>
                  <TableHead className="w-[168px]">来源 IP</TableHead>
                  <TableHead className="w-[190px] text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((it) => {
                  const canRollbackBefore = Boolean(it.before)
                  const canRollbackAfter = Boolean(it.after)
                  return (
                    <TableRow key={it.id}>
                      <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                        {fmtTime(it.created_at, 'full')}
                      </TableCell>
                      {!objectType && (
                        <TableCell>
                          <Badge>{it.object_label || it.object_type}</Badge>
                        </TableCell>
                      )}
                      {!objectId && (
                        <TableCell>
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="font-medium truncate">
                              <TruncateCell text={it.object_name || `#${it.object_id}`} />
                            </span>
                            <span className="tabular-mono text-[11px] text-muted-foreground shrink-0">
                              #{it.object_id}
                            </span>
                          </div>
                        </TableCell>
                      )}
                      <TableCell>
                        <div className="flex items-center gap-1">
                          <Badge variant={actionBadgeVariant(it.action)}>
                            {ACTION_LABEL[it.action] ?? it.action}
                          </Badge>
                          {it.rollback_of ? (
                            <span className="tabular-mono text-[11px] text-muted-foreground">
                              ← #{it.rollback_of}
                            </span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="tabular-mono text-[12px]">
                        <TruncateCell text={it.actor || 'system'} />
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        <IpWithGeo ip={it.ip} />
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setShowRawJson(false)
                              setDetailId(it.id)
                            }}
                          >
                            <Diff className="h-3.5 w-3.5" />
                            差异
                          </Button>
                          {canRollbackBefore ? (
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => setRollbackTarget({ item: it, target: 'before' })}
                            >
                              <RotateCcw className="h-3.5 w-3.5" />
                              回滚
                            </Button>
                          ) : canRollbackAfter ? (
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => setRollbackTarget({ item: it, target: 'after' })}
                            >
                              <RotateCcw className="h-3.5 w-3.5" />
                              恢复
                            </Button>
                          ) : null}
                        </div>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {items.map((it) => (
              <div key={it.id} className="flex flex-col gap-2 rounded-[10px] border border-border p-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <Badge>{it.object_label || it.object_type}</Badge>
                    <strong className="truncate text-[13px]">
                      {it.object_name || `#${it.object_id}`}
                    </strong>
                  </div>
                  <Badge variant={actionBadgeVariant(it.action)}>
                    {ACTION_LABEL[it.action] ?? it.action}
                  </Badge>
                </div>
                <div className="tabular-mono flex flex-wrap items-center justify-between gap-1 text-[11px] text-muted-foreground">
                  <span>{it.actor || 'system'}</span>
                  <span>{fmtTime(it.created_at, 'full')}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setShowRawJson(false)
                      setDetailId(it.id)
                    }}
                  >
                    <Diff className="h-3.5 w-3.5" />
                    查看差异
                  </Button>
                  {it.before ? (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setRollbackTarget({ item: it, target: 'before' })}
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      回滚到变更前
                    </Button>
                  ) : it.after ? (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setRollbackTarget({ item: it, target: 'after' })}
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      恢复
                    </Button>
                  ) : null}
                </div>
              </div>
            ))}
          </div>

          {hasMore && (
            <div className="border-t border-border p-3 text-center">
              <Button variant="outline" size="sm" onClick={() => setLimit((v) => v + 50)}>
                加载更多
              </Button>
            </div>
          )}
          </>
        )}
      </Card>

      {/* Diff 详情弹窗 */}
      <Dialog
        open={detailId !== null}
        onOpenChange={(open) => {
          if (!open) setDetailId(null)
        }}
        wide
        title={
          detailQ.data
            ? `变更详情 #${detailQ.data.item.id} · ${detailQ.data.item.object_label || detailQ.data.item.object_type} ${detailQ.data.item.object_name || `#${detailQ.data.item.object_id}`}`
            : '变更详情'
        }
        description={
          detailQ.data
            ? `${ACTION_LABEL[detailQ.data.item.action] ?? detailQ.data.item.action} · 操作者 ${detailQ.data.item.actor || 'system'} · ${fmtTime(detailQ.data.item.created_at, 'full')}`
            : undefined
        }
        footer={
          detailQ.data ? (
            <div className="flex flex-wrap items-center justify-between gap-2 w-full">
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setShowRawJson((v) => !v)}
              >
                {showRawJson ? '隐藏原始 JSON' : '查看原始 JSON'}
              </Button>
              <div className="flex items-center gap-2">
                {Boolean(detailQ.data.item.before) && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      setRollbackTarget({ item: detailQ.data!.item, target: 'before' })
                    }
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    回滚到变更前
                  </Button>
                )}
                {Boolean(detailQ.data.item.after) && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      setRollbackTarget({ item: detailQ.data!.item, target: 'after' })
                    }
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    回滚到变更后
                  </Button>
                )}
                <Button variant="outline" size="sm" onClick={() => setDetailId(null)}>
                  关闭
                </Button>
              </div>
            </div>
          ) : undefined
        }
      >
        {detailQ.isLoading ? (
          <div className="flex flex-col gap-2">
            <Skeleton className="h-12 w-full" />
            <Skeleton className="h-12 w-full" />
          </div>
        ) : detailQ.isError ? (
          <ErrorState
            title="加载差异失败"
            message={detailQ.error instanceof Error ? detailQ.error.message : '请稍后重试'}
            onRetry={() => void detailQ.refetch()}
          />
        ) : detailQ.data ? (
          <div className="flex flex-col gap-3 max-h-[60vh] overflow-y-auto pr-1">
            {detailQ.data.diff.length === 0 ? (
              <div className="py-6 text-center text-[13px] text-muted-foreground">
                变更前后无字段差异
              </div>
            ) : (
              detailQ.data.diff.map((d) => <DiffRow key={d.path} entry={d} />)
            )}
            {showRawJson && (
              <div className="grid grid-cols-1 gap-2 pt-2 border-t border-border md:grid-cols-2">
                <div>
                  <div className="mb-1 text-[11px] font-semibold text-muted-foreground">
                    变更前快照
                  </div>
                  <pre className="tabular-mono max-h-56 overflow-auto rounded-[8px] border border-border bg-muted/40 p-2.5 text-[11px]">
                    {detailQ.data.item.before
                      ? JSON.stringify(detailQ.data.item.before, null, 2)
                      : 'null'}
                  </pre>
                </div>
                <div>
                  <div className="mb-1 text-[11px] font-semibold text-muted-foreground">
                    变更后快照
                  </div>
                  <pre className="tabular-mono max-h-56 overflow-auto rounded-[8px] border border-border bg-muted/40 p-2.5 text-[11px]">
                    {detailQ.data.item.after
                      ? JSON.stringify(detailQ.data.item.after, null, 2)
                      : 'null'}
                  </pre>
                </div>
              </div>
            )}
          </div>
        ) : null}
      </Dialog>

      {/* 回滚二次确认弹窗 */}
      <ConfirmDialog
        open={rollbackTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRollbackTarget(null)
        }}
        onConfirm={() => void handleConfirmRollback()}
        title="确认回滚配置"
        description={
          rollbackTarget
            ? `确定将 ${rollbackTarget.item.object_label || rollbackTarget.item.object_type}「${rollbackTarget.item.object_name || `#${rollbackTarget.item.object_id}`}」回滚到记录 #${rollbackTarget.item.id} 的${rollbackTarget.target === 'before' ? '变更前' : '变更后'}状态吗？回滚将执行完整的冲突与引用校验，敏感密钥保留当前值；若对象已被删除将自动重建（新 ID），且回滚操作本身会写入一条新的历史记录。`
            : ''
        }
        confirmLabel="确认回滚"
        loading={rollbackMut.isPending}
      />
    </div>
  )
}
