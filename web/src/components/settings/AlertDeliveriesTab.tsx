import { RefreshCw } from 'lucide-react'
import type { AlertDelivery, AlertRule } from '@/api/alerts'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ErrorState } from '@/components/ui/error-state'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'

function getErrMsg(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.message
  if (err instanceof Error) return err.message
  return fallback
}

export function AlertDeliveriesTab({
  status,
  event,
  offset,
  limit,
  rules,
  deliveries,
  total,
  isLoading,
  isFetching,
  isError,
  error,
  onStatusChange,
  onEventChange,
  onOffsetChange,
  onRefetch,
}: {
  status: string
  event: string
  offset: number
  limit: number
  rules: AlertRule[]
  deliveries: AlertDelivery[]
  total: number
  isLoading: boolean
  isFetching: boolean
  isError: boolean
  error: unknown
  onStatusChange: (v: string) => void
  onEventChange: (v: string) => void
  onOffsetChange: (v: number) => void
  onRefetch: () => void
}) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Select
            ariaLabel="筛选状态"
            value={status}
            onChange={(v) => {
              onStatusChange(v)
              onOffsetChange(0)
            }}
            options={[
              { value: '', label: '全部状态' },
              { value: 'sent', label: '成功' },
              { value: 'failed', label: '失败' },
            ]}
            className="w-[120px]"
          />
          <Select
            ariaLabel="筛选事件类型"
            value={event}
            onChange={(v) => {
              onEventChange(v)
              onOffsetChange(0)
            }}
            options={[
              { value: '', label: '全部事件' },
              { value: 'test', label: '测试消息' },
              ...rules.map((r) => ({ value: r.event_type, label: r.label })),
            ]}
            className="w-[190px]"
          />
        </div>
        <Button variant="outline" size="xs" onClick={onRefetch} disabled={isFetching}>
          <RefreshCw className={isFetching ? 'animate-spin' : ''} />
          刷新
        </Button>
      </div>

      {isLoading ? (
        <div className="flex flex-col gap-2">
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-12 w-full" />
        </div>
      ) : isError ? (
        <ErrorState
          title="加载发送历史失败"
          message={getErrMsg(error, '请稍后重试')}
          onRetry={onRefetch}
        />
      ) : deliveries.length === 0 ? (
        <div className="rounded-[8px] border border-dashed border-border py-8 text-center text-[13px] text-muted-foreground">
          暂无发送历史记录
        </div>
      ) : (
        <>
          <div className="overflow-x-auto rounded-[8px] border border-border">
            <table className="w-full border-collapse text-left text-[12.5px]">
              <thead>
                <tr className="border-b border-border bg-muted/40 text-muted-foreground">
                  <th className="px-3 py-2 font-medium">时间</th>
                  <th className="px-3 py-2 font-medium">事件</th>
                  <th className="px-3 py-2 font-medium">对象</th>
                  <th className="px-3 py-2 font-medium">渠道</th>
                  <th className="px-3 py-2 font-medium">状态</th>
                  <th className="px-3 py-2 font-medium">内容 / 错误</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.map((d) => (
                  <tr key={d.id} className="border-b border-border/60 last:border-b-0">
                    <td className="tabular-mono whitespace-nowrap px-3 py-2 text-muted-foreground">
                      {fmtTime(d.created_at, 'full')}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-medium text-foreground">
                      {d.event_type}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-foreground">
                      {d.subject_name || d.subject_id || '—'}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">
                      {d.channel_name} ({d.channel_type})
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <Badge variant={d.status === 'sent' ? 'success' : 'destructive'}>
                        {d.status === 'sent' ? '成功' : '失败'}
                        {d.attempts > 1 ? ` ×${d.attempts}` : ''}
                      </Badge>
                    </td>
                    <td className="max-w-[320px] truncate px-3 py-2 text-muted-foreground">
                      <span title={d.error || d.message}>{d.error || d.message}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {total > limit && (
            <div className="flex items-center justify-between text-[12px] text-muted-foreground">
              <span>
                共 {total} 条，当前第 {Math.floor(offset / limit) + 1} 页
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  variant="outline"
                  size="xs"
                  disabled={offset === 0}
                  onClick={() => onOffsetChange(Math.max(0, offset - limit))}
                >
                  上一页
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={offset + limit >= total}
                  onClick={() => onOffsetChange(offset + limit)}
                >
                  下一页
                </Button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
