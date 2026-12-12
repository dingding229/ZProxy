import { Activity, RefreshCw } from 'lucide-react'
import { useWatchdogTasks, type WatchdogTaskItem } from '@/api/systemLogs'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

function renderTaskBadge(t: WatchdogTaskItem) {
  if (t.stalled) return <Badge variant="destructive">卡死</Badge>
  if (t.running) return <Badge variant="info">运行中</Badge>
  if (t.last_error) return <Badge variant="warning">异常</Badge>
  if (t.last_finish_at === 0) return <Badge variant="default">等待执行</Badge>
  return <Badge variant="success">正常</Badge>
}

function fmtMinuteTime(ts: number): string {
  if (!ts) return '—'
  const d = new Date(ts * 1000)
  const now = new Date()
  const pad = (n: number) => String(n).padStart(2, '0')
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`
  if (
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate()
  ) {
    return hm
  }
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hm}`
}

function formatDurationMs(ms: number): string {
  if (!ms) return '—'
  if (ms < 1000) return `${ms} ms`
  return `${(ms / 1000).toFixed(2)} s`
}

export function BackgroundTasksTab() {
  const { data, isLoading, isError, error, refetch, isFetching } = useWatchdogTasks()
  const items = data?.items ?? []

  if (isLoading && items.length === 0) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3 p-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </CardContent>
      </Card>
    )
  }

  if (isError) {
    return (
      <ErrorState
        title="加载后台任务状态失败"
        message={error instanceof Error ? error.message : '请稍后重试'}
        onRetry={() => void refetch()}
      />
    )
  }

  if (items.length === 0) {
    return (
      <Card>
        <CardContent className="p-0">
          <EmptyState icon={<Activity />} title="暂无已登记的后台任务" />
        </CardContent>
      </Card>
    )
  }

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
        <span className="text-[13px] font-medium text-foreground">
          共 {items.length} 个受监控后台任务
        </span>
        <Button variant="outline" size="sm" onClick={() => void refetch()} disabled={isFetching}>
          <RefreshCw className={isFetching ? 'animate-spin' : ''} />
          刷新
        </Button>
      </div>

      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>任务</TableHead>
              <TableHead className="w-[96px]">状态</TableHead>
              <TableHead className="w-[152px]">上次完成</TableHead>
              <TableHead className="w-[96px] text-right">耗时</TableHead>
              <TableHead className="w-[110px] text-right">执行/错误</TableHead>
              <TableHead>上次错误</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((t) => (
              <TableRow key={t.name}>
                <TableCell>
                  <div className="font-medium text-foreground">{t.label}</div>
                  <div className="font-mono text-[11.5px] text-muted-foreground">{t.name}</div>
                </TableCell>
                <TableCell>{renderTaskBadge(t)}</TableCell>
                <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                  {t.last_finish_at > 0 ? fmtTime(t.last_finish_at, 'full') : '—'}
                </TableCell>
                <TableCell className="tabular-mono text-right text-[12.5px]">
                  {formatDurationMs(t.last_duration_ms)}
                </TableCell>
                <TableCell className="tabular-mono text-right text-[12.5px]">
                  {t.run_count} / {t.error_count}
                </TableCell>
                <TableCell className="text-[12px] text-muted-foreground break-all">
                  {t.last_error || '—'}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
        {items.map((t) => (
          <div key={t.name} className="rounded-lg border border-border bg-card p-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="text-[13px] font-medium text-foreground">{t.label}</div>
                <div className="font-mono text-[11px] text-muted-foreground">{t.name}</div>
              </div>
              {renderTaskBadge(t)}
            </div>
            <div className="mt-2 flex flex-wrap justify-between gap-1 text-[11.5px] text-muted-foreground">
              <span className="tabular-mono">
                上次：{t.last_finish_at > 0 ? fmtMinuteTime(t.last_finish_at) : '—'}
              </span>
              <span className="tabular-mono">耗时：{formatDurationMs(t.last_duration_ms)}</span>
            </div>
            {t.last_error && (
              <div className="mt-1.5 rounded bg-destructive-soft px-2 py-1 font-mono text-[11px] text-destructive break-all">
                {t.last_error}
              </div>
            )}
          </div>
        ))}
      </div>
    </Card>
  )
}
