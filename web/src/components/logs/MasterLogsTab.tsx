import { useEffect, useState } from 'react'
import { Download, FileText, RefreshCw, Search } from 'lucide-react'
import { masterLogsDownloadURL, useMasterLogs, type MasterLogLine } from '@/api/systemLogs'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { buttonVariants } from '@/components/ui/button-variants'
import { Card, CardContent } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'

function levelBadgeVariant(level?: string): 'destructive' | 'warning' | 'info' | 'default' {
  switch ((level ?? '').toLowerCase()) {
    case 'error':
      return 'destructive'
    case 'warn':
    case 'warning':
      return 'warning'
    case 'debug':
      return 'info'
    default:
      return 'default'
  }
}

function formatLogFields(fields?: Record<string, unknown>): string {
  if (!fields) return ''
  return Object.entries(fields)
    .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
    .join(' ')
}

export function MasterLogsTab() {
  const [level, setLevel] = useState('all')
  const [keyword, setKeyword] = useState('')
  const [requestId, setRequestId] = useState('')
  const [debouncedKeyword, setDebouncedKeyword] = useState('')
  const [debouncedRequestId, setDebouncedRequestId] = useState('')
  const [limit, setLimit] = useState(500)
  const [autoRefresh, setAutoRefresh] = useState(false)

  useEffect(() => {
    const t = window.setTimeout(() => {
      setDebouncedKeyword(keyword)
      setDebouncedRequestId(requestId)
    }, 300)
    return () => window.clearTimeout(t)
  }, [keyword, requestId])

  const queryParams = {
    level,
    q: debouncedKeyword,
    request_id: debouncedRequestId,
    limit,
  }
  const { data, isLoading, isError, error, refetch, isFetching } = useMasterLogs(
    queryParams,
    autoRefresh,
  )

  const items: MasterLogLine[] = data?.items ?? []

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2 p-3.5">
          <div className="relative min-w-[180px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="按关键字过滤…"
              className="pl-8"
            />
          </div>
          <Input
            value={requestId}
            onChange={(e) => setRequestId(e.target.value)}
            placeholder="请求编号"
            className="w-[136px] shrink-0 font-mono"
          />
          <Select
            ariaLabel="日志级别"
            value={level}
            onChange={setLevel}
            className="w-[132px] shrink-0"
            options={[
              { value: 'all', label: '全部级别' },
              { value: 'error', label: 'ERROR' },
              { value: 'warn', label: 'WARN' },
              { value: 'info', label: 'INFO' },
              { value: 'debug', label: 'DEBUG' },
            ]}
          />
          <Select
            ariaLabel="行数上限"
            value={String(limit)}
            onChange={(v) => setLimit(Number(v))}
            className="w-[132px] shrink-0"
            options={[
              { value: '200', label: '200 行' },
              { value: '500', label: '500 行' },
              { value: '1000', label: '1000 行' },
            ]}
          />
          <label className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
            <Switch checked={autoRefresh} onChange={setAutoRefresh} ariaLabel="实时刷新" />
            实时刷新
          </label>
          <div className="flex shrink-0 items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={isFetching ? 'animate-spin' : ''} />
              刷新
            </Button>
            <a
              href={masterLogsDownloadURL(queryParams)}
              download="master.log"
              className={buttonVariants({ variant: 'outline', size: 'sm' })}
            >
              <Download className="size-3.5" />
              下载
            </a>
          </div>
        </CardContent>
      </Card>

      {isLoading && items.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-2.5 p-4">
            {[0, 1, 2, 3, 4].map((i) => (
              <Skeleton key={i} className="h-7 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : isError ? (
        <ErrorState
          title="读取主控日志失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={() => void refetch()}
        />
      ) : items.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<FileText />}
              title="暂无匹配的主控日志"
              description="尝试放宽筛选条件，或稍后点击刷新。"
            />
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5 text-xs text-muted-foreground">
            <span>
              显示最近 {items.length} 条（匹配 {data?.total ?? items.length} 条）
            </span>
            {data?.log_level && (
              <Badge variant={data.log_level === 'debug' ? 'info' : 'default'}>
                当前级别：{data.log_level.toUpperCase()}
              </Badge>
            )}
          </div>
          <div className="max-h-[600px] overflow-auto divide-y divide-border/60 font-mono text-[12px]">
            {items.map((line, idx) => (
              <div
                key={idx}
                className="flex flex-col gap-1 px-3.5 py-2 hover:bg-muted/30 sm:flex-row sm:items-baseline sm:gap-2.5"
              >
                <div className="flex shrink-0 items-center gap-2">
                  {line.time && (
                    <span className="tabular-mono text-[11px] text-muted-foreground">
                      {line.time.replace('T', ' ').slice(0, 19)}
                    </span>
                  )}
                  {line.level && (
                    <Badge variant={levelBadgeVariant(line.level)} className="px-1.5 py-0 text-[10.5px]">
                      {line.level.toUpperCase()}
                    </Badge>
                  )}
                </div>
                <div className="min-w-0 flex-1 break-all">
                  <span className="font-medium text-foreground">{line.msg || '—'}</span>
                  {line.fields && (
                    <span className="ml-2 text-[11.5px] text-muted-foreground">
                      {formatLogFields(line.fields)}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  )
}
