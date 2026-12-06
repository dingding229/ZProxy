import { useInfiniteQuery } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { api } from '@/lib/api'
import { formatFullTime, formatRelativeTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const PAGE_SIZE = 50

export function AuditLogsPage() {
  const query = useInfiniteQuery({
    queryKey: ['audit-logs'],
    queryFn: ({ pageParam }) => api.listAuditLogs(PAGE_SIZE, pageParam),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (lastPage) => {
      if (lastPage.logs.length < PAGE_SIZE) return undefined
      return lastPage.logs[lastPage.logs.length - 1]?.id
    },
  })

  const logs = query.data?.pages.flatMap((p) => p.logs) ?? []

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">审计日志</h1>
          <p className="text-sm text-muted-foreground">按时间倒序记录管理操作与 Agent 连接事件</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void query.refetch()} disabled={query.isFetching}>
          <RefreshCw className={`h-4 w-4 ${query.isFetching ? 'animate-spin' : ''}`} />
          刷新
        </Button>
      </div>

      <Card>
        <CardContent className="p-0">
          {query.isLoading ? (
            <div className="py-12 text-center text-sm text-muted-foreground">正在加载审计日志...</div>
          ) : logs.length === 0 ? (
            <div className="py-12 text-center text-sm text-muted-foreground">暂无审计记录</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>时间</TableHead>
                  <TableHead>操作者</TableHead>
                  <TableHead>动作</TableHead>
                  <TableHead>目标</TableHead>
                  <TableHead>来源 IP</TableHead>
                  <TableHead>详情</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs.map((item) => {
                  const detailStr =
                    item.detail && Object.keys(item.detail).length > 0 ? JSON.stringify(item.detail) : '-'
                  return (
                    <TableRow key={item.id}>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        <span title={formatFullTime(item.created_at)}>
                          {formatRelativeTime(item.created_at)}
                        </span>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-medium">
                        <Badge variant={item.actor === 'system' ? 'secondary' : 'outline'}>
                          {item.actor}
                        </Badge>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">{item.action}</TableCell>
                      <TableCell className="whitespace-nowrap">{item.target || '-'}</TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs text-muted-foreground">
                        {item.ip || '-'}
                      </TableCell>
                      <TableCell className="max-w-xs truncate font-mono text-xs text-muted-foreground" title={detailStr}>
                        {detailStr}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {query.hasNextPage && (
        <div className="flex justify-center">
          <Button
            variant="outline"
            onClick={() => void query.fetchNextPage()}
            disabled={query.isFetchingNextPage}
          >
            {query.isFetchingNextPage ? '加载中...' : '加载更多'}
          </Button>
        </div>
      )}
    </div>
  )
}
