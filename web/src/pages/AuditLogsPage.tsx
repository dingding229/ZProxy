import { useState } from 'react'
import { FileText, RefreshCw } from 'lucide-react'
import { useAuditLogs, type AuditLogItem } from '@/api/audit'
import { fmtTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'
import { Tabs } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { IpWithGeo } from '@/components/IpWithGeo'
import { EventsTab } from '@/components/logs/EventsTab'

function summarizeDetail(detail: Record<string, unknown>): string {
  const entries = Object.entries(detail ?? {})
  if (!entries.length) return '—'
  return entries.map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join(' · ')
}

export function AuditLogsPage() {
  const [tab, setTab] = useState<'audit' | 'events'>('audit')
  const [limit, setLimit] = useState(50)
  const [expandedId, setExpandedId] = useState<number | null>(null)
  const { data: logs = [], isLoading, isError, error, refetch, isFetching } = useAuditLogs(limit)

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">日志中心</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">管理员操作审计与套餐/安全系统事件</p>
        </div>
        {tab === 'audit' && (
          <Button variant="outline" onClick={() => void refetch()} disabled={isFetching}>
            <RefreshCw className={isFetching ? 'animate-spin' : ''} />
            刷新
          </Button>
        )}
      </div>

      <Tabs
        value={tab}
        onChange={(v) => setTab(v as 'audit' | 'events')}
        items={[
          { value: 'audit', label: '操作审计', badge: logs.length },
          { value: 'events', label: '系统事件' },
        ]}
      />

      {tab === 'events' ? (
        <EventsTab />
      ) : isLoading && logs.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            {[0, 1, 2, 3, 4].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : isError ? (
        <ErrorState
          title="加载审计日志失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={() => void refetch()}
        />
      ) : logs.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState icon={<FileText />} title="暂无操作审计记录" description="管理员登录、变更节点或入站后将自动记录在此。" />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[152px] whitespace-nowrap">时间</TableHead>
                  <TableHead className="w-[84px] whitespace-nowrap">操作者</TableHead>
                  <TableHead className="w-[138px] whitespace-nowrap">动作</TableHead>
                  <TableHead className="w-[140px]">目标</TableHead>
                  <TableHead>详情</TableHead>
                  <TableHead className="w-[188px]">来源 IP</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs.map((a: AuditLogItem) => {
                  const detailStr = summarizeDetail(a.detail)
                  const isExpanded = expandedId === a.id
                  return (
                    <TableRow
                      key={a.id}
                      className="cursor-pointer"
                      onClick={() => setExpandedId(isExpanded ? null : a.id)}
                    >
                      <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                        {fmtTime(a.created_at, 'full')}
                      </TableCell>
                      <TableCell className="tabular-mono">
                        <TruncateCell text={a.actor} />
                      </TableCell>
                      <TableCell>
                        <Badge className="max-w-full truncate">{a.action}</Badge>
                      </TableCell>
                      <TableCell className="font-semibold">
                        <TruncateCell text={a.target || '—'} />
                      </TableCell>
                      <TableCell>
                        <div
                          title={detailStr}
                          className={
                            isExpanded
                              ? 'tabular-mono text-[12px] text-muted-foreground break-all whitespace-pre-wrap'
                              : 'tabular-mono line-clamp-2 text-[12px] text-muted-foreground break-all'
                          }
                        >
                          {detailStr}
                        </div>
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        <IpWithGeo ip={a.ip} />
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {logs.map((a) => (
              <div key={a.id} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                <div className="flex items-center justify-between gap-2">
                  <strong className="min-w-0 truncate text-[13px]">{a.target || a.actor}</strong>
                  <Badge className="shrink-0">{a.action}</Badge>
                </div>
                <div className="tabular-mono line-clamp-2 text-[12px] text-foreground-secondary break-all">
                  {summarizeDetail(a.detail)}
                </div>
                <div className="tabular-mono flex flex-wrap items-center justify-between gap-1 text-[11px] text-muted-foreground">
                  <span className="inline-flex flex-wrap items-center gap-1">
                    <span>{a.actor} ·</span>
                    <IpWithGeo ip={a.ip} inline />
                  </span>
                  <span>{fmtTime(a.created_at, 'full')}</span>
                </div>
              </div>
            ))}
          </div>

          {logs.length >= limit && (
            <div className="border-t border-border p-3 text-center">
              <Button variant="outline" size="sm" onClick={() => setLimit((v) => v + 50)}>
                加载更多
              </Button>
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
