import { useState } from 'react'
import { useRouterState } from '@tanstack/react-router'
import { Download, FileText, RefreshCw } from 'lucide-react'
import { useAuditLogs, type AuditLogItem } from '@/api/audit'
import { diagnosticsDownloadURL, useErrorLogsSummary } from '@/api/systemLogs'
import { formatAuditActionLabel } from '@/lib/audit'
import { fmtTime } from '@/lib/format'
import { formatShortUA } from '@/lib/ua'
import { useUrlIntParam, useUrlParam } from '@/lib/useUrlParams'
import { Button } from '@/components/ui/button'
import { buttonVariants } from '@/components/ui/button-variants'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'
import { Tabs } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { IpWithGeo } from '@/components/IpWithGeo'
import { EventsTab } from '@/components/logs/EventsTab'
import { IssuesTab } from '@/components/logs/IssuesTab'
import { MasterLogsTab } from '@/components/logs/MasterLogsTab'
import { AgentLogsTab } from '@/components/logs/AgentLogsTab'
import { BackgroundTasksTab } from '@/components/logs/BackgroundTasksTab'

type LogCenterTab = 'issues' | 'master' | 'agent' | 'tasks' | 'audit' | 'events'

const VALID_TABS = ['issues', 'master', 'agent', 'tasks', 'audit', 'events'] as const

function formatActionLabel(action: string): string {
  return formatAuditActionLabel(action)
}

function formatActorLabel(actor: string): string {
  if (!actor) return 'system'
  if (actor.startsWith('portal:')) return `门户 · ${actor.slice(7)}`
  if (actor === 'system') return '系统'
  return actor
}

function summarizeDetail(detail: Record<string, unknown>, expanded = false): string {
  const entries = Object.entries(detail ?? {})
  if (!entries.length) return '—'
  return entries
    .map(([k, v]) => {
      const raw = typeof v === 'object' ? JSON.stringify(v) : String(v)
      const val = !expanded && (k === 'ua' || k === 'user_agent') ? formatShortUA(raw) : raw
      return `${k}=${val}`
    })
    .join(' · ')
}

export function AuditLogsPage() {
  const pathname = useRouterState({ select: (s) => s.location.pathname })
  const defaultTab: LogCenterTab = pathname.endsWith('/audit') ? 'audit' : 'issues'
  const [tab, setTab] = useUrlParam<LogCenterTab>('tab', defaultTab, VALID_TABS)
  const [limit, setLimit] = useUrlIntParam('limit', 50, 20)
  const [expandedId, setExpandedId] = useState<number | null>(null)
  const { data: logs = [], isLoading, isError, error, refetch, isFetching } = useAuditLogs(
    limit,
    undefined,
    { enabled: tab === 'audit' },
  )
  const { data: summary } = useErrorLogsSummary()
  const unresolvedErrors = summary?.unresolved_errors ?? 0

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">日志中心</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            运行问题聚合、主控与节点实时日志、后台任务状态与操作审计记录
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {tab === 'audit' && (
            <Button variant="outline" onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={isFetching ? 'animate-spin' : ''} />
              刷新
            </Button>
          )}
          <a
            href={diagnosticsDownloadURL()}
            download
            className={buttonVariants({ variant: 'outline' })}
          >
            <Download className="size-3.5" />
            下载诊断包
          </a>
        </div>
      </div>

      <div data-allow-h-scroll className="-mx-1 overflow-x-auto px-1 [scrollbar-width:none]">
        <Tabs
          value={tab}
          onChange={setTab}
          className="flex-nowrap"
          items={[
            {
              value: 'issues',
              label: '运行问题',
              badge: unresolvedErrors > 0 ? unresolvedErrors : undefined,
            },
            { value: 'master', label: '主控日志' },
            { value: 'agent', label: '节点日志' },
            { value: 'tasks', label: '后台任务' },
            { value: 'audit', label: '操作记录' },
            { value: 'events', label: '系统事件' },
          ]}
        />
      </div>

      {tab === 'issues' ? (
        <IssuesTab />
      ) : tab === 'master' ? (
        <MasterLogsTab />
      ) : tab === 'agent' ? (
        <AgentLogsTab />
      ) : tab === 'tasks' ? (
        <BackgroundTasksTab />
      ) : tab === 'events' ? (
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
            <EmptyState icon={<FileText />} title="暂无操作记录" description="管理员登录、变更节点或入站后将自动记录在此。" />
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
            <span className="text-[13px] font-medium text-foreground">
              最近 {logs.length} 条操作记录
            </span>
            <span className="text-[12px] text-muted-foreground">点击任意行可展开/收起完整详情</span>
          </div>
          <div className="hidden md:block">
            <Table className="table-fixed">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[152px] whitespace-nowrap">时间</TableHead>
                  <TableHead className="w-[132px] whitespace-nowrap">操作者</TableHead>
                  <TableHead className="w-[176px] min-w-[168px] whitespace-nowrap">动作</TableHead>
                  <TableHead className="w-[160px] min-w-[140px]">目标</TableHead>
                  <TableHead>详情</TableHead>
                  <TableHead className="w-[188px]">来源 IP</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs.map((a: AuditLogItem) => {
                  const fullDetailStr = summarizeDetail(a.detail, true)
                  const shortDetailStr = summarizeDetail(a.detail, false)
                  const isExpanded = expandedId === a.id
                  const actionLabel = formatActionLabel(a.action)
                  const actionTitle =
                    actionLabel !== a.action ? `${actionLabel} (${a.action})` : a.action
                  return (
                    <TableRow
                      key={a.id}
                      className="cursor-pointer"
                      onClick={() => setExpandedId(isExpanded ? null : a.id)}
                    >
                      <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                        {fmtTime(a.created_at, 'full')}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-[12.5px]" title={a.actor}>
                        <TruncateCell text={formatActorLabel(a.actor)} />
                      </TableCell>
                      <TableCell className="overflow-hidden whitespace-nowrap">
                        <Badge
                          title={actionTitle}
                          className="max-w-full overflow-hidden"
                        >
                          <span className="truncate">{actionLabel}</span>
                        </Badge>
                      </TableCell>
                      <TableCell className="overflow-hidden font-semibold">
                        <TruncateCell text={a.target || '—'} />
                      </TableCell>
                      <TableCell className="overflow-hidden">
                        <div
                          title={fullDetailStr}
                          className={
                            isExpanded
                              ? 'tabular-mono text-[12px] text-muted-foreground break-all whitespace-pre-wrap'
                              : 'tabular-mono line-clamp-2 text-[12px] text-muted-foreground break-all'
                          }
                        >
                          {isExpanded ? fullDetailStr : shortDetailStr}
                        </div>
                      </TableCell>
                      <TableCell className="overflow-hidden text-muted-foreground">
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
              <div
                key={a.id}
                onClick={() => setExpandedId(expandedId === a.id ? null : a.id)}
                className="cursor-pointer rounded-lg border border-border bg-card p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <Badge>{formatActionLabel(a.action)}</Badge>
                  <span className="tabular-mono text-[11.5px] text-muted-foreground">
                    {fmtTime(a.created_at, 'md')}
                  </span>
                </div>
                <div className="mt-1.5 text-[13px] font-semibold text-foreground break-all">
                  {a.target || '—'}
                </div>
                <div className="mt-1 flex flex-wrap items-center justify-between gap-1 text-[11.5px] text-muted-foreground">
                  <span>{formatActorLabel(a.actor)}</span>
                  <IpWithGeo ip={a.ip} />
                </div>
                <div className="mt-1.5 font-mono text-[11.5px] text-muted-foreground break-all">
                  {summarizeDetail(a.detail, expandedId === a.id)}
                </div>
              </div>
            ))}
          </div>

          {logs.length >= limit && (
            <div className="flex justify-center border-t border-border p-3">
              <Button variant="outline" size="sm" onClick={() => setLimit(limit + 50)}>
                加载更多
              </Button>
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
