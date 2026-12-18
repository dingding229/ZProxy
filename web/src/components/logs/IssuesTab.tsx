import { useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { CheckCircle2, Copy, Check, ExternalLink, RefreshCw, Search, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import {
  useErrorLogs,
  useResolveAllErrorLogs,
  useResolveErrorLog,
  type ErrorLogItem,
} from '@/api/systemLogs'
import { copyText } from '@/lib/clipboard'
import { fmtTime } from '@/lib/format'
import { formatIssueDisplay } from '@/lib/issueFormat'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { buttonVariants } from '@/components/ui/button-variants'
import { Card, CardContent } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Drawer } from '@/components/ui/drawer'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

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

function formatSourceLabel(item: ErrorLogItem): string {
  if (item.source === 'agent') {
    return item.node_name ? item.node_name : item.node_id > 0 ? `服务器 #${item.node_id}` : '服务器'
  }
  if (item.source === 'web') return '网页'
  return item.node_id > 0 ? `主控 · ${item.node_name || `服务器 #${item.node_id}`}` : '主控'
}

function formatIssueCopyText(item: ErrorLogItem): string {
  return [
    `[${item.level.toUpperCase()}] ${item.message}`,
    `来源: ${formatSourceLabel(item)} (${item.source})`,
    item.component ? `组件: ${item.component}` : '',
    `次数: ${item.count}`,
    `首次: ${fmtTime(item.first_at, 'full')}`,
    `最近: ${fmtTime(item.last_at, 'full')}`,
    item.last_request_id ? `请求编号: ${item.last_request_id}` : '',
    `指纹: ${item.fingerprint}`,
    item.detail ? `\n详情:\n${item.detail}` : '',
  ]
    .filter(Boolean)
    .join('\n')
}

export function IssuesTab() {
  const [source, setSource] = useState<string>('all')
  const [nodeIdFilter, setNodeIdFilter] = useState<string>('all')
  const [level, setLevel] = useState<string>('all')
  const [resolved, setResolved] = useState<string>('unresolved')
  const [query, setQuery] = useState('')
  const [debouncedQuery, setDebouncedQuery] = useState('')
  const [selected, setSelected] = useState<ErrorLogItem | null>(null)
  const [copiedId, setCopiedId] = useState(false)
  const [confirmResolveAll, setConfirmResolveAll] = useState(false)

  const { data: nodes = [] } = useNodes()

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(query), 300)
    return () => window.clearTimeout(t)
  }, [query])

  const parsedNodeId = source === 'agent' && nodeIdFilter !== 'all' ? Number(nodeIdFilter) : undefined

  const nodeFilterOptions = useMemo(
    () => [
      { value: 'all', label: '全部服务器' },
      ...nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        dot: n.online ? 'var(--color-success)' : 'var(--color-muted-foreground)',
        badge: n.online ? '在线' : '离线',
        searchText: n.address,
      })),
    ],
    [nodes],
  )

  const { data, isLoading, isError, error, refetch, isFetching } = useErrorLogs({
    source,
    node_id: parsedNodeId,
    level,
    resolved,
    q: debouncedQuery,
    limit: 100,
  })
  const resolveOne = useResolveErrorLog()
  const resolveAll = useResolveAllErrorLogs()

  const items = data?.items ?? []
  const total = data?.total ?? 0
  const unresolvedItems = items.filter((it) => it.resolved_at === 0)
  const hasNarrowFilter = level !== 'all' || debouncedQuery.trim() !== '' || Boolean(parsedNodeId)
  const resolveTargetCount = data?.filtered_unresolved ?? (resolved === 'unresolved' ? total : unresolvedItems.length)

  const formatOldVersionLabel = (item: ErrorLogItem): string | null => {
    if (!item.occurred_in_old_version) return null
    if (item.occurred_in_old_version === 'pre_upgrade') return '升级前记录'
    return `旧版本 ${item.occurred_in_old_version}`
  }

  const handleToggleResolve = async (item: ErrorLogItem) => {
    const nextResolved = item.resolved_at === 0
    try {
      await resolveOne.mutateAsync({ id: item.id, resolved: nextResolved })
      toast.success(nextResolved ? '已标记为已解决' : '已重新打开问题')
      if (selected?.id === item.id) {
        setSelected({
          ...item,
          resolution_reason: undefined,
          resolved_at: nextResolved ? Math.floor(Date.now() / 1000) : 0,
        })
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '操作失败')
    }
  }

  const handleResolveAll = async () => {
    try {
      const res = await resolveAll.mutateAsync({
        source,
        node_id: parsedNodeId,
        level,
        q: debouncedQuery,
      })
      toast.success(`已标记 ${res.resolved_count} 条问题为已解决`)
      setConfirmResolveAll(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '操作失败')
    }
  }

  const handleCopy = async (text: string) => {
    const ok = await copyText(text)
    if (ok) {
      setCopiedId(true)
      toast.success('已复制到剪贴板')
      window.setTimeout(() => setCopiedId(false), 1800)
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2 p-3.5">
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索问题内容、组件或请求编号…"
              className="pl-8"
            />
          </div>
          <Select
            ariaLabel="来源筛选"
            value={source}
            onChange={(v) => {
              setSource(v)
              if (v !== 'agent') setNodeIdFilter('all')
            }}
            className="w-[132px] shrink-0"
            options={[
              { value: 'all', label: '全部来源' },
              { value: 'master', label: '主控' },
              { value: 'agent', label: '服务器' },
              { value: 'web', label: '网页' },
            ]}
          />
          {source === 'agent' && (
            <Select
              ariaLabel="按服务器筛选"
              value={nodeIdFilter}
              onChange={setNodeIdFilter}
              className="w-[172px] shrink-0"
              menuClassName="min-w-[220px]"
              searchable
              searchPlaceholder="搜索服务器…"
              options={nodeFilterOptions}
            />
          )}
          <Select
            ariaLabel="级别筛选"
            value={level}
            onChange={setLevel}
            className="w-[132px] shrink-0"
            options={[
              { value: 'all', label: '全部级别' },
              { value: 'error', label: '错误' },
              { value: 'warn', label: '警告' },
            ]}
          />
          <Select
            ariaLabel="状态筛选"
            value={resolved}
            onChange={setResolved}
            className="w-[132px] shrink-0"
            options={[
              { value: 'unresolved', label: '未解决' },
              { value: 'all', label: '全部状态' },
              { value: 'resolved', label: '已解决' },
            ]}
          />
          <div className="flex shrink-0 items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={isFetching ? 'animate-spin' : ''} />
              刷新
            </Button>
            {resolveTargetCount > 0 && !data?.count_error && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => setConfirmResolveAll(true)}
                disabled={resolveAll.isPending}
              >
                <CheckCircle2 className="size-3.5" />
                全部已解决
              </Button>
            )}
          </div>
        </CardContent>
        {data?.count_error && (
          <div className="border-t border-border bg-warning-soft px-4 py-2 text-[12px] text-warning">
            未解决总数统计失败，暂不可批量标记已解决，请刷新重试。
          </div>
        )}
      </Card>

      {isLoading && items.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-3 p-4">
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : isError ? (
        <ErrorState
          title="加载运行问题失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={() => void refetch()}
        />
      ) : items.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<ShieldCheck />}
              title="没有发现问题"
              description="当前筛选条件下没有未解决的错误或警告记录。"
            />
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
            <span className="text-[13px] font-medium text-foreground">
              {(() => {
                const isDefaultUnresolvedAll =
                  resolved === 'unresolved' &&
                  level === 'all' &&
                  source === 'all' &&
                  nodeIdFilter === 'all' &&
                  !debouncedQuery.trim()
                if (isDefaultUnresolvedAll && data?.unresolved_warnings !== undefined) {
                  return `共 ${total} 条聚合问题（${data.unresolved_errors} 个错误 · ${data.unresolved_warnings} 个警告，显示最近 ${items.length} 条）`
                }
                const pageErrors = items.filter((i) => i.level === 'error').length
                const pageWarnings = items.length - pageErrors
                if (items.length === total && level === 'all') {
                  return `共 ${total} 条聚合问题（${pageErrors} 个错误 · ${pageWarnings} 个警告）`
                }
                return `共 ${total} 条聚合问题（显示最近 ${items.length} 条）`
              })()}
            </span>
            <span className="text-[12px] text-muted-foreground">
              红点徽章仅统计未解决错误 · 点击行查看详情
            </span>
          </div>

          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[82px]">级别</TableHead>
                  <TableHead>问题</TableHead>
                  <TableHead className="w-[130px]">来源</TableHead>
                  <TableHead className="w-[74px] text-right">次数</TableHead>
                  <TableHead className="w-[144px]">首次</TableHead>
                  <TableHead className="w-[144px]">最近</TableHead>
                  <TableHead className="w-[88px]">状态</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((item) => (
                  <TableRow
                    key={item.id}
                    className="cursor-pointer"
                    onClick={() => setSelected(item)}
                  >
                    <TableCell>
                      <Badge variant={item.level === 'error' ? 'destructive' : 'warning'}>
                        {item.level === 'error' ? '错误' : '警告'}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-0.5">
                        {(() => {
                          const disp = formatIssueDisplay(item.message, item.detail)
                          return (
                            <span
                              className="line-clamp-2 font-medium text-foreground break-words [overflow-wrap:anywhere]"
                              title={disp.isFriendly ? disp.rawMessage : undefined}
                            >
                              {disp.title}
                            </span>
                          )
                        })()}
                        <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-muted-foreground">
                          {item.component && <span className="font-mono">{item.component}</span>}
                          {item.last_request_id && (
                            <span className="font-mono">编号 {item.last_request_id}</span>
                          )}
                          {formatOldVersionLabel(item) && (
                            <Badge variant="default" className="h-4 px-1.5 text-[10.5px] font-normal">
                              {formatOldVersionLabel(item)}
                            </Badge>
                          )}
                        </div>
                      </div>
                    </TableCell>
                    <TableCell className="text-[12.5px]">
                      <span className="block max-w-[180px] truncate" title={formatSourceLabel(item)}>{formatSourceLabel(item)}</span>
                    </TableCell>
                    <TableCell className="tabular-mono text-right font-semibold">
                      {item.count}
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                      {fmtMinuteTime(item.first_at)}
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                      {fmtMinuteTime(item.last_at)}
                    </TableCell>
                    <TableCell>
                      <Badge variant={item.resolved_at > 0 ? 'success' : 'default'}>
                        {item.resolved_at > 0 ? '已解决' : '未解决'}
                      </Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {items.map((item) => (
              <div
                key={item.id}
                onClick={() => setSelected(item)}
                className="cursor-pointer rounded-lg border border-border bg-card p-3 transition-colors hover:bg-muted/40"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <Badge variant={item.level === 'error' ? 'destructive' : 'warning'}>
                      {item.level === 'error' ? '错误' : '警告'}
                    </Badge>
                    <span className="text-xs text-muted-foreground">{formatSourceLabel(item)}</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="tabular-mono text-xs font-semibold">×{item.count}</span>
                    <Badge variant={item.resolved_at > 0 ? 'success' : 'default'}>
                      {item.resolved_at > 0 ? '已解决' : '未解决'}
                    </Badge>
                  </div>
                </div>
                <div className="mt-2 line-clamp-2 text-[13px] font-medium text-foreground break-words [overflow-wrap:anywhere]">
                  {formatIssueDisplay(item.message, item.detail).title}
                </div>
                <div className="mt-1.5 flex flex-wrap items-center justify-between gap-1 text-[11.5px] text-muted-foreground">
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono">{item.component || '—'}</span>
                    {formatOldVersionLabel(item) && (
                      <Badge variant="default" className="h-4 px-1.5 text-[10.5px] font-normal">
                        {formatOldVersionLabel(item)}
                      </Badge>
                    )}
                  </div>
                  <span className="tabular-mono">{fmtMinuteTime(item.last_at)}</span>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      <Drawer
        open={selected !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null)
        }}
        title="问题详情"
        description={selected ? `${formatSourceLabel(selected)} · ${selected.component || '系统'}` : undefined}
        footer={
          selected ? (
            <div className="flex w-full flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void handleCopy(formatIssueCopyText(selected))}
                >
                  {copiedId ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                  复制
                </Button>
                {selected.source === 'agent' && selected.node_id > 0 && (
                  <Link
                    to="/logs"
                    search={{ tab: 'agent', node: String(selected.node_id), source: 'agent' } as never}
                    onClick={() => setSelected(null)}
                    className={buttonVariants({ variant: 'outline', size: 'sm' })}
                  >
                    <ExternalLink className="size-3.5" />
                    查看服务器日志
                  </Link>
                )}
              </div>
              <Button
                variant={selected.resolved_at > 0 ? 'outline' : 'default'}
                size="sm"
                disabled={resolveOne.isPending}
                onClick={() => void handleToggleResolve(selected)}
              >
                <CheckCircle2 className="size-3.5" />
                {selected.resolved_at > 0 ? '重新打开' : '标记已解决'}
              </Button>
            </div>
          ) : undefined
        }
      >
        {selected && (
          <div className="flex flex-col gap-4 text-[13px]">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={selected.level === 'error' ? 'destructive' : 'warning'}>
                {selected.level === 'error' ? '错误' : '警告'}
              </Badge>
              <Badge variant={selected.resolved_at > 0 ? 'success' : 'default'}>
                {selected.resolved_at > 0 ? '已解决' : '未解决'}
              </Badge>
              {formatOldVersionLabel(selected) && (
                <Badge variant="default">{formatOldVersionLabel(selected)}</Badge>
              )}
              <span className="text-xs text-muted-foreground">累计发生 {selected.count} 次</span>
            </div>

            {(() => {
              const disp = formatIssueDisplay(selected.message, selected.detail)
              return (
                <>
                  {disp.isFriendly && (
                    <div>
                      <div className="mb-1 text-xs font-medium text-muted-foreground">说明</div>
                      <div className="rounded-md border border-border bg-muted/40 p-3 text-[13px] font-medium text-foreground">
                        {disp.title}
                      </div>
                    </div>
                  )}
                  <div>
                    <div className="mb-1 text-xs font-medium text-muted-foreground">
                      {disp.isFriendly ? '原始消息' : '问题摘要'}
                    </div>
                    <div className="rounded-md border border-border bg-muted/40 p-3 font-mono text-xs break-words [overflow-wrap:anywhere]">
                      {selected.message}
                    </div>
                  </div>
                </>
              )
            })()}

            <div className="grid grid-cols-2 gap-3 rounded-md border border-border p-3 text-xs">
              <div>
                <div className="text-muted-foreground">来源</div>
                <div className="mt-0.5 break-words font-medium [overflow-wrap:anywhere]">
                  {selected.node_id > 0 && selected.node_name ? (
                    <Link to="/nodes/$nodeId" params={{ nodeId: String(selected.node_id) }} className="text-primary-ink hover:underline">
                      {formatSourceLabel(selected)}
                    </Link>
                  ) : formatSourceLabel(selected)}
                </div>
              </div>
              <div>
                <div className="text-muted-foreground">组件</div>
                <div className="mt-0.5 font-mono">{selected.component || '—'}</div>
              </div>
              <div>
                <div className="text-muted-foreground">首次发生</div>
                <div className="mt-0.5 tabular-mono">{fmtTime(selected.first_at, 'full')}</div>
              </div>
              <div>
                <div className="text-muted-foreground">最近发生</div>
                <div className="mt-0.5 tabular-mono">{fmtTime(selected.last_at, 'full')}</div>
              </div>
              {selected.resolved_at > 0 && selected.resolution_reason && (
                <div className="col-span-2">
                  <div className="text-muted-foreground">系统自动解决 · {fmtTime(selected.resolved_at)}</div>
                  <div className="mt-0.5">{selected.resolution_reason === 'old_version_24h'
                    ? '版本变更后已连续 24 小时未再出现。'
                    : '超过设置的自动解决期限，期间未再出现。'}</div>
                </div>
              )}
              {selected.source === 'agent' && selected.agent_version && (
                <div className="col-span-2">发生时的 Agent 版本：{selected.agent_version}</div>
              )}
              {selected.source === 'master' && (
                <div className="col-span-2">
                  <div className="text-muted-foreground">主控版本</div>
                  <div className="mt-0.5 font-mono">
                    {selected.master_version || '升级前记录（版本未知）'}
                  </div>
                </div>
              )}
              <div className="col-span-2">
                <div className="text-muted-foreground">请求编号</div>
                <div className="mt-0.5 flex items-center gap-2 font-mono">
                  <span>{selected.last_request_id || '—'}</span>
                  {selected.last_request_id && (
                    <button
                      type="button"
                      className="text-primary hover:underline"
                      onClick={() => void handleCopy(selected.last_request_id)}
                    >
                      复制编号
                    </button>
                  )}
                </div>
              </div>
            </div>

            <div>
              <div className="mb-1 text-xs font-medium text-muted-foreground">详情与堆栈</div>
              <pre className="max-h-[380px] overflow-auto whitespace-pre-wrap break-words [overflow-wrap:anywhere] rounded-md border border-border bg-muted/40 p-3 font-mono text-[11.5px] leading-relaxed">
                {selected.detail || '（无附加详情）'}
              </pre>
            </div>
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={confirmResolveAll}
        onOpenChange={setConfirmResolveAll}
        title="确认批量标记已解决"
        description={
          hasNarrowFilter
            ? `确定将当前筛选结果中的 ${resolveTargetCount} 条未解决问题标记为已解决吗？（仅作用于当前级别/关键字筛选范围）`
            : `确定将${source === 'all' ? '全部来源' : `「${source === 'master' ? '主控' : source === 'agent' ? '服务器' : '网页'}」来源`}的 ${resolveTargetCount} 条未解决问题全部标记为已解决吗？`
        }
        confirmLabel={`标记 ${resolveTargetCount} 条已解决`}
        loading={resolveAll.isPending}
        onConfirm={() => void handleResolveAll()}
      />
    </div>
  )
}
