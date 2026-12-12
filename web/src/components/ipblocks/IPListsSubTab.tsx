import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  Globe,
  Info,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useDeleteIPList,
  useIPListNodes,
  useIPLists,
  useRefreshIPList,
  useUpdateIPList,
  type IPListItem,
} from '@/api/ipLists'
import { useNodes } from '@/api/nodes'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tooltip } from '@/components/ui/tooltip'
import { fmtTime } from '@/lib/format'
import { countryFlag } from '@/lib/ipgeo'
import { IPListFormDialog } from './IPListFormDialog'

const KIND_LABEL: Record<string, string> = {
  country: '国家 / 地区',
  asn: 'ASN / 运营商',
  url: '订阅链接',
}

function summarizeContent(item: IPListItem): string {
  if (item.kind === 'country') {
    const list = item.country_codes.slice(0, 4).map((c) => `${countryFlag(c)} ${c}`)
    return item.country_codes.length > 4
      ? `${list.join(' ')} 等 ${item.country_codes.length} 个`
      : list.join(' ') || '—'
  }
  if (item.kind === 'asn') {
    const list = item.asns.slice(0, 2).map((a) => (a.name ? `AS${a.asn} ${a.name}` : `AS${a.asn}`))
    return item.asns.length > 2 ? `${list.join('、')} 等 ${item.asns.length} 个` : list.join('、') || '—'
  }
  return item.url || '—'
}

function formatScope(item: IPListItem, nodeNameMap: Map<number, string>): string {
  if (item.all_nodes) return '全部节点'
  if (!item.node_ids || item.node_ids.length === 0) return '节点已删（已停用）'
  const names = item.node_ids.map((id) => nodeNameMap.get(id) ?? `#${id}`)
  if (names.length <= 2) return names.join('、')
  return `${names.slice(0, 2).join('、')} 等 ${names.length} 个`
}

export function IPListsSubTab() {
  const listsQ = useIPLists()
  const nodeStatusQ = useIPListNodes()
  const nodesQ = useNodes()

  const updateM = useUpdateIPList()
  const deleteM = useDeleteIPList()
  const refreshM = useRefreshIPList()

  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<IPListItem | null>(null)
  const [deleting, setDeleting] = useState<IPListItem | null>(null)
  const [expandedHitId, setExpandedHitId] = useState<number | null>(null)

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodesQ.data ?? []) m.set(n.id, n.name)
    return m
  }, [nodesQ.data])

  const items = listsQ.data ?? []
  const nodeStatuses = useMemo(() => nodeStatusQ.data ?? [], [nodeStatusQ.data])

  const problemNodes = useMemo(
    () =>
      nodeStatuses.filter(
        (n) => !n.supported || n.state === 'unsupported' || n.state === 'error' || n.state === 'pending',
      ),
    [nodeStatuses],
  )
  const userspaceOnlyNodes = useMemo(
    () => nodeStatuses.filter((n) => n.supported && n.state === 'userspace_only'),
    [nodeStatuses],
  )

  const handleToggle = async (item: IPListItem, next: boolean) => {
    try {
      await updateM.mutateAsync({ id: item.id, data: { enabled: next } })
      toast.success(next ? `已启用名单「${item.name}」` : `已停用名单「${item.name}」`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '切换失败')
    }
  }

  const handleRefreshItem = async (item: IPListItem) => {
    try {
      await refreshM.mutateAsync(item.id)
      toast.success(`已刷新名单「${item.name}」`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '刷新失败')
    }
  }

  const handleDelete = async () => {
    if (!deleting) return
    try {
      await deleteM.mutateAsync(deleting.id)
      toast.success(`已删除名单「${deleting.name}」`)
      setDeleting(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除失败')
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {problemNodes.length > 0 && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-3 text-[12px] leading-relaxed text-warning"
        >
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div className="flex flex-col gap-1">
            <div className="font-semibold">部分节点尚未正常生效名单：</div>
            <ul className="m-0 list-disc space-y-0.5 pl-4">
              {problemNodes.map((n) => {
                const reason =
                  !n.supported || n.state === 'unsupported'
                    ? 'Agent 版本过旧，需升级后生效'
                    : n.state === 'error'
                      ? `加载出错：${n.error || '未知原因'}`
                      : n.online
                        ? '正在下发同步中'
                        : '节点离线，上线后自动同步'
                return (
                  <li key={n.node_id}>
                    <span className="font-semibold">{n.node_name || `#${n.node_id}`}</span>：{reason}
                  </li>
                )
              })}
            </ul>
          </div>
        </div>
      )}

      {userspaceOnlyNodes.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-primary/25 bg-primary-soft px-4 py-2.5 text-[12px] leading-relaxed text-primary-ink">
          <Info className="mt-0.5 size-4 shrink-0" />
          <span>
            以下节点已生效，但系统没有 nftables，由 Agent 拦截：
            <strong>
              {userspaceOnlyNodes.map((n) => n.node_name || `#${n.node_id}`).join('、')}
            </strong>
          </span>
        </div>
      )}

      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Globe className="size-4 text-muted-foreground" />
              IP 名单屏蔽
            </CardTitle>
            <CardDescription>
              拦截的是「连节点」：按国家/地区、运营商或外部黑名单成批拦截来源 IP，白名单、节点 IP 与私网永远放行。
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                void listsQ.refetch()
                void nodeStatusQ.refetch()
              }}
              disabled={listsQ.isFetching}
            >
              <RefreshCw className={`size-3.5 ${listsQ.isFetching ? 'animate-spin' : ''}`} />
              刷新
            </Button>
            <Button
              variant="default"
              size="sm"
              onClick={() => {
                setEditing(null)
                setFormOpen(true)
              }}
            >
              <Plus className="size-3.5" />
              新建名单
            </Button>
          </div>
        </CardHeader>

        <CardContent className="p-0">
          {listsQ.isLoading ? (
            <div className="flex flex-col gap-2.5 p-4">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : listsQ.isError ? (
            <div className="p-4">
              <ErrorState
                title="加载 IP 名单失败"
                message={listsQ.error instanceof Error ? listsQ.error.message : '请稍后重试'}
                onRetry={() => void listsQ.refetch()}
              />
            </div>
          ) : items.length === 0 ? (
            <EmptyState
              icon={<Globe />}
              title="暂无 IP 名单"
              description="可按国家/地区、运营商或订阅外部黑名单成批屏蔽来源 IP，支持先仅观察统计再切换拦截。"
              action={
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setEditing(null)
                    setFormOpen(true)
                  }}
                >
                  <Plus className="size-3.5" />
                  新建名单
                </Button>
              }
            />
          ) : (
            <>
              <div className="hidden overflow-x-auto md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>名称</TableHead>
                      <TableHead>类型</TableHead>
                      <TableHead>内容摘要</TableHead>
                      <TableHead className="text-right">条数</TableHead>
                      <TableHead>处理方式</TableHead>
                      <TableHead>生效节点</TableHead>
                      <TableHead className="text-right">命中</TableHead>
                      <TableHead>更新状态</TableHead>
                      <TableHead>启用</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {items.map((item) => {
                      const totalCount = item.prefix_count_v4 + item.prefix_count_v6
                      const summary = summarizeContent(item)
                      const hitTooltip = `丢弃数据包：${item.hit_packets} · 连接次数为近似值，客户端重试会重复计数`
                      return (
                        <TableRow key={item.id}>
                          <TableCell className="text-[13px] font-medium text-foreground">
                            {item.name}
                          </TableCell>
                          <TableCell>
                            <Badge variant="default">{KIND_LABEL[item.kind] ?? item.kind}</Badge>
                          </TableCell>
                          <TableCell className="max-w-[200px] truncate text-[12px] text-foreground-secondary" title={summary}>
                            {summary}
                          </TableCell>
                          <TableCell className="tabular-mono text-right text-[12px]">
                            <div className="font-medium text-foreground">{totalCount}</div>
                            <div className="text-[11px] text-muted-foreground">
                              v4:{item.prefix_count_v4} / v6:{item.prefix_count_v6}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant={item.action === 'block' ? 'destructive' : 'warning'}>
                              {item.action === 'block' ? '拦截' : '仅观察'}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-[12px] text-foreground-secondary">
                            {formatScope(item, nodeNameMap)}
                          </TableCell>
                          <TableCell className="tabular-mono text-right text-[12px]">
                            <Tooltip content={hitTooltip} side="top">
                              <button
                                type="button"
                                className="cursor-help border-b border-dashed border-muted-foreground/50 font-medium text-foreground"
                              >
                                {item.hit_count} 次连接
                              </button>
                            </Tooltip>
                            {item.last_hit_at > 0 && (
                              <div className="text-[11px] text-muted-foreground">
                                {fmtTime(item.last_hit_at, 'relative')}
                              </div>
                            )}
                          </TableCell>
                          <TableCell className="max-w-[180px] text-[12px]">
                            {item.last_error ? (
                              <span className="line-clamp-2 text-destructive" title={item.last_error}>
                                出错：{item.last_error}
                              </span>
                            ) : item.last_success_at > 0 ? (
                              <span
                                className="tabular-mono text-muted-foreground"
                                title={fmtTime(item.last_success_at, 'full')}
                              >
                                {fmtTime(item.last_success_at, 'relative')}
                              </span>
                            ) : (
                              <span className="text-muted-foreground">等待生成</span>
                            )}
                          </TableCell>
                          <TableCell>
                            <Switch
                              checked={item.enabled}
                              disabled={updateM.isPending}
                              onChange={(v) => void handleToggle(item, v)}
                              ariaLabel={`切换名单 ${item.name} 启用状态`}
                            />
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                size="xs"
                                variant="ghost"
                                disabled={refreshM.isPending}
                                onClick={() => void handleRefreshItem(item)}
                                aria-label={`刷新名单 ${item.name}`}
                              >
                                <RefreshCw className="size-3.5" />
                              </Button>
                              <Button
                                size="xs"
                                variant="ghost"
                                onClick={() => {
                                  setEditing(item)
                                  setFormOpen(true)
                                }}
                                aria-label={`编辑名单 ${item.name}`}
                              >
                                <Pencil className="size-3.5" />
                              </Button>
                              <Button
                                size="xs"
                                variant="ghost"
                                className="text-destructive hover:text-destructive"
                                onClick={() => setDeleting(item)}
                                aria-label={`删除名单 ${item.name}`}
                              >
                                <Trash2 className="size-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>

              <div className="flex flex-col gap-2.5 p-3 md:hidden">
                {items.map((item) => {
                  const totalCount = item.prefix_count_v4 + item.prefix_count_v6
                  const summary = summarizeContent(item)
                  const hitExpanded = expandedHitId === item.id
                  return (
                    <div
                      key={item.id}
                      className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/25 p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate text-[13px] font-semibold text-foreground">
                            {item.name}
                          </div>
                          <div className="mt-0.5 break-all text-[11px] text-muted-foreground">
                            {summary}
                          </div>
                        </div>
                        <Switch
                          checked={item.enabled}
                          disabled={updateM.isPending}
                          onChange={(v) => void handleToggle(item, v)}
                          ariaLabel={`切换名单 ${item.name} 启用状态`}
                        />
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant="default">{KIND_LABEL[item.kind] ?? item.kind}</Badge>
                        <Badge variant={item.action === 'block' ? 'destructive' : 'warning'}>
                          {item.action === 'block' ? '拦截' : '仅观察'}
                        </Badge>
                        <span className="tabular-mono text-[11px] text-muted-foreground">
                          {totalCount} 条 · {formatScope(item, nodeNameMap)}
                        </span>
                      </div>

                      {item.last_error && (
                        <div className="rounded-[6px] bg-destructive-soft px-2 py-1 text-[11px] text-destructive">
                          更新失败：{item.last_error}
                        </div>
                      )}

                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-[11px] text-muted-foreground">
                        <button
                          type="button"
                          onClick={() => setExpandedHitId(hitExpanded ? null : item.id)}
                          className="tabular-mono cursor-pointer border-b border-dashed border-muted-foreground/50 text-foreground-secondary"
                        >
                          命中 {item.hit_count} 次连接
                        </button>
                        <div className="flex items-center gap-1">
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={refreshM.isPending}
                            onClick={() => void handleRefreshItem(item)}
                          >
                            刷新
                          </Button>
                          <Button
                            size="xs"
                            variant="outline"
                            onClick={() => {
                              setEditing(item)
                              setFormOpen(true)
                            }}
                          >
                            编辑
                          </Button>
                          <Button
                            size="xs"
                            variant="outline"
                            className="text-destructive hover:text-destructive"
                            onClick={() => setDeleting(item)}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                      {hitExpanded && (
                        <div className="rounded-[6px] bg-muted/60 px-2.5 py-1.5 text-[11px] text-muted-foreground">
                          丢弃数据包：{item.hit_packets} 个。连接次数为近似值，客户端重试会重复计数。
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <IPListFormDialog
        open={formOpen}
        onOpenChange={(open) => {
          setFormOpen(open)
          if (!open) setEditing(null)
        }}
        editing={editing}
      />

      <ConfirmDialog
        open={Boolean(deleting)}
        onOpenChange={(open) => {
          if (!open) setDeleting(null)
        }}
        title="删除 IP 名单"
        description={
          deleting ? `确定删除名单「${deleting.name}」吗？删除后将立即同步至节点停止生效。` : ''
        }
        confirmLabel="删除"
        loading={deleteM.isPending}
        onConfirm={() => void handleDelete()}
      />
    </div>
  )
}
