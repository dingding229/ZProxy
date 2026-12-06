import { useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { Plus, Search, Server } from 'lucide-react'
import { useNodes } from '@/api/nodes'
import { fmtBytes, fmtPct, fmtRate, fmtTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { CreateNodeDialog } from '@/components/CreateNodeDialog'

type StatusFilter = 'all' | 'online' | 'offline'

export function NodesPage() {
  const navigate = useNavigate()
  const [createOpen, setCreateOpen] = useState(false)
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const { data: nodes = [], isLoading, isError, error, refetch } = useNodes()

  const onlineCount = nodes.filter((n) => n.online).length
  const offlineCount = nodes.length - onlineCount

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return nodes.filter((n) => {
      if (statusFilter === 'online' && !n.online) return false
      if (statusFilter === 'offline' && n.online) return false
      if (q && !`${n.name} ${n.address}`.toLowerCase().includes(q)) return false
      return true
    })
  }, [nodes, search, statusFilter])

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">节点管理</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            被控端通过 WSS 主动连入主控，无需开放管理端口
          </p>
        </div>
        <Button variant="default" onClick={() => setCreateOpen(true)}>
          <Plus />
          新建节点
        </Button>
      </div>

      {isLoading && nodes.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-8 w-64" />
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-11 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : isError ? (
        <ErrorState
          title="加载节点列表失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={() => void refetch()}
        />
      ) : nodes.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Server />}
              title="还没有接入任何节点"
              description="创建节点后将生成一次性令牌与一键安装命令，在 VPS 上执行即可通过 WSS 连入。"
              action={
                <Button variant="default" onClick={() => setCreateOpen(true)}>
                  <Plus />
                  新建第一个节点
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3 md:px-5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="搜索节点名或地址..."
                  className="w-full pl-8 sm:w-[220px]"
                />
              </div>
              <SegmentedControl
                value={statusFilter}
                onChange={setStatusFilter}
                items={[
                  { value: 'all', label: `全部 (${nodes.length})` },
                  { value: 'online', label: `在线 (${onlineCount})` },
                  { value: 'offline', label: `离线 (${offlineCount})` },
                ]}
              />
            </div>
            <span className="tabular-mono text-[12px] text-muted-foreground">心跳周期 15s</span>
          </div>

          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>节点名称</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>系统 / Agent</TableHead>
                  <TableHead>CPU / 内存</TableHead>
                  <TableHead>实时速率</TableHead>
                  <TableHead className="text-right">连接</TableHead>
                  <TableHead>配置版本</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={8} className="py-10 text-center text-muted-foreground">
                      没有匹配的节点
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((n) => {
                    const st = n.status
                    const revOk = n.applied_rev === n.revision
                    return (
                      <TableRow
                        key={n.id}
                        className="cursor-pointer"
                        onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
                      >
                        <TableCell className="whitespace-nowrap">
                          <div className="font-semibold text-foreground">{n.name}</div>
                          <div className="tabular-mono text-[11px] text-muted-foreground">{n.address}</div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          {n.online ? (
                            <Badge variant="success">
                              <StatusDot variant="success" />
                              在线
                            </Badge>
                          ) : (
                            <Badge variant="destructive">
                              <StatusDot variant="destructive" />
                              离线
                            </Badge>
                          )}
                          <div className="mt-1 text-[11px] text-muted-foreground">
                            {fmtTime(n.last_seen_at, 'relative')}
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="text-[12px] text-foreground">{n.sysinfo?.os || '等待握手'}</div>
                          <div className="tabular-mono text-[11px] text-muted-foreground">
                            {n.agent_version || '—'} · {n.sysinfo?.arch || '—'}
                          </div>
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap">
                          {n.online && st
                            ? `${fmtPct(st.cpu_pct)} · ${fmtBytes(st.mem_used)} / ${fmtBytes(st.mem_total)}`
                            : '—'}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap">
                          {n.online && st
                            ? `↑ ${fmtRate(st.net_rx_bps)} · ↓ ${fmtRate(st.net_tx_bps)}`
                            : '—'}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right">
                          {n.online && st ? st.proxy_conns : 0}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap">
                          {revOk ? (
                            <Badge variant="success">r{n.applied_rev} 已同步</Badge>
                          ) : (
                            <Badge variant="warning">
                              r{n.applied_rev} / r{n.revision}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right" onClick={(e) => e.stopPropagation()}>
                          <Link
                            to="/nodes/$nodeId"
                            params={{ nodeId: String(n.id) }}
                            className="inline-flex h-[30px] items-center rounded-[6px] border border-border-strong bg-card px-2.5 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                          >
                            详情
                          </Link>
                        </TableCell>
                      </TableRow>
                    )
                  })
                )}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {filtered.map((n) => (
              <div
                key={n.id}
                onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
                className="flex flex-col gap-2 rounded-[10px] border border-border bg-card p-3 cursor-pointer"
              >
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-[13px]">{n.name}</strong>
                  {n.online ? <Badge variant="success">在线</Badge> : <Badge variant="destructive">离线</Badge>}
                </div>
                <div className="tabular-mono text-[12px] text-muted-foreground">
                  {n.address} · {n.agent_version || '—'}
                </div>
                <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                  <span>
                    CPU {n.online && n.status ? fmtPct(n.status.cpu_pct) : '—'} · 连接{' '}
                    {n.online && n.status ? n.status.proxy_conns : 0}
                  </span>
                  <span>
                    r{n.applied_rev}/r{n.revision}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      <CreateNodeDialog open={createOpen} onOpenChange={setCreateOpen} />
    </div>
  )
}
