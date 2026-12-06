import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, Clock, Plus, RefreshCw, Server } from 'lucide-react'
import { api, type NodeItem } from '@/lib/api'
import { formatBytes, formatFullTime, formatPct, formatRate, formatRelativeTime, formatUptime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { CreateNodeDialog } from '@/components/CreateNodeDialog'

function ConfigStatusBadge({ node }: { node: NodeItem }) {
  if (node.applied_rev === node.revision) {
    return <Badge variant="success">已应用 (r{node.applied_rev})</Badge>
  }
  if (node.applied_rev < node.revision) {
    return (
      <Badge variant="warning">
        待应用 (r{node.applied_rev}/r{node.revision})
      </Badge>
    )
  }
  return <Badge variant="danger">出错</Badge>
}

function NodeCard({ node }: { node: NodeItem }) {
  const hb = node.status
  const cpuPct = hb ? hb.cpu_pct : 0
  const memPct = hb ? formatPct(hb.mem_used, hb.mem_total) : 0
  const diskPct = hb ? formatPct(hb.disk_used, hb.disk_total) : 0

  return (
    <Link to="/nodes/$nodeId" params={{ nodeId: String(node.id) }} className="block group">
      <Card className="h-full transition-colors group-hover:border-primary/50">
        <CardHeader className="pb-3">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span
                  className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                    node.online ? 'bg-emerald-500' : 'bg-muted-foreground/40'
                  }`}
                />
                <CardTitle className="text-base truncate">{node.name}</CardTitle>
              </div>
              <p className="mt-1 text-xs text-muted-foreground font-mono truncate">{node.address}</p>
            </div>
            <div className="flex flex-wrap items-center justify-end gap-1.5 shrink-0">
              {!node.enabled && <Badge variant="secondary">已停用</Badge>}
              <Badge variant={node.online ? 'success' : 'secondary'}>
                {node.online ? '在线' : '离线'}
              </Badge>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {node.online && hb ? (
            <>
              <div className="space-y-2">
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-muted-foreground">CPU</span>
                    <span className="font-mono">{cpuPct.toFixed(1)}%</span>
                  </div>
                  <Progress value={cpuPct} />
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-muted-foreground">内存</span>
                    <span className="font-mono">
                      {formatBytes(hb.mem_used)} / {formatBytes(hb.mem_total)}
                    </span>
                  </div>
                  <Progress value={memPct} />
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-muted-foreground">磁盘</span>
                    <span className="font-mono">
                      {formatBytes(hb.disk_used)} / {formatBytes(hb.disk_total)}
                    </span>
                  </div>
                  <Progress value={diskPct} />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5 text-xs text-muted-foreground">
                <div className="flex items-center gap-3 font-mono">
                  <span className="inline-flex items-center gap-0.5 text-foreground">
                    <ArrowUp className="h-3.5 w-3.5 text-emerald-500" />
                    {formatRate(hb.net_tx_bps)}
                  </span>
                  <span className="inline-flex items-center gap-0.5 text-foreground">
                    <ArrowDown className="h-3.5 w-3.5 text-blue-500" />
                    {formatRate(hb.net_rx_bps)}
                  </span>
                </div>
                <span className="inline-flex items-center gap-1" title="开机时长">
                  <Clock className="h-3.5 w-3.5" />
                  {formatUptime(hb.uptime)}
                </span>
              </div>
            </>
          ) : (
            <div className="rounded-lg bg-muted/50 px-3 py-4 text-xs text-muted-foreground">
              {node.last_seen_at > 0 ? (
                <span title={formatFullTime(node.last_seen_at)}>
                  最后在线：{formatRelativeTime(node.last_seen_at)}
                </span>
              ) : (
                <span>最后在线：从未上线</span>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5 text-xs">
            <span className="text-muted-foreground font-mono">
              {node.agent_version ? `Agent ${node.agent_version}` : 'Agent 未上报'}
            </span>
            <ConfigStatusBadge node={node} />
          </div>
        </CardContent>
      </Card>
    </Link>
  )
}

export function NodesPage({ title = '概览' }: { title?: string }) {
  const [createOpen, setCreateOpen] = useState(false)
  const { data, isLoading, isFetching, refetch } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => api.listNodes(),
    refetchInterval: 5000,
  })

  const nodes = data?.nodes ?? []
  const onlineCount = nodes.filter((n) => n.online).length
  const offlineCount = nodes.length - onlineCount

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
          <p className="text-sm text-muted-foreground">节点状态每 5 秒自动刷新</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void refetch()} disabled={isFetching}>
            <RefreshCw className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`} />
            刷新
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="h-4 w-4" />
            新建节点
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-3 sm:gap-4">
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground">节点总数</p>
            <p className="mt-1 text-2xl font-bold">{nodes.length}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground">在线</p>
            <p className="mt-1 text-2xl font-bold text-emerald-600 dark:text-emerald-400">{onlineCount}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground">离线</p>
            <p className="mt-1 text-2xl font-bold text-muted-foreground">{offlineCount}</p>
          </CardContent>
        </Card>
      </div>

      {isLoading ? (
        <div className="py-12 text-center text-sm text-muted-foreground">正在加载节点...</div>
      ) : nodes.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12 text-center gap-3">
            <Server className="h-10 w-10 text-muted-foreground/50" />
            <div className="space-y-1">
              <p className="font-medium">还没有节点</p>
              <p className="text-sm text-muted-foreground">创建一个节点获取令牌并部署 Agent。</p>
            </div>
            <Button size="sm" onClick={() => setCreateOpen(true)}>
              <Plus className="h-4 w-4" />
              新建节点
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {nodes.map((node) => (
            <NodeCard key={node.id} node={node} />
          ))}
        </div>
      )}

      <CreateNodeDialog open={createOpen} onOpenChange={setCreateOpen} />
    </div>
  )
}
