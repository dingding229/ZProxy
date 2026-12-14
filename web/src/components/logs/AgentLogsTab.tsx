import { useEffect, useMemo } from 'react'
import { Link } from '@tanstack/react-router'
import { ExternalLink, RefreshCw, Server, Wifi, WifiOff } from 'lucide-react'
import { useNodes } from '@/api/nodes'
import { useUrlParam } from '@/lib/useUrlParams'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { buttonVariants } from '@/components/ui/button-variants'
import { Card, CardContent } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Select, type SelectOption } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { NodeLogsPanel } from '@/components/nodes/NodeLogsPanel'
import type { LogSource } from '@/components/nodes/nodeLogsParser'

const VALID_SOURCES = ['agent', 'access'] as const

export function AgentLogsTab() {
  const { data: nodes = [], isLoading, isError, error, refetch, isFetching } = useNodes()
  const [nodeParam, setNodeParam] = useUrlParam('node', '')
  const [source, setSource] = useUrlParam<LogSource>('source', 'agent', VALID_SOURCES)

  const sortedNodes = useMemo(() => {
    return [...nodes].sort((a, b) => {
      if (a.online !== b.online) return a.online ? -1 : 1
      return a.id - b.id
    })
  }, [nodes])

  const selectedNode = useMemo(() => {
    if (sortedNodes.length === 0) return null
    const parsedId = Number(nodeParam)
    if (Number.isInteger(parsedId) && parsedId > 0) {
      const matched = sortedNodes.find((n) => n.id === parsedId)
      if (matched) return matched
    }
    return sortedNodes.find((n) => n.online) ?? sortedNodes[0]
  }, [sortedNodes, nodeParam])

  // Sync URL node param when auto-picking default node
  useEffect(() => {
    if (!selectedNode) return
    const target = String(selectedNode.id)
    if (nodeParam !== target) {
      setNodeParam(target)
    }
  }, [selectedNode, nodeParam, setNodeParam])

  const nodeOptions = useMemo<SelectOption[]>(
    () =>
      sortedNodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        dot: n.online ? 'var(--color-success)' : 'var(--color-muted-foreground)',
        badge: n.online ? '在线' : '离线',
        searchText: `${n.address} ${n.agent_version ?? ''}`,
      })),
    [sortedNodes],
  )

  if (isLoading && nodes.length === 0) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3 p-4">
          <Skeleton className="h-10 w-64" />
          <Skeleton className="h-[420px] w-full" />
        </CardContent>
      </Card>
    )
  }

  if (isError) {
    return (
      <ErrorState
        title="加载节点列表失败"
        message={error instanceof Error ? error.message : '请稍后重试'}
        onRetry={() => void refetch()}
      />
    )
  }

  if (!selectedNode) {
    return (
      <Card>
        <CardContent className="p-0">
          <EmptyState
            icon={<Server />}
            title="暂无节点"
            description="请先在节点管理中添加并安装 Agent，随后即可在此查看节点实时日志。"
          />
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 p-3.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-[12.5px] font-medium text-muted-foreground">目标节点</span>
            <Select
              ariaLabel="选择节点"
              value={String(selectedNode.id)}
              onChange={setNodeParam}
              options={nodeOptions}
              searchable
              searchPlaceholder="搜索节点名称或地址…"
              className="w-[240px]"
              menuClassName="min-w-[260px]"
            />
            <Badge variant={selectedNode.online ? 'success' : 'destructive'}>
              {selectedNode.online ? (
                <>
                  <Wifi className="size-3" />
                  在线
                </>
              ) : (
                <>
                  <WifiOff className="size-3" />
                  离线
                </>
              )}
            </Badge>
            <span className="tabular-mono hidden text-[12px] text-muted-foreground sm:inline">
              {selectedNode.address}
              {selectedNode.agent_version ? ` · Agent ${selectedNode.agent_version}` : ''}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void refetch()}
              disabled={isFetching}
            >
              <RefreshCw className={isFetching ? 'animate-spin' : ''} />
              刷新节点
            </Button>
            <Link
              to="/nodes/$nodeId"
              params={{ nodeId: String(selectedNode.id) }}
              className={buttonVariants({ variant: 'outline', size: 'sm' })}
            >
              <ExternalLink className="size-3.5" />
              节点详情
            </Link>
          </div>
        </CardContent>
      </Card>

      <NodeLogsPanel
        key={selectedNode.id}
        nodeId={selectedNode.id}
        nodeName={selectedNode.name}
        nodeOnline={selectedNode.online}
        source={source}
        onSourceChange={setSource}
        autoStart
        heightClassName="h-[460px]"
      />
    </div>
  )
}
