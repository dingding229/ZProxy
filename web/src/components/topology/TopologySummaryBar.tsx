import { useState } from 'react'
import { AlertTriangle, ChevronDown, ChevronUp } from 'lucide-react'
import type { TopologyLinkStatus, TopologyPartialNode, TopologySummary } from '@/api/topology'
import { fmtBpsFull } from '@/lib/topology/graph'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { cn } from '@/lib/utils'

interface TopologySummaryBarProps {
  summary: TopologySummary
  partialNodes: TopologyPartialNode[]
  stale: boolean
  refreshError: string | null
  activeStatus: 'all' | TopologyLinkStatus
  onlyAbnormal: boolean
  onSelectStatus: (status: 'all' | TopologyLinkStatus) => void
  onToggleAbnormal: () => void
  onRetry: () => void
}

export function TopologySummaryBar({
  summary,
  partialNodes,
  stale,
  refreshError,
  activeStatus,
  onlyAbnormal,
  onSelectStatus,
  onToggleAbnormal,
  onRetry,
}: TopologySummaryBarProps) {
  const [partialExpanded, setPartialExpanded] = useState(false)

  const chipCls = (active: boolean) =>
    cn(
      'inline-flex items-center gap-1.5 whitespace-nowrap rounded-[6px] border px-2.5 py-1 text-[12.5px] transition-colors cursor-pointer',
      active
        ? 'border-primary-border bg-primary-soft font-medium text-primary-ink'
        : 'border-transparent bg-transparent text-muted-foreground hover:bg-accent hover:text-foreground',
    )

  return (
    <Card className="flex flex-col gap-2 px-3.5 py-2" data-testid="topology-summary-bar">
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          className={chipCls(false)}
          onClick={() => onSelectStatus('all')}
          title="查看全部链路"
        >
          <span>服务器在线</span>
          <strong
            className={cn(
              'tabular-mono font-semibold',
              summary.servers_online < summary.servers_total ? 'text-warning' : 'text-foreground',
            )}
          >
            {summary.servers_online}/{summary.servers_total}
          </strong>
        </button>

        <span className="h-4 w-px bg-border" aria-hidden="true" />

        <button
          type="button"
          className={chipCls(activeStatus === 'ok' && !onlyAbnormal)}
          onClick={() => onSelectStatus(activeStatus === 'ok' ? 'all' : 'ok')}
        >
          <span>正常链路</span>
          <strong className="tabular-mono font-semibold text-success">{summary.links_ok}</strong>
        </button>

        <button
          type="button"
          className={chipCls(activeStatus === 'degraded' && !onlyAbnormal)}
          onClick={() => onSelectStatus(activeStatus === 'degraded' ? 'all' : 'degraded')}
        >
          <span>质量下降</span>
          <strong
            className={cn(
              'tabular-mono font-semibold',
              summary.links_degraded > 0 ? 'text-warning' : 'text-foreground',
            )}
          >
            {summary.links_degraded}
          </strong>
        </button>

        <button
          type="button"
          className={chipCls(activeStatus === 'down' && !onlyAbnormal)}
          onClick={() => onSelectStatus(activeStatus === 'down' ? 'all' : 'down')}
        >
          <span>故障</span>
          <strong
            className={cn(
              'tabular-mono font-semibold',
              summary.links_down > 0 ? 'text-destructive' : 'text-foreground',
            )}
          >
            {summary.links_down}
          </strong>
        </button>

        <button
          type="button"
          className={chipCls(activeStatus === 'unknown' && !onlyAbnormal)}
          onClick={() => onSelectStatus(activeStatus === 'unknown' ? 'all' : 'unknown')}
        >
          <span>未检测</span>
          <strong className="tabular-mono font-semibold text-foreground">{summary.links_unknown}</strong>
        </button>

        <span className="h-4 w-px bg-border" aria-hidden="true" />

        <button
          type="button"
          className={chipCls(onlyAbnormal)}
          onClick={onToggleAbnormal}
          title="筛选异常链路"
        >
          <span>受影响订阅节点</span>
          <strong
            className={cn(
              'tabular-mono font-semibold',
              summary.affected_sub_nodes > 0 ? 'text-destructive' : 'text-foreground',
            )}
          >
            {summary.affected_sub_nodes}
          </strong>
        </button>

        <span className="h-4 w-px bg-border" aria-hidden="true" />

        <span
          className="inline-flex items-center gap-1.5 whitespace-nowrap px-2 py-1 text-[12.5px] text-muted-foreground"
          title="仅统计落地服务器出站速率，不重复计入中转"
        >
          <span>落地总速率</span>
          <strong className="tabular-mono font-semibold text-foreground">
            {fmtBpsFull(summary.landing_bps)}
          </strong>
        </span>

        <span
          className="inline-flex items-center gap-1.5 whitespace-nowrap px-2 py-1 text-[12.5px] text-muted-foreground"
          title="仅统计有用户归属的落地代理连接，含直连，不重复计入中转或链式出站的服务器间转接。拓扑快照与心跳、实时连接采样时间不同。"
        >
          <span>活跃连接</span>
          <strong className="tabular-mono font-semibold text-foreground">
            {summary.connections != null ? summary.connections.toLocaleString('en-US') : '—'}
          </strong>
        </span>
      </div>

      {(stale || refreshError) && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-1.5 text-[12.5px] text-warning"
        >
          <span className="inline-flex items-center gap-1.5">
            <AlertTriangle className="size-3.5 shrink-0" />
            <span>
              {refreshError
                ? `刷新失败（已保留上次数据）：${refreshError}`
                : '当前展示为缓存快照，部分实时统计可能略有延迟'}
            </span>
          </span>
          <Button variant="outline" size="xs" onClick={onRetry}>
            重试
          </Button>
        </div>
      )}

      {partialNodes.length > 0 && (
        <div
          role="status"
          className="flex flex-col gap-1.5 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12.5px] text-warning"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5">
              <AlertTriangle className="size-3.5 shrink-0" />
              <span>
                部分服务器未返回实时数据（{partialNodes.length} 台），受影响链路的速率与连接显示为「—」
              </span>
            </span>
            <Button
              variant="outline"
              size="xs"
              onClick={() => setPartialExpanded((v) => !v)}
              aria-expanded={partialExpanded}
            >
              <span>{partialExpanded ? '收起列表' : '查看列表'}</span>
              {partialExpanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
            </Button>
          </div>
          {partialExpanded && (
            <div className="flex flex-wrap gap-1.5 border-t border-warning-border pt-1.5 text-[12px] text-foreground-secondary">
              {partialNodes.map((pn) => (
                <Badge key={pn.node_id} variant="warning">
                  {pn.name}：{pn.reason}
                </Badge>
              ))}
            </div>
          )}
        </div>
      )}
    </Card>
  )
}
