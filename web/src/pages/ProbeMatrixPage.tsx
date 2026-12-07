import { useMemo } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { Gauge, RefreshCw, Settings } from 'lucide-react'
import { useProbeMatrix, type ProbeMatrixCell } from '@/api/probes'
import { Button } from '@/components/ui/button'
import { StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

function cellTone(cell: ProbeMatrixCell | undefined): {
  bg: string
  text: string
  label: string
} {
  if (!cell || cell.sent === 0) {
    return {
      bg: 'bg-muted/70 hover:bg-muted',
      text: 'text-muted-foreground',
      label: '无数据',
    }
  }
  if (cell.loss_pct >= 100 || cell.sent === cell.lost) {
    return {
      bg: 'bg-destructive-soft hover:bg-destructive/20',
      text: 'text-destructive',
      label: '超时',
    }
  }
  if (cell.loss_pct === 0 && cell.avg_ms < 80) {
    return {
      bg: 'bg-success-soft hover:bg-success/20',
      text: 'text-success',
      label: `${Math.round(cell.avg_ms)} ms`,
    }
  }
  if (cell.loss_pct < 5 && cell.avg_ms < 200) {
    return {
      bg: 'bg-warning-soft hover:bg-warning/20',
      text: 'text-warning',
      label: `${Math.round(cell.avg_ms)} ms`,
    }
  }
  return {
    bg: 'bg-destructive-soft hover:bg-destructive/20',
    text: 'text-destructive',
    label: `${Math.round(cell.avg_ms)} ms`,
  }
}

export function ProbeMatrixPage() {
  const navigate = useNavigate()
  const matrixQ = useProbeMatrix()

  const data = matrixQ.data
  const nodes = useMemo(() => data?.nodes ?? [], [data?.nodes])
  const targets = useMemo(
    () => (data?.targets ?? []).filter((t) => t.enabled),
    [data?.targets],
  )
  const cellMap = useMemo(() => {
    const m = new Map<string, ProbeMatrixCell>()
    for (const c of data?.cells ?? []) {
      m.set(`${c.node_id}:${c.target_id}`, c)
    }
    return m
  }, [data?.cells])

  const windowMin = Math.round((data?.window_sec ?? 900) / 60)

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">线路质量</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            节点 × 探测目标最近 {windowMin} 分钟的平均延迟与丢包率矩阵，点击单元格查看详细趋势曲线
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link to="/settings">
            <Button variant="outline">
              <Settings />
              管理探测目标
            </Button>
          </Link>
          <Button
            variant="outline"
            disabled={matrixQ.isFetching}
            onClick={() => void matrixQ.refetch()}
          >
            <RefreshCw className={matrixQ.isFetching ? 'animate-spin' : ''} />
            刷新
          </Button>
        </div>
      </div>

      {/* Legend */}
      <div className="flex flex-wrap items-center gap-4 text-[12px] text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <span className="inline-block size-3 rounded bg-success-soft border border-success/40" />
          优秀（&lt; 80ms 且 0% 丢包）
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="inline-block size-3 rounded bg-warning-soft border border-warning/40" />
          一般（80–200ms 或 &lt; 5% 丢包）
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="inline-block size-3 rounded bg-destructive-soft border border-destructive/40" />
          较差（≥ 200ms 或 ≥ 5% 丢包）
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="inline-block size-3 rounded bg-muted border border-border" />
          无数据
        </span>
      </div>

      {matrixQ.isLoading ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-12 w-full" />
            <Skeleton className="h-12 w-full" />
          </CardContent>
        </Card>
      ) : matrixQ.isError ? (
        <ErrorState
          title="无法加载线路质量矩阵"
          message={matrixQ.error instanceof Error ? matrixQ.error.message : '请检查主控服务状态'}
          onRetry={() => void matrixQ.refetch()}
        />
      ) : targets.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Gauge />}
              title="还没有启用的探测目标"
              description="前往系统设置的「延迟探测」分区添加节点目标或自定义目标，Agent 将自动周期上报延迟与丢包。"
              action={
                <Link to="/settings">
                  <Button>前往配置探测目标</Button>
                </Link>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>
                节点 × 目标延迟矩阵（{nodes.length} 节点 × {targets.length} 目标）
              </CardTitle>
              <CardDescription>每 30 秒自动刷新</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-[13px]">
                <thead>
                  <tr className="border-b border-border bg-muted/50">
                    <th className="sticky left-0 z-10 min-w-[140px] border-r border-border bg-muted px-4 py-2.5 text-left text-[12px] font-semibold text-muted-foreground">
                      源节点 \ 目标
                    </th>
                    {targets.map((t) => (
                      <th
                        key={t.id}
                        className="min-w-[120px] px-3 py-2.5 text-center text-[12px] font-semibold text-foreground"
                      >
                        <div className="truncate">{t.name}</div>
                        <div className="tabular-mono mt-0.5 truncate text-[10px] font-normal text-muted-foreground">
                          {t.addr}
                        </div>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((node) => (
                    <tr key={node.id} className="border-b border-border last:border-b-0">
                      <td className="sticky left-0 z-10 border-r border-border bg-card px-4 py-2.5 whitespace-nowrap">
                        <Link
                          to="/nodes/$nodeId"
                          params={{ nodeId: String(node.id) }}
                          className="inline-flex items-center gap-2 font-semibold text-foreground hover:text-primary-ink hover:underline"
                        >
                          <StatusDot variant={node.online ? 'success' : 'muted'} />
                          <span>{node.name}</span>
                        </Link>
                      </td>
                      {targets.map((t) => {
                        const isSelf = t.kind === 'node' && t.node_id === node.id
                        if (isSelf) {
                          return (
                            <td
                              key={t.id}
                              className="px-2 py-2 text-center text-[12px] text-muted-subtle"
                            >
                              —
                            </td>
                          )
                        }
                        const cell = cellMap.get(`${node.id}:${t.id}`)
                        const tone = cellTone(cell)
                        return (
                          <td key={t.id} className="p-1.5 text-center">
                            <button
                              type="button"
                              onClick={() =>
                                void navigate({
                                  to: '/nodes/$nodeId',
                                  params: { nodeId: String(node.id) },
                                  search: { probe_target: t.id },
                                  hash: 'latency',
                                })
                              }
                              className={cn(
                                'flex w-full flex-col items-center justify-center rounded-[6px] px-2 py-1.5 transition-colors cursor-pointer',
                                tone.bg,
                                tone.text,
                              )}
                              title={
                                cell
                                  ? `${node.name} → ${t.name}：平均 ${cell.avg_ms.toFixed(1)}ms，最小/最大 ${cell.min_ms.toFixed(1)}/${cell.max_ms.toFixed(1)}ms，抖动 ${cell.jitter_ms.toFixed(1)}ms，丢包 ${cell.loss_pct.toFixed(1)}%`
                                  : `${node.name} → ${t.name}：暂无数据`
                              }
                            >
                              <span className="tabular-mono text-[13px] font-semibold leading-tight">
                                {tone.label}
                              </span>
                              <span className="tabular-mono mt-0.5 text-[10px] opacity-85">
                                {cell && cell.sent > 0
                                  ? `${cell.loss_pct.toFixed(cell.loss_pct % 1 === 0 ? 0 : 1)}% 丢包`
                                  : '—'}
                              </span>
                            </button>
                          </td>
                        )
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  )
}
