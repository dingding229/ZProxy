import { useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { Gauge, Loader2, Plus, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  COMMON_PROBE_PRESETS,
  useCreateProbeTarget,
  useProbeMatrix,
  type ProbeMatrixCell,
} from '@/api/probes'
import { Button } from '@/components/ui/button'
import { StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import {
  ProbeSettingsSection,
  ProbeTargetDialog,
} from '@/components/settings/ProbeSettingsSection'
import { canonicalizeProbeAddr } from '@/lib/probeTargets'
import { cn } from '@/lib/utils'

function noResponse(cell: ProbeMatrixCell): boolean {
  return cell.loss_pct >= 100 || cell.sent === cell.lost
}

function cellDetail(cell: ProbeMatrixCell | undefined): string {
  if (!cell || cell.sent === 0) return '暂无数据'
  if (noResponse(cell)) return '无响应，丢包 100%'
  return `平均 ${cell.avg_ms.toFixed(1)}ms，最小/最大 ${cell.min_ms.toFixed(1)}/${cell.max_ms.toFixed(1)}ms，抖动 ${cell.jitter_ms.toFixed(1)}ms，丢包 ${cell.loss_pct.toFixed(1)}%`
}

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
  if (noResponse(cell)) {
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
  const createTargetMut = useCreateProbeTarget()
  const [addOpen, setAddOpen] = useState(false)
  const [creatingAddr, setCreatingAddr] = useState<string | null>(null)

  const data = matrixQ.data
  const nodes = useMemo(() => data?.nodes ?? [], [data?.nodes])
  const allTargets = useMemo(() => data?.targets ?? [], [data?.targets])
  const targets = useMemo(() => allTargets.filter((t) => t.enabled), [allTargets])
  const existingAddrSet = useMemo(
    () => new Set(allTargets.map((t) => canonicalizeProbeAddr(t.addr))),
    [allTargets],
  )
  const cellMap = useMemo(() => {
    const m = new Map<string, ProbeMatrixCell>()
    for (const c of data?.cells ?? []) {
      m.set(`${c.node_id}:${c.target_id}`, c)
    }
    return m
  }, [data?.cells])

  const windowMin = Math.round((data?.window_sec ?? 900) / 60)

  const handleQuickAddPreset = async (preset: (typeof COMMON_PROBE_PRESETS)[number]) => {
    if (existingAddrSet.has(canonicalizeProbeAddr(preset.addr))) {
      toast.info(`已存在目标 ${preset.addr}`)
      return
    }
    setCreatingAddr(preset.addr)
    try {
      await createTargetMut.mutateAsync({
        name: preset.name,
        kind: 'custom',
        addr: preset.addr,
        enabled: true,
      })
      toast.success(`已添加探测目标「${preset.name}」`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '添加探测目标失败')
    } finally {
      setCreatingAddr(null)
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">线路质量</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            服务器 × 探测目标最近 {windowMin} 分钟的平均延迟与丢包率矩阵，点击单元格查看详细趋势曲线
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            disabled={matrixQ.isFetching}
            onClick={() => void matrixQ.refetch()}
          >
            <RefreshCw className={matrixQ.isFetching ? 'animate-spin' : ''} />
            刷新
          </Button>
          <Button variant="default" type="button" onClick={() => setAddOpen(true)}>
            <Plus />
            添加探测目标
          </Button>
        </div>
      </div>

      {targets.length > 0 && (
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
      )}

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
              description="添加 TCPing 探测地址或常用目标后，所有在线服务器将定期探测并上报延迟与丢包。"
              action={
                <div className="flex flex-col items-center gap-3">
                  <Button variant="default" type="button" onClick={() => setAddOpen(true)}>
                    <Plus />
                    添加探测目标
                  </Button>
                  <div className="flex flex-wrap items-center justify-center gap-1.5 text-[12px]">
                    <span className="text-muted-foreground">一键添加常用目标：</span>
                    {COMMON_PROBE_PRESETS.map((preset) => {
                      const exists = existingAddrSet.has(canonicalizeProbeAddr(preset.addr))
                      const busy = creatingAddr === preset.addr
                      return (
                        <Button
                          key={preset.addr}
                          type="button"
                          variant="outline"
                          size="xs"
                          disabled={exists || creatingAddr !== null}
                          onClick={() => void handleQuickAddPreset(preset)}
                        >
                          {busy ? <Loader2 className="size-3 animate-spin" /> : null}
                          {preset.label}
                          {exists ? '（已存在）' : ''}
                        </Button>
                      )
                    })}
                  </div>
                </div>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>
                服务器 × 目标延迟矩阵（{nodes.length} 服务器 × {targets.length} 目标）
              </CardTitle>
              <CardDescription>每 30 秒自动刷新</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <div data-allow-h-scroll className="hidden overflow-x-auto md:block">
              <table className="w-full min-w-max border-collapse text-[13px]">
                <thead>
                  <tr className="border-b border-border bg-muted/50">
                    <th className="sticky left-0 z-10 w-[150px] min-w-[150px] border-r border-border bg-muted px-3 py-2.5 text-left text-[12px] font-semibold text-muted-foreground">
                      源服务器 \ 目标
                    </th>
                    {targets.map((t) => (
                      <th
                        key={t.id}
                        className="min-w-[96px] max-w-[160px] px-2 py-2.5 text-center text-[12px] font-semibold text-foreground"
                      >
                        <div className="truncate" title={t.name}>{t.name}</div>
                        <div className="tabular-mono mt-0.5 truncate text-[10px] font-normal text-muted-foreground" title={t.addr}>
                          {t.addr}
                        </div>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((node) => (
                    <tr key={node.id} className="border-b border-border last:border-b-0">
                      <td className="sticky left-0 z-10 border-r border-border bg-card px-3 py-2.5">
                        <Link
                          to="/nodes/$nodeId"
                          params={{ nodeId: String(node.id) }}
                          className="inline-flex max-w-full items-center gap-2 font-semibold text-foreground hover:text-primary-ink hover:underline"
                        >
                          <StatusDot variant={node.online ? 'success' : 'muted'} />
                          <span className="truncate">{node.name}</span>
                        </Link>
                      </td>
                      {targets.map((t) => {
                        const isSelf = t.self_node_ids.includes(node.id)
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
                                'flex w-full flex-col items-center justify-center rounded-[6px] px-1.5 py-1.5 transition-colors cursor-pointer',
                                tone.bg,
                                tone.text,
                              )}
                              title={`${node.name} → ${t.name}：${cellDetail(cell)}`}
                            >
                              <span className="tabular-mono truncate text-[12.5px] font-semibold leading-tight">
                                {tone.label}
                              </span>
                              <span className="tabular-mono mt-0.5 truncate text-[10px] opacity-85">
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
            <div className="flex flex-col gap-3 p-3 md:hidden">
              {nodes.map((node) => (
                <div key={node.id} className="rounded-[8px] border border-border p-3">
                  <Link
                    to="/nodes/$nodeId"
                    params={{ nodeId: String(node.id) }}
                    className="inline-flex items-center gap-2 text-[13px] font-semibold text-foreground hover:text-primary-ink"
                  >
                    <StatusDot variant={node.online ? 'success' : 'muted'} />
                    <span>{node.name}</span>
                  </Link>
                  <div className="mt-2 flex flex-col gap-1.5">
                    {targets.map((t) => {
                      const isSelf = t.self_node_ids.includes(node.id)
                      if (isSelf) return null
                      const cell = cellMap.get(`${node.id}:${t.id}`)
                      const tone = cellTone(cell)
                      return (
                        <button
                          key={t.id}
                          type="button"
                          onClick={() =>
                            void navigate({
                              to: '/nodes/$nodeId',
                              params: { nodeId: String(node.id) },
                              search: { probe_target: t.id },
                              hash: 'latency',
                            })
                          }
                          className="flex w-full items-center justify-between gap-2 rounded-[6px] border border-border bg-muted/40 px-2.5 py-1.5 text-left text-[12px]"
                        >
                          <div className="min-w-0">
                            <div className="truncate font-medium text-foreground">{t.name}</div>
                            <div className="tabular-mono truncate text-[11px] text-muted-foreground">{t.addr}</div>
                          </div>
                          <span className={cn('tabular-mono shrink-0 rounded px-2 py-0.5 font-semibold', tone.bg, tone.text)}>
                            {tone.label}
                          </span>
                        </button>
                      )
                    })}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* 探测目标列表与采样参数 */}
      <ProbeSettingsSection hideAddButton />

      <ProbeTargetDialog open={addOpen} onOpenChange={setAddOpen} existing={null} />
    </div>
  )
}
