import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useNodeProbes, useProbeTargets } from '@/api/probes'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import { LatencyChart } from '@/components/charts/LatencyChart'

type LatencyRange = '1h' | '24h' | '7d' | '30d'

export function NodeLatencySection({
  nodeId,
  initialTargetId,
}: {
  nodeId: number
  initialTargetId?: number
}) {
  const [range, setRange] = useState<LatencyRange>('24h')
  const [targetId, setTargetId] = useState<string>(initialTargetId ? String(initialTargetId) : '')
  const appliedInitialRef = useRef<number | undefined>(undefined)

  const targetsQ = useProbeTargets()

  const allTargets = useMemo(() => targetsQ.data?.targets ?? [], [targetsQ.data?.targets])
  const eligibleTargets = useMemo(
    () =>
      allTargets.filter(
        (t) => t.enabled && !(t.kind === 'node' && t.node_id === nodeId),
      ),
    [allTargets, nodeId],
  )
  const onlySelfTargets = useMemo(
    () =>
      eligibleTargets.length === 0 &&
      allTargets.some((t) => t.enabled && t.kind === 'node' && t.node_id === nodeId),
    [allTargets, eligibleTargets.length, nodeId],
  )

  useEffect(() => {
    if (
      initialTargetId &&
      appliedInitialRef.current !== initialTargetId &&
      eligibleTargets.some((t) => t.id === initialTargetId)
    ) {
      appliedInitialRef.current = initialTargetId
      setTargetId(String(initialTargetId))
      return
    }
    if ((!targetId || !eligibleTargets.some((t) => t.id === Number(targetId))) && eligibleTargets.length > 0) {
      setTargetId(String(eligibleTargets[0].id))
    }
  }, [initialTargetId, eligibleTargets, targetId])

  const timeWindow = useMemo(() => {
    const to = Math.floor(Date.now() / 1000)
    const span =
      range === '1h'
        ? 3600
        : range === '24h'
          ? 86400
          : range === '7d'
            ? 7 * 86400
            : 30 * 86400
    return { from: to - span, to }
  }, [range])

  const probesQ = useNodeProbes(
    nodeId,
    { target_id: Number(targetId) || 0, from: timeWindow.from, to: timeWindow.to },
    { enabled: Number(targetId) > 0 },
  )

  const points = useMemo(() => probesQ.data?.points ?? [], [probesQ.data?.points])
  const summary = useMemo(() => {
    if (points.length === 0) return null
    let sentSum = 0
    let lostSum = 0
    let avgSum = 0
    let avgCnt = 0
    for (const p of points) {
      sentSum += p.sent
      lostSum += p.lost
      if (p.sent > p.lost) {
        avgSum += p.avg_ms
        avgCnt++
      }
    }
    const latest = points[points.length - 1]
    return {
      latestAvg: latest.sent > latest.lost ? latest.avg_ms : null,
      periodAvg: avgCnt > 0 ? avgSum / avgCnt : null,
      lossPct: sentSum > 0 ? (lostSum / sentSum) * 100 : 0,
    }
  }, [points])

  const targetOptions = useMemo(
    () => eligibleTargets.map((t) => ({ value: String(t.id), label: `${t.name} (${t.addr})` })),
    [eligibleTargets],
  )

  if (!targetsQ.isLoading && eligibleTargets.length === 0) {
    return (
      <Card id="latency">
        <CardContent className="flex flex-wrap items-center justify-between gap-2 py-3.5 text-[13px] text-muted-foreground">
          <span>
            延迟与丢包：
            {onlySelfTargets ? '节点目标指向本节点会被跳过' : '未配置探测目标'}
          </span>
          <Link to="/probes" className="text-[12px] font-medium text-primary-ink hover:underline">
            去线路质量页配置 →
          </Link>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card id="latency">
      <CardHeader>
        <CardTitle>延迟与丢包</CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          {targetOptions.length > 0 && (
            <Select
              value={targetId}
              onChange={setTargetId}
              options={targetOptions}
              ariaLabel="选择探测目标"
            />
          )}
          <SegmentedControl
            value={range}
            onChange={(v) => setRange(v as LatencyRange)}
            items={[
              { value: '1h', label: '1h' },
              { value: '24h', label: '24h' },
              { value: '7d', label: '7d' },
              { value: '30d', label: '30d' },
            ]}
          />
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-3">
        {targetsQ.isLoading ? (
          <Skeleton className="h-[220px] w-full" />
        ) : (
          <>
            {summary && (
              <div className="tabular-mono flex flex-wrap items-center gap-4 text-[12px] text-muted-foreground">
                <span>
                  最新延迟：
                  <strong className="text-foreground">
                    {summary.latestAvg !== null ? `${summary.latestAvg.toFixed(1)} ms` : '超时'}
                  </strong>
                </span>
                <span>
                  区间均值：
                  <strong className="text-foreground">
                    {summary.periodAvg !== null ? `${summary.periodAvg.toFixed(1)} ms` : '—'}
                  </strong>
                </span>
                <span>
                  区间丢包率：
                  <strong
                    className={
                      summary.lossPct >= 5
                        ? 'text-destructive'
                        : summary.lossPct > 0
                          ? 'text-warning'
                          : 'text-success'
                    }
                  >
                    {summary.lossPct.toFixed(1)}%
                  </strong>
                </span>
                <Link to="/probes" className="ml-auto text-primary-ink hover:underline">
                  线路质量矩阵 →
                </Link>
              </div>
            )}
            {probesQ.isLoading ? (
              <Skeleton className="h-[220px] w-full" />
            ) : (
              <LatencyChart points={points} longRange={range === '7d' || range === '30d'} />
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
