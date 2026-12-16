import { useEffect, useMemo, useRef, useState } from 'react'
import type { ProbeResultPoint } from '@/api/probes'
import { fmtTime } from '@/lib/format'
import { ChartTooltip } from '@/components/charts/ChartTooltip'
import { computeYAxisPadLeft, niceTicks, selectXAxisTicks } from '@/components/charts/nice-ticks'

export function LatencyChart({
  points,
  longRange,
  emptyText = '该时间范围暂无探测数据',
}: {
  points: ProbeResultPoint[]
  longRange?: boolean
  emptyText?: string
}) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const [containerWidth, setContainerWidth] = useState(720)
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const update = () => setContainerWidth(Math.max(240, Math.floor(el.clientWidth || 720)))
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [points.length])

  const layout = useMemo(() => {
    const W = 720
    const H = 228
    const padR = 16
    const padT = 14
    const latencyH = 140
    const gap = 14
    const lossTop = padT + latencyH + gap
    const lossH = 34

    const validMax = Math.max(
      ...points.map((p) => (p.sent > p.lost ? Math.max(p.max_ms, p.avg_ms) : 0)),
      10,
    )
    const { max: yMax, ticks } = niceTicks(validMax, 4)
    const padL = computeYAxisPadLeft(ticks, 'ms', 52)
    const plotW = W - padL - padR

    const xAt = (i: number) =>
      points.length <= 1 ? padL + plotW / 2 : padL + (i / (points.length - 1)) * plotW
    const yAt = (ms: number) => padT + latencyH - (Math.max(0, ms) / yMax) * latencyH

    // Build contiguous segments where avg_ms > 0 (not 100% lost)
    const avgPathParts: string[] = []
    const bandPolygons: string[] = []
    let seg: Array<{ x: number; minY: number; maxY: number; avgY: number }> = []

    const flushSeg = () => {
      if (seg.length === 0) return
      avgPathParts.push(
        seg.map((pt, idx) => `${idx === 0 ? 'M' : 'L'}${pt.x.toFixed(1)},${pt.avgY.toFixed(1)}`).join(' '),
      )
      if (seg.length >= 2) {
        const upper = seg.map((pt) => `${pt.x.toFixed(1)},${pt.maxY.toFixed(1)}`).join(' ')
        const lower = [...seg]
          .reverse()
          .map((pt) => `${pt.x.toFixed(1)},${pt.minY.toFixed(1)}`)
          .join(' ')
        bandPolygons.push(`${upper} ${lower}`)
      }
      seg = []
    }

    points.forEach((p, i) => {
      if (p.sent > p.lost) {
        seg.push({
          x: xAt(i),
          minY: yAt(p.min_ms),
          maxY: yAt(p.max_ms),
          avgY: yAt(p.avg_ms),
        })
      } else {
        flushSeg()
      }
    })
    flushSeg()

    const allLabels = points.map((p) => {
      const d = new Date(p.ts * 1000)
      return longRange
        ? `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:00`
        : fmtTime(p.ts, 'hm')
    })
    const xTicks = selectXAxisTicks(
      allLabels,
      points.map((_, i) => xAt(i)),
      longRange ? 92 : 60,
    )

    return {
      W,
      H,
      padL,
      padR,
      padT,
      latencyH,
      lossTop,
      lossH,
      plotW,
      yMax,
      ticks,
      xAt,
      yAt,
      avgPath: avgPathParts.join(' '),
      bandPolygons,
      xTicks,
    }
  }, [points, longRange])

  if (points.length === 0) {
    return (
      <div className="flex h-[228px] items-center justify-center rounded-[8px] border border-dashed border-border text-[13px] text-muted-foreground">
        {emptyText}
      </div>
    )
  }

  const hovered = hoverIdx !== null ? points[hoverIdx] : null
  const hoverX = hoverIdx !== null ? (layout.xAt(hoverIdx) / layout.W) * containerWidth : 0
  const barW = Math.max(2, Math.min(10, layout.plotW / Math.max(points.length, 1) - 1))

  return (
    <div ref={wrapRef} className="relative w-full min-w-0 select-none overflow-hidden">
      <svg
        viewBox={`0 0 ${layout.W} ${layout.H}`}
        className="h-[228px] w-full overflow-visible"
        role="img"
        aria-label="服务器延迟趋势图"
        onMouseLeave={() => setHoverIdx(null)}
        onMouseMove={(e) => {
          const rect = e.currentTarget.getBoundingClientRect()
          const relX = ((e.clientX - rect.left) / rect.width) * layout.W
          const frac = (relX - layout.padL) / layout.plotW
          const idx = Math.max(0, Math.min(points.length - 1, Math.round(frac * (points.length - 1))))
          setHoverIdx(idx)
        }}
      >
        {/* Y grid & ticks */}
        {layout.ticks.map((v) => {
          const y = layout.yAt(v)
          return (
            <g key={v}>
              <line
                x1={layout.padL}
                x2={layout.W - layout.padR}
                y1={y}
                y2={y}
                stroke="var(--border)"
                strokeDasharray={v === 0 ? undefined : '3 3'}
              />
              <text
                x={layout.padL - 8}
                y={y + 3.5}
                textAnchor="end"
                className="tabular-mono fill-muted-foreground text-[10px]"
              >
                {Math.round(v)}ms
              </text>
            </g>
          )
        })}

        {/* Min/Max Band */}
        {layout.bandPolygons.map((poly, i) => (
          <polygon key={i} points={poly} fill="var(--primary)" fillOpacity={0.16} />
        ))}

        {/* Avg Line */}
        {layout.avgPath && (
          <path
            d={layout.avgPath}
            fill="none"
            stroke="var(--primary)"
            strokeWidth={2}
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        )}

        {/* Loss strip */}
        <line
          x1={layout.padL}
          x2={layout.W - layout.padR}
          y1={layout.lossTop + layout.lossH}
          y2={layout.lossTop + layout.lossH}
          stroke="var(--border)"
        />
        <text
          x={layout.padL - 8}
          y={layout.lossTop + layout.lossH / 2 + 3}
          textAnchor="end"
          className="fill-muted-foreground text-[10px]"
        >
          丢包
        </text>
        {points.map((p, i) => {
          if (p.loss_pct <= 0) return null
          const h = Math.max(2, (Math.min(100, p.loss_pct) / 100) * layout.lossH)
          const x = layout.xAt(i) - barW / 2
          const y = layout.lossTop + layout.lossH - h
          return (
            <rect
              key={p.ts}
              x={x}
              y={y}
              width={barW}
              height={h}
              rx={1}
              fill={p.loss_pct >= 20 ? 'var(--destructive)' : 'var(--warning)'}
              fillOpacity={0.85}
            />
          )
        })}

        {/* X Axis labels */}
        {layout.xTicks.map((t, i) => (
          <text
            key={i}
            x={t.x}
            y={layout.H - 4}
            textAnchor={i === 0 ? 'start' : i === layout.xTicks.length - 1 ? 'end' : 'middle'}
            className="tabular-mono fill-muted-foreground text-[10px]"
          >
            {t.label}
          </text>
        ))}

        {/* Hover crosshair */}
        {hoverIdx !== null && hovered && (
          <g>
            <line
              x1={layout.xAt(hoverIdx)}
              x2={layout.xAt(hoverIdx)}
              y1={layout.padT}
              y2={layout.lossTop + layout.lossH}
              stroke="var(--muted-foreground)"
              strokeDasharray="2 2"
            />
            {hovered.sent > hovered.lost && (
              <circle
                cx={layout.xAt(hoverIdx)}
                cy={layout.yAt(hovered.avg_ms)}
                r={3.5}
                fill="var(--primary)"
                stroke="var(--card)"
                strokeWidth={1.5}
              />
            )}
          </g>
        )}
      </svg>

      {hovered && (
        <ChartTooltip anchorX={hoverX} containerWidth={containerWidth} className="text-[11px]">
          <div className="tabular-mono font-semibold opacity-90">
            {fmtTime(hovered.ts, 'full')}
          </div>
          <div className="tabular-mono mt-1 flex flex-col gap-0.5 opacity-85">
            <span>
              平均 <strong>{hovered.sent > hovered.lost ? `${hovered.avg_ms.toFixed(1)} ms` : '—'}</strong>
              {' · '}抖动 {hovered.sent > hovered.lost ? `${hovered.jitter_ms.toFixed(1)} ms` : '—'}
            </span>
            <span>
              最小 / 最大：
              {hovered.sent > hovered.lost
                ? `${hovered.min_ms.toFixed(1)} / ${hovered.max_ms.toFixed(1)} ms`
                : '全部超时'}
            </span>
            <span>
              丢包率：{hovered.loss_pct.toFixed(1)}%（{hovered.lost}/{hovered.sent}）
            </span>
          </div>
        </ChartTooltip>
      )}
    </div>
  )
}
