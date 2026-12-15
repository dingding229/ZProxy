import { useEffect, useRef, useState } from 'react'
import { ChartTooltip } from './ChartTooltip'
import {
  computeYAxisPadLeft,
  formatChartValue,
  niceTicks,
  selectXAxisTicks,
} from './nice-ticks'
import type { SeriesPoint } from './AreaChart'

export function BarChart({
  data,
  stacked = true,
  singleSeriesLabel,
  unit = 'GiB',
  height = 224,
  emptyText = '暂无数据',
}: {
  data: SeriesPoint[]
  stacked?: boolean
  singleSeriesLabel?: string
  unit?: string
  height?: number
  emptyText?: string
}) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(640)
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const update = () => setWidth(Math.max(260, Math.floor(el.clientWidth || 640)))
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  if (!data.length) {
    return (
      <div
        ref={wrapRef}
        style={{ height }}
        className="flex items-center justify-center text-[13px] text-muted-foreground"
      >
        {emptyText}
      </div>
    )
  }

  const rawMax = Math.max(
    ...data.map((d) => (stacked ? d.up + d.down : Math.max(d.up, d.down))),
    0.1,
  )
  const { max: maxV, ticks } = niceTicks(rawMax, 4)
  const padL = computeYAxisPadLeft(ticks, unit, 58)
  const padR = 16
  const padT = 26
  const padB = 30
  const cw = Math.max(100, width - padL - padR)
  const ch = height - padT - padB
  const slot = cw / data.length
  const y = (v: number) => padT + ch - (v / maxV) * ch
  const maxBarW = data.length <= 5 ? 52 : data.length <= 10 ? 36 : 22
  const bw = Math.max(5, Math.min(maxBarW, slot * 0.56))
  const xTicks = selectXAxisTicks(
    data.map((d) => d.label),
    data.map((_, i) => padL + i * slot + slot / 2),
    56,
  )

  const hovered = hoverIdx != null ? data[hoverIdx] : null
  const hoverX = hoverIdx != null ? padL + (hoverIdx + 0.5) * slot : 0

  return (
    <div
      ref={wrapRef}
      className="relative w-full min-w-0 overflow-hidden"
      style={{ minHeight: height }}
      onMouseLeave={() => setHoverIdx(null)}
    >
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        className="block max-w-full overflow-visible"
        role="img"
        aria-label="流量柱状图"
      >
        {ticks.map((val, idx) => {
          const py = y(val)
          const label = idx === ticks.length - 1 ? `${val} ${unit}` : String(val)
          return (
            <g key={val}>
              <line
                x1={padL}
                y1={py}
                x2={width - padR}
                y2={py}
                stroke="var(--border)"
                strokeDasharray={val === 0 ? undefined : '3 3'}
              />
              <text
                x={padL - 8}
                y={py + 4}
                textAnchor="end"
                fill="var(--muted-subtle)"
                fontSize="11"
                fontFamily="var(--font-mono)"
              >
                {label}
              </text>
            </g>
          )
        })}

        {data.map((d, i) => {
          const cx = padL + i * slot
          const bx = cx + (slot - bw) / 2
          const hDn = (d.down / maxV) * ch
          const hUp = (d.up / maxV) * ch
          if (stacked) {
            return (
              <g
                key={`${d.label}-${i}`}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoverIdx(i)}
              >
                <rect
                  x={bx}
                  y={padT + ch - hDn}
                  width={bw}
                  height={Math.max(d.down > 0 ? 1 : 0, hDn)}
                  rx="3"
                  fill="var(--chart-down)"
                />
                <rect
                  x={bx}
                  y={padT + ch - hDn - hUp}
                  width={bw}
                  height={Math.max(d.up > 0 ? 2 : 0, hUp)}
                  rx="3"
                  fill="var(--chart-up)"
                />
              </g>
            )
          }
          if (singleSeriesLabel) {
            return (
              <g
                key={`${d.label}-${i}`}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoverIdx(i)}
              >
                <rect
                  x={bx}
                  y={padT + ch - hDn}
                  width={bw}
                  height={Math.max(d.down > 0 ? 1 : 0, hDn)}
                  rx="2"
                  fill="var(--chart-down)"
                />
              </g>
            )
          }
          const w2 = Math.max(3, bw / 2 - 1.5)
          return (
            <g
              key={`${d.label}-${i}`}
              style={{ cursor: 'pointer' }}
              onMouseEnter={() => setHoverIdx(i)}
            >
              <rect
                x={bx}
                y={padT + ch - hDn}
                width={w2}
                height={Math.max(d.down > 0 ? 1 : 0, hDn)}
                rx="2"
                fill="var(--chart-down)"
              />
              <rect
                x={bx + w2 + 3}
                y={padT + ch - hUp}
                width={w2}
                height={Math.max(d.up > 0 ? 2 : 0, hUp)}
                rx="2"
                fill="var(--chart-up)"
              />
            </g>
          )
        })}

        {xTicks.map((t) => {
          const anchor =
            data.length <= 1
              ? 'middle'
              : t.index === 0
                ? 'start'
                : t.index === data.length - 1
                  ? 'end'
                  : 'middle'
          const tx =
            data.length <= 1
              ? t.x
              : t.index === 0
                ? Math.max(padL, t.x - slot / 2)
                : t.index === data.length - 1
                  ? Math.min(width - padR, t.x + slot / 2)
                  : t.x
          return (
            <text
              key={`xl-${t.label}-${t.index}`}
              x={tx}
              y={height - 8}
              textAnchor={anchor}
              fill="var(--muted-subtle)"
              fontSize="11"
              fontFamily="var(--font-mono)"
            >
              {t.label}
            </text>
          )
        })}
      </svg>

      {hovered && (
        <ChartTooltip anchorX={hoverX} containerWidth={width}>
          <div className="tabular-mono mb-1 font-semibold opacity-85 break-words">{hovered.label}</div>
          {singleSeriesLabel ? (
            <div className="flex items-center justify-between gap-4">
              <span>{singleSeriesLabel}</span>
              <span className="tabular-mono shrink-0">{formatChartValue(hovered.down, unit)}</span>
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between gap-4">
                <span>下行</span>
                <span className="tabular-mono shrink-0">{formatChartValue(hovered.down, unit)}</span>
              </div>
              <div className="flex items-center justify-between gap-4">
                <span>上行</span>
                <span className="tabular-mono shrink-0">{formatChartValue(hovered.up, unit)}</span>
              </div>
              <div className="mt-1 flex items-center justify-between gap-4 border-t border-white/20 pt-1">
                <span>合计</span>
                <span className="tabular-mono shrink-0">{formatChartValue(hovered.up + hovered.down, unit)}</span>
              </div>
            </>
          )}
        </ChartTooltip>
      )}
    </div>
  )
}
