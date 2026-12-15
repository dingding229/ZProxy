import { useEffect, useId, useRef, useState } from 'react'
import { ChartTooltip } from './ChartTooltip'
import {
  computeYAxisPadLeft,
  formatChartValue,
  niceTicks,
  selectXAxisTicks,
} from './nice-ticks'

export interface SeriesPoint {
  label: string
  up: number
  down: number
}

export function AreaChart({
  data,
  unit = 'GiB',
  height = 224,
  fillHeight = false,
  emptyText = '暂无数据',
}: {
  data: SeriesPoint[]
  unit?: string
  height?: number
  fillHeight?: boolean
  emptyText?: string
}) {
  const uid = useId().replace(/:/g, '')
  const wrapRef = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(640)
  const [measuredHeight, setMeasuredHeight] = useState(height)
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const isEmpty = data.length === 0

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const update = () => {
      setWidth(Math.max(260, Math.floor(el.clientWidth || 640)))
      if (fillHeight) {
        const h = Math.floor(el.clientHeight || 0)
        if (h >= height) setMeasuredHeight(h)
      }
    }
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [isEmpty, fillHeight, height])

  const effectiveHeight = fillHeight ? Math.max(height, measuredHeight) : height

  if (!data.length) {
    return (
      <div
        ref={wrapRef}
        style={fillHeight ? { minHeight: height } : { height }}
        className={
          fillHeight
            ? 'flex h-full w-full min-w-0 flex-1 items-center justify-center overflow-hidden text-[13px] text-muted-foreground'
            : 'flex w-full min-w-0 items-center justify-center overflow-hidden text-[13px] text-muted-foreground'
        }
      >
        {emptyText}
      </div>
    )
  }

  const rawMax = Math.max(...data.map((d) => d.up + d.down), 0.1)
  const { max: maxV, ticks } = niceTicks(rawMax, 4)
  const padL = computeYAxisPadLeft(ticks, unit, 58)
  const padR = 16
  const padT = 26
  const padB = 30
  const cw = Math.max(100, width - padL - padR)
  const ch = effectiveHeight - padT - padB

  const x = (i: number) => padL + (data.length > 1 ? (i / (data.length - 1)) * cw : cw / 2)
  const y = (v: number) => padT + ch - (v / maxV) * ch

  const downPts = data.map((d, i) => [x(i), y(d.down)] as const)
  const totPts = data.map((d, i) => [x(i), y(d.down + d.up)] as const)
  const linePath = (pts: readonly (readonly [number, number])[]) =>
    pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ')
  const areaPath = (pts: readonly (readonly [number, number])[]) =>
    `${linePath(pts)} L${pts[pts.length - 1][0].toFixed(1)},${(padT + ch).toFixed(1)} L${pts[0][0].toFixed(1)},${(padT + ch).toFixed(1)} Z`

  const xTicks = selectXAxisTicks(
    data.map((d) => d.label),
    data.map((_, i) => x(i)),
    56,
  )
  const hovered = hoverIdx != null ? data[hoverIdx] : null
  const hoverX = hoverIdx != null ? x(hoverIdx) : 0

  return (
    <div
      ref={wrapRef}
      className={fillHeight ? 'relative h-full w-full min-w-0 flex-1 overflow-hidden' : 'relative w-full min-w-0 overflow-hidden'}
      style={{ minHeight: height }}
      onMouseLeave={() => setHoverIdx(null)}
    >
      <svg
        width={width}
        height={effectiveHeight}
        viewBox={`0 0 ${width} ${effectiveHeight}`}
        className="block max-w-full overflow-visible"
        role="img"
        aria-label="流量趋势面积图"
      >
        <defs>
          <linearGradient id={`${uid}-dn`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--chart-down)" stopOpacity="0.22" />
            <stop offset="100%" stopColor="var(--chart-down)" stopOpacity="0.01" />
          </linearGradient>
          <linearGradient id={`${uid}-up`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--chart-up)" stopOpacity="0.20" />
            <stop offset="100%" stopColor="var(--chart-up)" stopOpacity="0.02" />
          </linearGradient>
        </defs>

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

        {data.length > 1 ? (
          <>
            <path d={areaPath(totPts)} fill={`url(#${uid}-up)`} />
            <path d={areaPath(downPts)} fill={`url(#${uid}-dn)`} />
            <path d={linePath(totPts)} fill="none" stroke="var(--chart-up)" strokeWidth="1.8" />
            <path d={linePath(downPts)} fill="none" stroke="var(--chart-down)" strokeWidth="2" />
          </>
        ) : (
          <>
            <circle cx={x(0)} cy={y(data[0].down + data[0].up)} r="4" fill="var(--chart-up)" />
            <circle cx={x(0)} cy={y(data[0].down)} r="4" fill="var(--chart-down)" />
          </>
        )}

        {hoverIdx != null && hovered && (
          <>
            <line
              x1={hoverX}
              y1={padT}
              x2={hoverX}
              y2={padT + ch}
              stroke="var(--muted-subtle)"
              strokeDasharray="2 2"
            />
            <circle
              cx={hoverX}
              cy={y(hovered.down + hovered.up)}
              r="3.5"
              fill="var(--chart-up)"
              stroke="var(--card)"
              strokeWidth="1.5"
            />
            <circle
              cx={hoverX}
              cy={y(hovered.down)}
              r="3.5"
              fill="var(--chart-down)"
              stroke="var(--card)"
              strokeWidth="1.5"
            />
          </>
        )}

        {xTicks.map((t) => {
          const anchor =
            data.length <= 1
              ? 'middle'
              : t.index === 0
                ? 'start'
                : t.index === data.length - 1
                  ? 'end'
                  : 'middle'
          return (
            <text
              key={`${t.label}-${t.index}`}
              x={t.x}
              y={effectiveHeight - 8}
              textAnchor={anchor}
              fill="var(--muted-subtle)"
              fontSize="11"
              fontFamily="var(--font-mono)"
            >
              {t.label}
            </text>
          )
        })}

        {data.map((d, i) => {
          const bw = cw / Math.max(1, data.length)
          const rx = Math.max(padL, x(i) - bw / 2)
          return (
            <rect
              key={`hit-${d.label}-${i}`}
              x={rx}
              y={padT}
              width={bw}
              height={ch}
              fill="transparent"
              style={{ cursor: 'crosshair' }}
              onMouseEnter={() => setHoverIdx(i)}
            />
          )
        })}
      </svg>

      {hovered && (
        <ChartTooltip anchorX={hoverX} containerWidth={width}>
          <div className="tabular-mono mb-1 font-semibold opacity-85 break-words">{hovered.label}</div>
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
        </ChartTooltip>
      )}
    </div>
  )
}
