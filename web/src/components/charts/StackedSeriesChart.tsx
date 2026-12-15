import { useEffect, useRef, useState } from 'react'
import { ChartTooltip } from './ChartTooltip'
import {
  computeYAxisPadLeft,
  formatChartValue,
  niceTicks,
  selectXAxisTicks,
} from './nice-ticks'

export interface StackedSeriesItem {
  key: string
  label: string
  color: string
  /** Values aligned with `labels`, already divided into `unit` */
  values: number[]
}

export function StackedSeriesChart({
  labels,
  series,
  unit = 'GiB',
  height = 224,
  emptyText = '暂无数据',
}: {
  labels: string[]
  series: StackedSeriesItem[]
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

  if (!labels.length || !series.length) {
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

  const totals = labels.map((_, i) => series.reduce((acc, s) => acc + (s.values[i] ?? 0), 0))
  const rawMax = Math.max(...totals, 0.1)
  const { max: maxV, ticks } = niceTicks(rawMax, 4)

  const padL = computeYAxisPadLeft(ticks, unit, 58)
  const padR = 16
  const padT = 26
  const padB = 30
  const cw = Math.max(100, width - padL - padR)
  const ch = height - padT - padB

  const slot = cw / labels.length
  const y = (v: number) => padT + ch - (v / maxV) * ch
  const maxBarW = labels.length <= 5 ? 52 : labels.length <= 10 ? 36 : 22
  const bw = Math.max(5, Math.min(maxBarW, slot * 0.56))
  const xTicks = selectXAxisTicks(
    labels,
    labels.map((_, i) => padL + i * slot + slot / 2),
    56,
  )

  const hoverX = hoverIdx != null ? padL + (hoverIdx + 0.5) * slot : 0
  const hoverItems =
    hoverIdx != null
      ? series
          .map((s) => ({ key: s.key, label: s.label, color: s.color, value: s.values[hoverIdx] ?? 0 }))
          .filter((item) => item.value > 0)
      : []
  const hoverTotal = hoverIdx != null ? totals[hoverIdx] ?? 0 : 0

  return (
    <div
      ref={wrapRef}
      className="relative w-full"
      style={{ minHeight: height }}
      onMouseLeave={() => setHoverIdx(null)}
    >
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        className="block overflow-visible"
        role="img"
        aria-label="分组流量堆叠柱状图"
        data-chart="stacked-series"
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

        {labels.map((lbl, i) => {
          const cx = padL + i * slot
          const bx = cx + (slot - bw) / 2
          let accH = 0
          return (
            <g
              key={`${lbl}-${i}`}
              style={{ cursor: 'pointer' }}
              onMouseEnter={() => setHoverIdx(i)}
            >
              <rect
                x={cx}
                y={padT}
                width={slot}
                height={ch}
                fill={hoverIdx === i ? 'var(--accent)' : 'transparent'}
                fillOpacity={hoverIdx === i ? 0.45 : 0}
              />
              {series.map((s) => {
                const v = s.values[i] ?? 0
                if (v <= 0) return null
                const segH = Math.max(1.5, (v / maxV) * ch)
                const segY = padT + ch - accH - segH
                accH += segH
                return (
                  <rect
                    key={s.key}
                    x={bx}
                    y={segY}
                    width={bw}
                    height={segH}
                    rx="2"
                    fill={s.color}
                  />
                )
              })}
            </g>
          )
        })}

        {xTicks.map((t) => {
          const anchor =
            labels.length <= 1
              ? 'middle'
              : t.index === 0
                ? 'start'
                : t.index === labels.length - 1
                  ? 'end'
                  : 'middle'
          const tx =
            labels.length <= 1
              ? t.x
              : t.index === 0
                ? Math.max(padL, t.x - slot / 2)
                : t.index === labels.length - 1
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

      {hoverIdx != null && (
        <ChartTooltip anchorX={hoverX} containerWidth={width} className="min-w-[168px]">
          <div className="tabular-mono mb-1 font-semibold opacity-85 break-words">{labels[hoverIdx]}</div>
          {hoverItems.length === 0 ? (
            <div className="opacity-75">无流量</div>
          ) : (
            <>
              {hoverItems.slice(0, 8).map((item) => (
                <div key={item.key} className="flex items-center justify-between gap-4">
                  <span className="inline-flex min-w-0 items-center gap-1.5">
                    <span
                      className="inline-block size-2 shrink-0 rounded-[2px]"
                      style={{ backgroundColor: item.color }}
                    />
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="tabular-mono shrink-0">{formatChartValue(item.value, unit)}</span>
                </div>
              ))}
              {hoverItems.length > 8 && (
                <div className="mt-0.5 text-[11px] opacity-75">其余 {hoverItems.length - 8} 项…</div>
              )}
              <div className="mt-1 flex items-center justify-between gap-4 border-t border-white/20 pt-1">
                <span>合计</span>
                <span className="tabular-mono shrink-0">{formatChartValue(hoverTotal, unit)}</span>
              </div>
            </>
          )}
        </ChartTooltip>
      )}
    </div>
  )
}
