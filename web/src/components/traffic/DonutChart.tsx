import { fmtBytes } from '@/lib/format'

export interface DonutSlice {
  key: string
  label: string
  value: number
  color: string
}

export function DonutChart({
  slices,
  totalLabel = '总流量',
  size = 176,
}: {
  slices: DonutSlice[]
  totalLabel?: string
  size?: number
}) {
  const nonZero = slices.filter((s) => s.value > 0)
  const total = nonZero.reduce((sum, s) => sum + s.value, 0)
  const strokeW = Math.max(8, Math.round(size * 0.125))
  const r = Math.max(8, size / 2 - strokeW / 2 - 2)
  const cx = size / 2
  const cy = size / 2
  const circ = 2 * Math.PI * r

  const arcs = nonZero.reduce<Array<DonutSlice & { dash: number; offset: number; pct: number }>>(
    (acc, s) => {
      const prevDash = acc.reduce((sum, item) => sum + item.dash, 0)
      const pct = total > 0 ? s.value / total : 0
      const dash = pct * circ
      acc.push({ ...s, dash, offset: -prevDash, pct })
      return acc
    },
    [],
  )

  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-center sm:justify-around">
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          role="img"
          aria-label={`${totalLabel}：${fmtBytes(total)}`}
        >
          <circle
            cx={cx}
            cy={cy}
            r={r}
            fill="none"
            stroke="var(--border)"
            strokeWidth={strokeW}
          />
          {arcs.map((a) => (
            <circle
              key={a.key}
              cx={cx}
              cy={cy}
              r={r}
              fill="none"
              stroke={a.color}
              strokeWidth={strokeW}
              strokeDasharray={`${a.dash} ${circ - a.dash}`}
              strokeDashoffset={a.offset}
              transform={`rotate(-90 ${cx} ${cy})`}
            />
          ))}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-[11px] text-muted-foreground">{totalLabel}</span>
          <span className="tabular-mono text-[14px] font-bold text-foreground">
            {fmtBytes(total)}
          </span>
        </div>
      </div>

      <div className="flex min-w-[170px] flex-1 flex-col gap-2">
        {slices.map((s) => {
          const pct = total > 0 ? (s.value / total) * 100 : 0
          return (
            <div key={s.key} className="flex items-center justify-between gap-3 text-[12.5px]">
              <span className="flex items-center gap-2 text-foreground">
                <span
                  className="inline-block size-2.5 shrink-0 rounded-[3px]"
                  style={{ backgroundColor: s.color }}
                />
                <span>{s.label}</span>
              </span>
              <span className="tabular-mono text-muted-foreground">
                {fmtBytes(s.value)} ({pct.toFixed(1)}%)
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}
