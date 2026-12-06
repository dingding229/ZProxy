export function Sparkline({
  values,
  online = true,
  width = 76,
  height = 22,
  color,
  ariaLabel = '趋势迷你图',
}: {
  values: number[]
  online?: boolean
  width?: number
  height?: number
  color?: string
  ariaLabel?: string
}) {
  if (!values.length) {
    return <span className="text-muted-foreground">—</span>
  }
  const max = Math.max(...values, 1)
  const stroke = color ?? (online ? 'var(--primary)' : 'var(--muted-subtle)')
  const pts = values
    .map((v, i) => {
      const px = values.length > 1 ? (i / (values.length - 1)) * width : width / 2
      const py = height - (v / max) * (height - 4) - 2
      return `${px.toFixed(1)},${py.toFixed(1)}`
    })
    .join(' ')

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      className="block shrink-0"
      role="img"
      aria-label={ariaLabel}
      data-chart="sparkline"
    >
      {values.length > 1 ? (
        <polyline
          fill="none"
          stroke={stroke}
          strokeWidth="1.6"
          strokeLinejoin="round"
          strokeLinecap="round"
          points={pts}
        />
      ) : (
        <circle
          cx={width / 2}
          cy={height - (values[0] / max) * (height - 4) - 2}
          r="2.2"
          fill={stroke}
        />
      )}
    </svg>
  )
}
