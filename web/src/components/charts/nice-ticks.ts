export interface NiceScale {
  max: number
  ticks: number[]
}

export function niceTicks(rawMax: number, targetCount = 4): NiceScale {
  if (!Number.isFinite(rawMax) || rawMax <= 0) {
    return { max: 4, ticks: [0, 1, 2, 3, 4] }
  }
  const rough = rawMax / targetCount
  const pow = 10 ** Math.floor(Math.log10(rough))
  const norm = rough / pow
  const stepFactor = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10
  const niceStep = stepFactor * pow
  const max = Math.ceil(rawMax / niceStep) * niceStep
  const ticks: number[] = []
  for (let v = 0; v <= max + niceStep * 0.001; v += niceStep) {
    ticks.push(Number.parseFloat(v.toFixed(4)))
  }
  return { max, ticks }
}

export function chooseByteUnit(maxBytes: number): { divisor: number; unit: string } {
  const units = [
    { divisor: 1024 ** 4, unit: 'TiB' },
    { divisor: 1024 ** 3, unit: 'GiB' },
    { divisor: 1024 ** 2, unit: 'MiB' },
    { divisor: 1024, unit: 'KiB' },
  ]
  for (const u of units) {
    if (maxBytes >= u.divisor) return u
  }
  return { divisor: 1, unit: 'B' }
}

export function chooseRateUnit(maxBps: number): { divisor: number; unit: string } {
  const units = [
    { divisor: 1024 ** 3, unit: 'GiB/s' },
    { divisor: 1024 ** 2, unit: 'MiB/s' },
    { divisor: 1024, unit: 'KiB/s' },
  ]
  for (const u of units) {
    if (maxBps >= u.divisor) return u
  }
  return { divisor: 1, unit: 'B/s' }
}

export function formatChartValue(v: number, unit: string): string {
  const digits = v >= 100 ? 0 : v >= 10 ? 1 : 2
  return `${Number.parseFloat(v.toFixed(digits))} ${unit}`
}

/** 将悬浮 tooltip 的水平 left 坐标钳位在图表容器可视范围内，防止窄屏裁切。 */
export function clampTooltipLeft(hoverX: number, containerWidth: number, tooltipWidth: number, pad = 8): number {
  const preferRight = hoverX + 12
  if (preferRight + tooltipWidth + pad <= containerWidth) {
    return Math.max(pad, preferRight)
  }
  return Math.max(pad, Math.min(hoverX - tooltipWidth - 12, containerWidth - tooltipWidth - pad))
}
