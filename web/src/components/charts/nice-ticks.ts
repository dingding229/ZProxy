import { fmtTime } from '@/lib/format'
import {
  clampTooltipLeft as clampTooltipLeftImpl,
  estimateLabelWidthPx as estimateLabelWidthPxImpl,
  selectXAxisTicks as selectXAxisTicksImpl,
  type SelectXAxisTicksOptions,
  type XAxisTick,
} from './chart-math'

export type { SelectXAxisTicksOptions, XAxisTick }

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

export function clampTooltipLeft(hoverX: number, containerWidth: number, tooltipWidth: number, pad = 8): number {
  return clampTooltipLeftImpl(hoverX, containerWidth, tooltipWidth, pad)
}

export function estimateLabelWidthPx(label: string, fontSizePx = 11): number {
  return estimateLabelWidthPxImpl(label, fontSizePx)
}

/**
 * 按纵轴刻度文本最大字符数动态估算左边距，避免「800 KiB/s」等长刻度被左侧裁切。
 */
export function computeYAxisPadLeft(ticks: number[], unit: string, minPad = 54): number {
  let maxChars = 0
  for (let i = 0; i < ticks.length; i += 1) {
    const label = i === ticks.length - 1 && unit ? `${ticks[i]} ${unit}` : String(ticks[i])
    if (label.length > maxChars) maxChars = label.length
  }
  const estimated = Math.ceil(maxChars * 7.2) + 14
  return Math.max(minPad, Math.min(128, estimated))
}

export function selectXAxisTicks(
  labels: string[],
  positions: number[],
  minGapPx = 56,
  opts?: SelectXAxisTicksOptions,
): XAxisTick[] {
  return selectXAxisTicksImpl(labels, positions, minGapPx, opts)
}

export interface RawTrafficPoint {
  time: number
  up: number
  down: number
}

export interface FilledTrafficPoint {
  time: number
  label: string
  up: number
  down: number
}

/**
 * 为按小时/按天流量序列补齐缺失时段（填 0），保证画出完整时间轴且不晚于当前时间（按系统时区格式化）。
 * 若原始数据为空，则返回空数组以保留空状态文案。
 */
export function fillTrafficSeries(
  points: RawTrafficPoint[],
  opts: {
    granularity: 'hour' | 'day'
    count: number
    nowSec?: number
    formatLabel?: (ts: number) => string
  },
): FilledTrafficPoint[] {
  if (!points.length || opts.count <= 0) return []
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000)

  if (opts.granularity === 'hour') {
    const endHour = Math.floor(nowSec / 3600) * 3600
    const startHour = endHour - (opts.count - 1) * 3600
    const buckets = new Map<number, { up: number; down: number }>()
    for (const p of points) {
      const h = Math.floor(p.time / 3600) * 3600
      if (h < startHour || h > endHour) continue
      const cur = buckets.get(h)
      if (cur) {
        cur.up += p.up
        cur.down += p.down
      } else {
        buckets.set(h, { up: p.up, down: p.down })
      }
    }
    const fmt = opts.formatLabel ?? ((ts: number) => fmtTime(ts, 'hm'))
    const out: FilledTrafficPoint[] = []
    for (let i = 0; i < opts.count; i += 1) {
      const ts = startHour + i * 3600
      const v = buckets.get(ts)
      out.push({
        time: ts,
        label: fmt(ts),
        up: v?.up ?? 0,
        down: v?.down ?? 0,
      })
    }
    return out
  }

  // granularity === 'day'：按系统时区日期键（YYYY-MM-DD）对齐并补 0，不晚于今天
  const todayKey = fmtTime(nowSec, 'date')
  const daySlots: Array<{ key: string; ts: number }> = []
  const seenKeys = new Set<string>()
  for (let offset = opts.count - 1; offset >= 0; offset -= 1) {
    const ts = nowSec - offset * 86400
    const key = fmtTime(ts, 'date')
    if (seenKeys.has(key) || key > todayKey) continue
    seenKeys.add(key)
    daySlots.push({ key, ts })
  }
  const buckets = new Map<string, { up: number; down: number }>()
  for (const p of points) {
    const key = fmtTime(p.time, 'date')
    if (!seenKeys.has(key)) continue
    const cur = buckets.get(key)
    if (cur) {
      cur.up += p.up
      cur.down += p.down
    } else {
      buckets.set(key, { up: p.up, down: p.down })
    }
  }
  const fmt = opts.formatLabel ?? ((ts: number) => fmtTime(ts, 'md'))
  return daySlots.map((slot) => {
    const v = buckets.get(slot.key)
    return {
      time: slot.ts,
      label: fmt(slot.ts),
      up: v?.up ?? 0,
      down: v?.down ?? 0,
    }
  })
}
