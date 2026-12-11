import type { DateRangePreset, DateRangeValue } from './DateRangePicker'

export function formatDateInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

export function defaultDateRange(preset: DateRangePreset = 'this_month'): DateRangeValue {
  const now = new Date()
  const from = new Date(now.getTime() - 29 * 86400 * 1000)
  return {
    preset,
    fromDate: formatDateInput(from),
    toDate: formatDateInput(now),
  }
}

export function dateRangeToQueryParams(val: DateRangeValue): {
  range?: string
  from?: number
  to?: number
} {
  if (val.preset !== 'custom') {
    return { range: val.preset }
  }
  const fromTs = val.fromDate
    ? Math.floor(new Date(`${val.fromDate}T00:00:00`).getTime() / 1000)
    : undefined
  const toTs = val.toDate
    ? Math.floor(new Date(`${val.toDate}T23:59:59`).getTime() / 1000)
    : undefined
  if (fromTs && toTs && fromTs <= toTs) {
    return { from: fromTs, to: toTs }
  }
  return { range: 'last_30d' }
}

/** 将任意 DateRangeValue（含本月/近30天/上月/自定义）解析为具体 Unix 秒时间戳区间，供仅接受 from/to 的接口使用 */
export function resolveDateRangeTimestamps(val: DateRangeValue): {
  from: number
  to: number
} {
  const now = new Date()
  if (val.preset === 'custom') {
    const fromTs = val.fromDate
      ? Math.floor(new Date(`${val.fromDate}T00:00:00`).getTime() / 1000)
      : undefined
    const toTs = val.toDate
      ? Math.floor(new Date(`${val.toDate}T23:59:59`).getTime() / 1000)
      : undefined
    if (fromTs && toTs && fromTs <= toTs) {
      return { from: fromTs, to: toTs }
    }
  }
  if (val.preset === 'this_month') {
    const start = new Date(now.getFullYear(), now.getMonth(), 1, 0, 0, 0)
    return {
      from: Math.floor(start.getTime() / 1000),
      to: Math.floor(now.getTime() / 1000),
    }
  }
  if (val.preset === 'last_month') {
    const start = new Date(now.getFullYear(), now.getMonth() - 1, 1, 0, 0, 0)
    const end = new Date(now.getFullYear(), now.getMonth(), 0, 23, 59, 59)
    return {
      from: Math.floor(start.getTime() / 1000),
      to: Math.floor(end.getTime() / 1000),
    }
  }
  // last_30d 或兜底
  const endTs = Math.floor(now.getTime() / 1000)
  return {
    from: endTs - 30 * 86400,
    to: endTs,
  }
}

export function fmtDateYMD(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return '—'
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}
