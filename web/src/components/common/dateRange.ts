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

export function fmtDateYMD(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return '—'
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}
