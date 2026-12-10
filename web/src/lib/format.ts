const BYTE_UNITS = [
  [1024 ** 4, 'TiB'],
  [1024 ** 3, 'GiB'],
  [1024 ** 2, 'MiB'],
  [1024, 'KiB'],
] as const

const RATE_UNITS = [
  [1024 ** 3, 'GiB/s'],
  [1024 ** 2, 'MiB/s'],
  [1024, 'KiB/s'],
] as const

function trimNum(value: number, decimals: number): string {
  return String(Number.parseFloat(value.toFixed(decimals)))
}

export function fmtBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes === 0) return '0 B'
  for (const [unit, label] of BYTE_UNITS) {
    if (bytes >= unit) {
      const val = bytes / unit
      const digits = val >= 100 ? 0 : val >= 10 ? 1 : 2
      return `${trimNum(val, digits)} ${label}`
    }
  }
  return `${Math.round(bytes)} B`
}

export function fmtRate(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps) || bps <= 0) return '0 B/s'
  for (const [unit, label] of RATE_UNITS) {
    if (bps >= unit) {
      const val = bps / unit
      const digits = val >= 100 ? 0 : 1
      return `${trimNum(val, digits)} ${label}`
    }
  }
  return `${Math.round(bps)} B/s`
}

export function fmtPct(pct: number | null | undefined): string {
  if (pct == null || !Number.isFinite(pct)) return '—'
  const clamped = Math.min(100, Math.max(0, pct))
  return `${clamped.toFixed(1)}%`
}

export function calcPct(used: number, total: number): number {
  if (!total || total <= 0) return 0
  return Math.min(100, Math.max(0, (used / total) * 100))
}

export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return '—'
  const s = Math.floor(seconds)
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  const rem = s % 60
  if (d > 0) return `${d}天 ${h}时`
  if (h > 0) return `${h}时 ${m}分`
  if (m > 0) return `${m}m ${rem}s`
  return `${rem}s`
}

let displayTimeZone: string | undefined
const formatterCache = new Map<string, Intl.DateTimeFormat>()

/** 设置前端时间格式化使用的 IANA 时区（留空则回退浏览器本地时区）。 */
export function setDisplayTimeZone(tz: string | null | undefined): void {
  const clean = (tz ?? '').trim()
  if (!clean) {
    displayTimeZone = undefined
    return
  }
  try {
    new Intl.DateTimeFormat('en-CA', { timeZone: clean })
    displayTimeZone = clean
  } catch {
    displayTimeZone = undefined
  }
}

function getDateParts(d: Date): {
  year: string
  month: string
  day: string
  hour: string
  minute: string
  second: string
} {
  const tzKey = displayTimeZone ?? '__local__'
  let fmt = formatterCache.get(tzKey)
  if (!fmt) {
    fmt = new Intl.DateTimeFormat('en-GB', {
      timeZone: displayTimeZone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    })
    formatterCache.set(tzKey, fmt)
  }
  const parts = fmt.formatToParts(d)
  const map: Record<string, string> = {}
  for (const p of parts) {
    if (p.type !== 'literal') map[p.type] = p.value
  }
  return {
    year: map.year ?? String(d.getFullYear()),
    month: map.month ?? String(d.getMonth() + 1).padStart(2, '0'),
    day: map.day ?? String(d.getDate()).padStart(2, '0'),
    hour: map.hour ?? String(d.getHours()).padStart(2, '0'),
    minute: map.minute ?? String(d.getMinutes()).padStart(2, '0'),
    second: map.second ?? String(d.getSeconds()).padStart(2, '0'),
  }
}

export function fmtTime(
  unixSec: number | null | undefined,
  style: 'relative' | 'full' | 'hm' | 'md' | 'date' = 'full',
): string {
  if (!unixSec || !Number.isFinite(unixSec) || unixSec <= 0) return style === 'relative' ? '从未' : '—'
  const d = new Date(unixSec * 1000)
  if (style === 'relative') {
    const diff = Math.floor(Date.now() / 1000) - unixSec
    if (diff < -5) {
      const p = getDateParts(d)
      return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`
    }
    if (diff < 5) return '刚刚'
    if (diff < 60) return `${diff} 秒前`
    if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`
    if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`
    return `${Math.floor(diff / 86400)} 天前`
  }
  const p = getDateParts(d)
  if (style === 'hm') {
    return `${p.hour}:${p.minute}`
  }
  if (style === 'md') {
    return `${p.month}-${p.day}`
  }
  if (style === 'date') {
    return `${p.year}-${p.month}-${p.day}`
  }
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`
}

export function maskSecret(val: string | null | undefined): string {
  const s = String(val ?? '')
  if (!s) return '—'
  if (s.length <= 10) return '••••••••'
  return `${s.slice(0, 4)}••••••••${s.slice(-4)}`
}
