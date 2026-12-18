// The administrator chooses a calendar day, not a fixed number of 24-hour periods.
export function localDay(date: Date): string {
  const pad = (v: number) => String(v).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

export function planExpiryDate(days: number | 'year', current = 0, now = new Date()): string {
  if (days === 0) return 'permanent'
  const base = new Date(Math.max(now.getTime(), current * 1000))
  base.setHours(12, 0, 0, 0)
  if (days === 'year') {
    const month = base.getMonth()
    base.setFullYear(base.getFullYear() + 1)
    if (base.getMonth() !== month) base.setDate(0) // Feb 29 → Feb 28
  } else {
    base.setDate(base.getDate() + days)
  }
  return localDay(base)
}

export function planExpirySeconds(day: string, now = Date.now()): number | null {
  if (day === 'permanent') return 0
  if (!/^\d{4}-\d\d-\d\d$/.test(day)) return null
  const end = new Date(`${day}T23:59:59`)
  if (localDay(end) !== day || end.getTime() <= now) return null
  return Math.floor(end.getTime() / 1000)
}
