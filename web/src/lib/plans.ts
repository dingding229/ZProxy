import type { PlanCountMode, PlanPeriodKind, UserPlanStatus } from '@/api/plans'
import { fmtBytes } from '@/lib/format'

export const GIB = 1024 * 1024 * 1024

export const COUNT_MODE_LABELS: Record<PlanCountMode, string> = {
  both: '双向（上行+下行）',
  down: '仅下行',
  up: '仅上行',
  max: '取较大值',
}

export const COUNT_MODE_SHORT: Record<PlanCountMode, string> = {
  both: '双向',
  down: '下行',
  up: '上行',
  max: '取大',
}

export const PERIOD_KIND_LABELS: Record<PlanPeriodKind, string> = {
  monthly: '按月重置',
  days: '按天循环',
  none: '不重置（一次性总量）',
}

export const USER_PLAN_STATUS_META: Record<
  UserPlanStatus,
  { label: string; variant: 'success' | 'warning' | 'destructive' | 'default' }
> = {
  active: { label: '生效中', variant: 'success' },
  exhausted: { label: '已用尽', variant: 'warning' },
  expired: { label: '已到期', variant: 'destructive' },
  disabled: { label: '已停用', variant: 'default' },
}

export function formatPlanQuota(quotaBytes: number, extraBytes = 0): string {
  if (quotaBytes <= 0) return '不限量'
  const total = quotaBytes + Math.max(0, extraBytes)
  return fmtBytes(total)
}

export function formatPlanPeriod(
  periodKind: PlanPeriodKind,
  resetDay: number,
  periodDays: number,
): string {
  if (periodKind === 'monthly') {
    return resetDay === 0 ? '每月 · 绑定日重置' : `每月 ${resetDay} 日重置`
  }
  if (periodKind === 'days') {
    return `每 ${periodDays || 30} 天重置`
  }
  return '一次性总量'
}

export function formatCountRule(mode: PlanCountMode, multiplier: number): string {
  const base = COUNT_MODE_SHORT[mode] ?? mode
  const m = Number.isFinite(multiplier) && multiplier > 0 ? multiplier : 1
  return m === 1 ? base : `${base} ×${m}`
}

export function formatExpiryRemaining(expiresAt: number, nowSec = Math.floor(Date.now() / 1000)): {
  label: string
  daysLeft: number | null
  warn: boolean
  expired: boolean
} {
  if (!expiresAt || expiresAt <= 0) {
    return { label: '永久', daysLeft: null, warn: false, expired: false }
  }
  const diff = expiresAt - nowSec
  if (diff <= 0) {
    return { label: '已到期', daysLeft: 0, warn: false, expired: true }
  }
  const days = Math.ceil(diff / 86400)
  return {
    label: `剩 ${days} 天`,
    daysLeft: days,
    warn: days < 7,
    expired: false,
  }
}

export function formatShortDate(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return '—'
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}
