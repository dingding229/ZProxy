import type { ExtNodePreviewItem } from '../api/extSources'

type Row = Pick<ExtNodePreviewItem, 'key' | 'removed' | 'skipped_reason'>

export function splitExtNodes<T extends Row>(rows: T[]) {
  const active = rows.filter((n) => !n.removed)
  const removed = rows.filter((n) => n.removed)
  const eligible = active.filter((n) => n.key && !n.skipped_reason).map((n) => n.key)
  return { active, removed, eligible }
}

export function toggleExtSelection(selected: string[], keys: string[], checked: boolean) {
  const next = new Set(selected)
  for (const key of keys) {
    if (checked) next.add(key)
    else next.delete(key)
  }
  return [...next]
}
