// L05: 淘汰日志行时同步裁剪已展开行的 ID 集合，防止长时间查看日志导致不可见 ID 无限增长。

export function pruneExpandedIds(
  prevExpanded: ReadonlySet<number>,
  keptLines: readonly { id: number }[],
): Set<number> {
  if (prevExpanded.size === 0) {
    return prevExpanded as Set<number>
  }
  if (keptLines.length === 0) {
    return new Set<number>()
  }
  const keptIds = new Set<number>()
  for (const line of keptLines) {
    keptIds.add(line.id)
  }
  let changed = false
  for (const id of prevExpanded) {
    if (!keptIds.has(id)) {
      changed = true
      break
    }
  }
  if (!changed) {
    return prevExpanded as Set<number>
  }
  const next = new Set<number>()
  for (const id of prevExpanded) {
    if (keptIds.has(id)) {
      next.add(id)
    }
  }
  return next
}
