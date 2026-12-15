/** 将悬浮 tooltip 的水平 left 坐标钳位在图表容器可视范围内，保证左右各留 >= pad (默认 8px)。 */
export function clampTooltipLeft(
  hoverX: number,
  containerWidth: number,
  tooltipWidth: number,
  pad = 8,
): number {
  const maxWidth = Math.max(0, containerWidth - pad * 2)
  const effectiveWidth = Math.min(Math.max(0, tooltipWidth), maxWidth)
  const maxLeft = Math.max(pad, containerWidth - effectiveWidth - pad)
  const preferRight = hoverX + 12
  if (preferRight + effectiveWidth + pad <= containerWidth) {
    return Math.max(pad, Math.min(preferRight, maxLeft))
  }
  const preferLeft = hoverX - effectiveWidth - 12
  return Math.max(pad, Math.min(preferLeft, maxLeft))
}

/** 估算单个横轴刻度文本的渲染像素宽度（支持 ASCII 与 CJK/全角字符）。 */
export function estimateLabelWidthPx(label: string, fontSizePx = 11): number {
  if (!label) return 0
  let px = 0
  for (let i = 0; i < label.length; i += 1) {
    const code = label.charCodeAt(i)
    px += code > 0x2e7f ? fontSizePx * 1.05 : fontSizePx * 0.65
  }
  return Math.ceil(px)
}

export interface XAxisTick {
  index: number
  label: string
  x: number
}

export interface SelectXAxisTicksOptions {
  /** 标签之间的最小额外留白像素（默认 12px） */
  paddingPx?: number
  /** 标签字号像素（默认 11px） */
  fontSizePx?: number
  /** 最后一个标签是否采用 textAnchor="end"（默认 true） */
  endAnchorLast?: boolean
  /** 第一个标签是否采用 textAnchor="start"（默认 true） */
  startAnchorFirst?: boolean
}

/**
 * 按真实估算文本宽度对横轴标签抽稀并去重：
 * - 任意两个保留标签之间既满足 minGapPx，也满足两者实际占位宽度 + paddingPx，防止任何重叠；
 * - 考虑首标签 start 锚点与末标签 end 锚点的实际边界，避免首尾裁切与碰撞；
 * - 相邻保留标签文本不重复（避免「21:21 21:21」）；
 * - 尽量展示末尾标签，若与倒数第二个碰撞则替换倒数第二个。
 */
export function selectXAxisTicks(
  labels: string[],
  positions: number[],
  minGapPx = 56,
  opts?: SelectXAxisTicksOptions,
): XAxisTick[] {
  const n = Math.min(labels.length, positions.length)
  if (n === 0) return []
  const result: XAxisTick[] = [{ index: 0, label: labels[0], x: positions[0] }]
  if (n === 1) return result

  const paddingPx = opts?.paddingPx ?? 12
  const fontSizePx = opts?.fontSizePx ?? 11
  const startAnchorFirst = opts?.startAnchorFirst ?? true
  const endAnchorLast = opts?.endAnchorLast ?? true

  const widths = labels.slice(0, n).map((lbl) => estimateLabelWidthPx(lbl, fontSizePx))

  const rightExtent = (idx: number) => {
    if (idx === 0 && startAnchorFirst) return widths[idx]
    if (idx === n - 1 && endAnchorLast) return 0
    return widths[idx] / 2
  }
  const leftExtent = (idx: number) => {
    if (idx === 0 && startAnchorFirst) return 0
    if (idx === n - 1 && endAnchorLast) return widths[idx]
    return widths[idx] / 2
  }
  const requiredGap = (prevIdx: number, nextIdx: number) =>
    Math.max(minGapPx, rightExtent(prevIdx) + leftExtent(nextIdx) + paddingPx)

  for (let i = 1; i < n - 1; i += 1) {
    const lbl = labels[i]
    const pos = positions[i]
    const prev = result[result.length - 1]
    if (!lbl || lbl === prev.label) continue
    if (pos - prev.x < requiredGap(prev.index, i)) continue
    result.push({ index: i, label: lbl, x: pos })
  }

  const lastIdx = n - 1
  const lastLabel = labels[lastIdx]
  const lastX = positions[lastIdx]
  if (lastLabel) {
    const prev = result[result.length - 1]
    if (lastLabel !== prev.label) {
      if (lastX - prev.x >= requiredGap(prev.index, lastIdx)) {
        result.push({ index: lastIdx, label: lastLabel, x: lastX })
      } else if (result.length >= 2) {
        const prevPrev = result[result.length - 2]
        if (lastLabel !== prevPrev.label && lastX - prevPrev.x >= requiredGap(prevPrev.index, lastIdx)) {
          result[result.length - 1] = { index: lastIdx, label: lastLabel, x: lastX }
        }
      }
    }
  }
  return result
}
