import { useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { clampTooltipLeft } from './nice-ticks'

export interface ChartTooltipProps {
  /** 锚点 X（相对图表容器左边，px） */
  anchorX: number
  /** 可选锚点 Y（相对图表容器顶部，px）；未传时固定在顶部 16px */
  anchorY?: number
  /** 图表容器宽度（px） */
  containerWidth: number
  /** 可选图表容器高度（px），传入 anchorY 时用于纵向钳位 */
  containerHeight?: number
  /** 容器左右安全边距（默认 8px） */
  pad?: number
  className?: string
  children: ReactNode
}

/**
 * 通用图表悬浮提示框：
 * - 在 useLayoutEffect 中测量真实渲染宽度后再定位，首次显示不闪到错误位置；
 * - 始终钳位在容器内（左右各 >= 8px），最大宽度为容器宽减 16px，超长名称自动换行/截断。
 */
export function ChartTooltip({
  anchorX,
  anchorY,
  containerWidth,
  containerHeight,
  pad = 8,
  className = '',
  children,
}: ChartTooltipProps) {
  const tipRef = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState<{ left: number; top: number; measured: boolean }>({
    left: pad,
    top: 16,
    measured: false,
  })

  const maxWidth = Math.max(0, containerWidth - pad * 2)

  useLayoutEffect(() => {
    const el = tipRef.current
    if (!el) return
    const rect = el.getBoundingClientRect()
    const realContainerW =
      containerWidth > 0 ? containerWidth : el.parentElement?.clientWidth ?? 0
    const left = clampTooltipLeft(anchorX, realContainerW, rect.width, pad)
    let top = 16
    if (anchorY !== undefined) {
      const realContainerH =
        containerHeight && containerHeight > 0
          ? containerHeight
          : el.parentElement?.clientHeight ?? 0
      const preferAbove = anchorY - rect.height - 10
      const preferBelow = anchorY + 12
      if (preferAbove >= pad) {
        top = preferAbove
      } else if (realContainerH > 0 && preferBelow + rect.height + pad <= realContainerH) {
        top = preferBelow
      } else if (realContainerH > 0) {
        top = Math.max(pad, realContainerH - rect.height - pad)
      } else {
        top = Math.max(pad, preferBelow)
      }
    }
    setPos({ left, top, measured: true })
  }, [anchorX, anchorY, containerWidth, containerHeight, pad, children])

  return (
    <div
      ref={tipRef}
      role="tooltip"
      data-chart-tooltip="true"
      className={`pointer-events-none absolute z-20 rounded-[8px] bg-foreground px-3 py-2 text-[12px] text-card shadow-[var(--shadow-popover)] break-words ${className}`}
      style={{
        left: pos.left,
        top: pos.top,
        maxWidth: maxWidth > 0 ? maxWidth : undefined,
        visibility: pos.measured ? 'visible' : 'hidden',
      }}
    >
      {children}
    </div>
  )
}
