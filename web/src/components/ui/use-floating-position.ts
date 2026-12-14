import { useCallback, useLayoutEffect, useRef, useState, type CSSProperties, type RefObject } from 'react'

export type FloatingSide = 'bottom' | 'top' | 'right' | 'left'

export interface UseFloatingPositionOptions {
  open: boolean
  triggerRef: RefObject<HTMLElement | null>
  floatingRef: RefObject<HTMLElement | null>
  /** 首选展开方向，默认 'bottom' */
  preferredSide?: 'bottom' | 'top' | 'right'
  /** 水平对齐方式，默认 'start'（Tooltip 可选 'center'） */
  align?: 'start' | 'center'
  /** 触发器与浮层间距（px），默认 4 */
  offset?: number
  /** 与视口边界保留的最小边距（px），默认 8 */
  viewportPadding?: number
  /** 最大高度上限（px），如 256（max-h-64）；0 表示不额外设上限 */
  maxHeight?: number
  /** 是否保证浮层最小宽度不小于触发器宽度，默认 true */
  matchTriggerWidth?: boolean
  /** 额外最小宽度下限（px），默认 0；实际最小宽度取 max(triggerWidth, minWidth) 并受视口宽度限制 */
  minWidth?: number
  /** 触发器滚出视口或所属滚动容器视野时的回调 */
  onTriggerOutOfView?: () => void
}

export interface FloatingPositionState {
  style: CSSProperties
  side: FloatingSide
  maxHeight: number | undefined
  ready: boolean
}

function isTriggerClippedOutOfView(trigger: HTMLElement, rect: DOMRect, vw: number, vh: number): boolean {
  if (rect.width === 0 && rect.height === 0) return true
  if (rect.bottom <= 0 || rect.top >= vh || rect.right <= 0 || rect.left >= vw) {
    return true
  }
  let el: HTMLElement | null = trigger.parentElement
  while (el && el !== document.body && el !== document.documentElement) {
    const cs = window.getComputedStyle(el)
    const oy = cs.overflowY
    const ox = cs.overflowX
    const clipsY = oy === 'auto' || oy === 'scroll' || oy === 'hidden' || oy === 'clip'
    const clipsX = ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip'
    if (clipsY || clipsX) {
      const pr = el.getBoundingClientRect()
      if (clipsY && (rect.bottom <= pr.top || rect.top >= pr.bottom)) {
        return true
      }
      if (clipsX && (rect.right <= pr.left || rect.left >= pr.right)) {
        return true
      }
    }
    el = el.parentElement
  }
  return false
}

/**
 * 通用浮层定位 hook：配合 Portal + fixed 定位，避免浮层被 Dialog / Drawer / overflow 容器裁切。
 * - 自动翻转（bottom <-> top，right <-> left）
 * - 按可用视口空间计算最大高度且不超过 maxHeight
 * - 监听窗口 resize、任意祖先滚动（capture）与元素尺寸变化并实时重算
 * - 触发器滚出视野时回调 onTriggerOutOfView
 */
export function useFloatingPosition({
  open,
  triggerRef,
  floatingRef,
  preferredSide = 'bottom',
  align = 'start',
  offset = 4,
  viewportPadding = 8,
  maxHeight = 256,
  matchTriggerWidth = true,
  minWidth: floorMinWidth = 0,
  onTriggerOutOfView,
}: UseFloatingPositionOptions): FloatingPositionState {
  const onOutRef = useRef(onTriggerOutOfView)
  useLayoutEffect(() => {
    onOutRef.current = onTriggerOutOfView
  })

  const [state, setState] = useState<FloatingPositionState>({
    style: { position: 'fixed', top: 0, left: 0, visibility: 'hidden' },
    side: preferredSide,
    maxHeight: maxHeight > 0 ? maxHeight : undefined,
    ready: false,
  })

  const update = useCallback(
    (allowCloseOnOutOfView: boolean) => {
      const trigger = triggerRef.current
      if (!trigger) return

      const rect = trigger.getBoundingClientRect()
      const vw = window.innerWidth
      const vh = window.innerHeight

      if (allowCloseOnOutOfView && onOutRef.current && isTriggerClippedOutOfView(trigger, rect, vw, vh)) {
        onOutRef.current()
        return
      }

      const floating = floatingRef.current
      const maxViewportW = Math.max(0, vw - viewportPadding * 2)

      if (preferredSide === 'right') {
        const panelW = floating ? Math.min(floating.offsetWidth, maxViewportW) : 160
        const panelH = floating ? floating.offsetHeight : 32
        const spaceRight = vw - rect.right - offset - viewportPadding
        const spaceLeft = rect.left - offset - viewportPadding
        let side: FloatingSide = 'right'
        let left = rect.right + offset
        if (spaceRight < panelW && spaceLeft > spaceRight) {
          side = 'left'
          left = rect.left - offset - panelW
        }
        left = Math.max(viewportPadding, Math.min(left, vw - panelW - viewportPadding))
        let top = rect.top + rect.height / 2 - panelH / 2
        top = Math.max(viewportPadding, Math.min(top, vh - panelH - viewportPadding))
        setState({
          side,
          maxHeight: undefined,
          ready: true,
          style: {
            position: 'fixed',
            top: Math.round(top),
            left: Math.round(left),
            maxWidth: maxViewportW,
          },
        })
        return
      }

      const spaceBelow = Math.max(0, vh - rect.bottom - offset - viewportPadding)
      const spaceAbove = Math.max(0, rect.top - offset - viewportPadding)

      // 优先使用实际内容高度判断下方空间是否充足；首次渲染前以 maxHeight 为保守估计
      const measuredContentH = floating ? floating.scrollHeight : 0
      const capH = maxHeight > 0 ? maxHeight : Math.max(spaceBelow, spaceAbove)
      const desiredH = measuredContentH > 0 ? Math.min(measuredContentH, capH) : Math.min(capH, 200)

      let side: FloatingSide = preferredSide
      if (preferredSide === 'bottom') {
        if (spaceBelow < desiredH && spaceAbove > spaceBelow) {
          side = 'top'
        }
      } else if (preferredSide === 'top') {
        if (spaceAbove < desiredH && spaceBelow > spaceAbove) {
          side = 'bottom'
        }
      }

      const availableH = side === 'bottom' ? spaceBelow : spaceAbove
      const computedMaxH =
        maxHeight > 0 ? Math.max(40, Math.min(maxHeight, Math.floor(availableH))) : Math.max(40, Math.floor(availableH))

      const minWidth =
        matchTriggerWidth || floorMinWidth > 0
          ? Math.min(Math.max(matchTriggerWidth ? rect.width : 0, floorMinWidth), maxViewportW)
          : undefined
      const measuredW = floating ? floating.offsetWidth : 0
      const effectiveW = Math.min(Math.max(measuredW, minWidth ?? 0), maxViewportW)

      let left = align === 'center' ? rect.left + rect.width / 2 - effectiveW / 2 : rect.left
      const maxLeft = Math.max(viewportPadding, vw - effectiveW - viewportPadding)
      left = Math.max(viewportPadding, Math.min(left, maxLeft))

      const style: CSSProperties = {
        position: 'fixed',
        left: Math.round(left),
        maxWidth: maxViewportW,
        maxHeight: computedMaxH,
      }
      if (minWidth !== undefined) {
        style.minWidth = Math.round(minWidth)
      }
      if (side === 'bottom') {
        style.top = Math.round(rect.bottom + offset)
      } else {
        // 向上翻转时用 bottom 锚定在触发器正上方，内容高度动态变化（如搜索过滤）时不会跳动
        style.bottom = Math.round(vh - rect.top + offset)
      }

      setState({
        side,
        maxHeight: computedMaxH,
        ready: true,
        style,
      })
    },
    [align, floatingRef, floorMinWidth, matchTriggerWidth, maxHeight, offset, preferredSide, triggerRef, viewportPadding],
  )

  useLayoutEffect(() => {
    if (!open) {
      setState((prev) => (prev.ready ? { ...prev, ready: false } : prev))
      return
    }

    update(false)
    // 首帧渲染后 floatingRef 已有准确宽高，补算一次以精确水平夹紧与翻转判断
    let rafId = window.requestAnimationFrame(() => update(false))

    const scheduleUpdate = (checkOutOfView: boolean) => {
      window.cancelAnimationFrame(rafId)
      rafId = window.requestAnimationFrame(() => update(checkOutOfView))
    }

    const onScroll = (e: Event) => {
      // 浮层内部滚动不应触发关闭或重算
      if (floatingRef.current && e.target instanceof Node && floatingRef.current.contains(e.target)) {
        return
      }
      scheduleUpdate(true)
    }
    const onResize = () => scheduleUpdate(false)

    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', onResize)

    let ro: ResizeObserver | null = null
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(() => scheduleUpdate(false))
      if (triggerRef.current) ro.observe(triggerRef.current)
      if (floatingRef.current) ro.observe(floatingRef.current)
    }

    return () => {
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', onResize)
      ro?.disconnect()
    }
  }, [open, update, triggerRef, floatingRef])

  return state
}
