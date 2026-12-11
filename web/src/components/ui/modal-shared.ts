import { createContext, useContext, useEffect, useRef, type RefObject } from 'react'

const modalStack: symbol[] = []
let savedOverflow = ''

/** 当前是否存在任意已打开的 Dialog / Drawer / ConfirmDialog */
export function hasOpenModal(): boolean {
  return modalStack.length > 0
}

const ModalCloseContext = createContext<(() => void) | null>(null)

export const ModalCloseProvider = ModalCloseContext.Provider

/**
 * 在 Dialog / Drawer 内部（含 footer）调用以请求关闭当前弹窗；
 * 若弹窗处于 dirty 状态，会自动触发「放弃未保存的修改？」二次确认，不会绕过。
 */
export function useModalRequestClose(): (() => void) | null {
  return useContext(ModalCloseContext)
}

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ')

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.offsetParent !== null || el === document.activeElement,
  )
}

/**
 * 共享弹窗/抽屉行为：
 * - 通过模块级弹窗栈保证只有栈顶弹窗处理 Escape 与 Tab 焦点陷阱；
 * - onOpenChange / closeable 存入 ref，避免父组件重渲染导致重复初始化或焦点跳回首元素；
 * - body 滚动锁定与焦点还原仅在 open 切换时各执行一次。
 */
export function useModalBehavior(
  open: boolean,
  onOpenChange: (open: boolean) => void,
  containerRef: RefObject<HTMLElement | null>,
  closeable = true,
) {
  const onOpenChangeRef = useRef(onOpenChange)
  const closeableRef = useRef(closeable)
  useEffect(() => {
    onOpenChangeRef.current = onOpenChange
    closeableRef.current = closeable
  })

  useEffect(() => {
    if (!open) return

    const modalId = Symbol('modal')
    const prevFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null

    if (modalStack.length === 0) {
      savedOverflow = document.body.style.overflow
      document.body.style.overflow = 'hidden'
    }
    modalStack.push(modalId)

    const rafId = window.requestAnimationFrame(() => {
      if (modalStack[modalStack.length - 1] !== modalId) return
      const box = containerRef.current
      if (!box) return
      if (box.contains(document.activeElement)) return
      const firstInput = box.querySelector<HTMLElement>(
        'input:not([disabled]):not([type="hidden"]):not([type="checkbox"]):not([type="radio"]), textarea:not([disabled]), select:not([disabled])',
      )
      if (firstInput && firstInput.offsetParent !== null) {
        firstInput.focus({ preventScroll: true })
        return
      }
      const focusables = getFocusableElements(box)
      if (focusables.length > 0) {
        focusables[0].focus({ preventScroll: true })
      } else {
        box.focus({ preventScroll: true })
      }
    })

    const onKey = (e: KeyboardEvent) => {
      // 仅栈顶弹窗响应 Escape 与 Tab，避免嵌套弹窗按一次 Esc 全部关闭或互抢焦点
      if (modalStack[modalStack.length - 1] !== modalId) return

      if (e.key === 'Escape') {
        if (e.defaultPrevented) return
        if (closeableRef.current) {
          e.preventDefault()
          e.stopPropagation()
          onOpenChangeRef.current(false)
        }
        return
      }
      if (e.key !== 'Tab') return
      const box = containerRef.current
      if (!box) return
      const focusables = getFocusableElements(box)
      if (focusables.length === 0) {
        e.preventDefault()
        return
      }
      const first = focusables[0]
      const last = focusables[focusables.length - 1]
      if (e.shiftKey) {
        if (document.activeElement === first || !box.contains(document.activeElement)) {
          e.preventDefault()
          last.focus()
        }
      } else if (document.activeElement === last || !box.contains(document.activeElement)) {
        e.preventDefault()
        first.focus()
      }
    }

    document.addEventListener('keydown', onKey)
    return () => {
      window.cancelAnimationFrame(rafId)
      document.removeEventListener('keydown', onKey)
      const idx = modalStack.lastIndexOf(modalId)
      if (idx !== -1) {
        modalStack.splice(idx, 1)
      }
      if (modalStack.length === 0) {
        document.body.style.overflow = savedOverflow
      }
      if (prevFocused && prevFocused.isConnected) {
        prevFocused.focus({ preventScroll: true })
      }
    }
  }, [open, containerRef])
}
