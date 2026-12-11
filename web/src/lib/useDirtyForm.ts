import { useEffect, useRef, useSyncExternalStore } from 'react'

const dirtyTokens = new Set<symbol>()
const listeners = new Set<() => void>()
let bypassUntil = 0

function notify() {
  for (const fn of listeners) fn()
}

function subscribe(cb: () => void) {
  listeners.add(cb)
  return () => {
    listeners.delete(cb)
  }
}

function getSnapshot(): boolean {
  if (Date.now() < bypassUntil) return false
  return dirtyTokens.size > 0
}

/** 临时解除离开拦截（用于修改 admin_path 后整页跳转等预期离开场景） */
export function bypassUnsavedGuard(ms = 3000) {
  bypassUntil = Date.now() + ms
  notify()
}

export function hasAnyUnsavedChanges(): boolean {
  return getSnapshot()
}

export function useHasUnsavedChanges(): boolean {
  return useSyncExternalStore(subscribe, getSnapshot, () => false)
}

/**
 * 表单未保存更改保护（UIPOLISH1 §3.2）：
 * - 向全局注册当前表单的 dirty 状态；
 * - 由 AppLayout 挂载的 UnsavedNavigationBlocker 统一处理：
 *   1) 浏览器刷新/关闭标签页（beforeunload）
 *   2) 站内路由跳转与设置页切标签（TanStack Router useBlocker + 站内确认弹窗）
 */
export function useUnsavedGuard(dirty: boolean) {
  const tokenRef = useRef<symbol | null>(null)
  if (tokenRef.current === null) {
    tokenRef.current = Symbol('unsaved-form')
  }

  useEffect(() => {
    const token = tokenRef.current!
    if (dirty) {
      if (!dirtyTokens.has(token)) {
        dirtyTokens.add(token)
        notify()
      }
    } else if (dirtyTokens.has(token)) {
      dirtyTokens.delete(token)
      notify()
    }
    return () => {
      if (dirtyTokens.delete(token)) {
        notify()
      }
    }
  }, [dirty])
}
