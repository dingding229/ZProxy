import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react'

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

function stableSerialize(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => {
    if (v instanceof Set) {
      return Array.from(v).sort()
    }
    return v
  })
}

/**
 * 弹窗表单未保存状态快照 Hook：
 * - 打开时对当前完整表单值拍快照，之后与当前完整表单值比较；
 * - 若表单在打开后通过 effect 初始化状态，在初始化 effect 末尾调用 `rebaseline()`；
 * - 若异步默认值到位（`ready` 从 false → true 或调用 `rebaselineIfClean()`），仅当用户尚未改动过时重拍快照，
 *   用户已改动过则绝不覆盖快照；
 * - 关闭弹窗后自动清空快照与改动标记，避免编辑 A 后切到 B 残留。
 */
export function useModalDirty(
  open: boolean,
  values: unknown,
  options?: {
    ready?: boolean
    resetKey?: string | number | null
  },
): {
  dirty: boolean
  rebaseline: () => void
  rebaselineIfClean: () => void
} {
  const ready = options?.ready ?? true
  const resetKey = options?.resetKey ?? null
  const serialized = stableSerialize(values)

  const [baseline, setBaseline] = useState<string | null>(null)
  const [captureSeq, setCaptureSeq] = useState(0)

  const baselineRef = useRef<string | null>(null)
  const latestSerializedRef = useRef(serialized)
  const userModifiedRef = useRef(false)
  const pendingCaptureRef = useRef<'force' | 'ifClean' | null>(null)
  const targetSeqRef = useRef(0)
  const prevReadyRef = useRef(ready)
  const prevResetKeyRef = useRef(resetKey)

  baselineRef.current = baseline
  latestSerializedRef.current = serialized

  const rebaseline = useCallback(() => {
    userModifiedRef.current = false
    pendingCaptureRef.current = 'force'
    targetSeqRef.current += 1
    setBaseline(null)
    setCaptureSeq(targetSeqRef.current)
  }, [])

  const rebaselineIfClean = useCallback(() => {
    if (
      userModifiedRef.current ||
      (baselineRef.current !== null && latestSerializedRef.current !== baselineRef.current)
    ) {
      return
    }
    pendingCaptureRef.current = 'ifClean'
    targetSeqRef.current += 1
    setCaptureSeq(targetSeqRef.current)
  }, [])

  useEffect(() => {
    if (!open) {
      userModifiedRef.current = false
      pendingCaptureRef.current = null
      prevReadyRef.current = ready
      prevResetKeyRef.current = resetKey
      if (baselineRef.current !== null) {
        setBaseline(null)
      }
      return
    }

    // 目标对象切换（如打开状态下切换编辑项）时强制重拍
    if (prevResetKeyRef.current !== resetKey) {
      prevResetKeyRef.current = resetKey
      userModifiedRef.current = false
      pendingCaptureRef.current = null
      setBaseline(serialized)
      return
    }

    // 等待 rebaseline / rebaselineIfClean 触发的下一次渲染
    if (captureSeq < targetSeqRef.current) {
      return
    }

    if (pendingCaptureRef.current === 'force') {
      pendingCaptureRef.current = null
      userModifiedRef.current = false
      prevReadyRef.current = ready
      setBaseline(serialized)
      return
    }

    if (pendingCaptureRef.current === 'ifClean') {
      pendingCaptureRef.current = null
      prevReadyRef.current = ready
      if (!userModifiedRef.current) {
        setBaseline(serialized)
      }
      return
    }

    // 首次打开拍快照
    if (baselineRef.current === null) {
      prevReadyRef.current = ready
      setBaseline(serialized)
      return
    }

    // 异步默认值就绪（ready: false -> true）：用户未改过则重拍，改过则保留
    if (!prevReadyRef.current && ready) {
      prevReadyRef.current = true
      if (!userModifiedRef.current) {
        setBaseline(serialized)
        return
      }
    } else {
      prevReadyRef.current = ready
    }

    if (serialized !== baselineRef.current) {
      userModifiedRef.current = true
    }
  }, [open, ready, resetKey, captureSeq, serialized])

  const dirty = open && baseline !== null && serialized !== baseline
  return { dirty, rebaseline, rebaselineIfClean }
}
