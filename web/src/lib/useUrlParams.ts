import { useCallback, useEffect, useRef, useState } from 'react'
import { useRouterState } from '@tanstack/react-router'

function readParam(key: string, defaultValue: string): string {
  if (typeof window === 'undefined') return defaultValue
  const sp = new URLSearchParams(window.location.search)
  const v = sp.get(key)
  return v === null ? defaultValue : v
}

function writeParam(key: string, value: string, defaultValue: string) {
  if (typeof window === 'undefined') return
  const url = new URL(window.location.href)
  if (!value || value === defaultValue) {
    url.searchParams.delete(key)
  } else {
    url.searchParams.set(key, value)
  }
  const next = `${url.pathname}${url.search}${url.hash}`
  const curr = `${window.location.pathname}${window.location.search}${window.location.hash}`
  if (next !== curr) {
    window.history.replaceState(window.history.state, '', next)
  }
}

export interface UseUrlParamOptions {
  /** 写回 URL 的防抖毫秒数（搜索输入框建议 200~300ms） */
  debounceMs?: number
}

/**
 * 将列表页的搜索词、筛选条件、标签、页码同步到 URL 查询参数（UIPOLISH1 §3.6）：
 * - 等于默认值时自动从 URL 省略，保持地址栏整洁；
 * - 监听 TanStack Router location.searchStr 与 popstate，点击侧栏/⌘K 跳转同路由无参路径时同步复位；
 * - allowed 通过 ref 缓存，避免调用方传入内联数组导致反复重绑事件；
 * - URL 写入在 effect 中执行，不在 React state updater 内产生副作用；
 * - 写 URL 一律使用 replaceState，避免每敲一字压入一条历史记录。
 */
export function useUrlParam<T extends string>(
  key: string,
  defaultValue: T,
  allowed: readonly T[],
  options?: UseUrlParamOptions,
): [T, (next: T | ((prev: T) => T)) => void]
export function useUrlParam(
  key: string,
  defaultValue: string,
  allowed?: undefined,
  options?: UseUrlParamOptions,
): [string, (next: string | ((prev: string) => string)) => void]
export function useUrlParam<T extends string = string>(
  key: string,
  defaultValue: T,
  allowed?: readonly T[],
  options?: UseUrlParamOptions,
): [T, (next: T | ((prev: T) => T)) => void] {
  const debounceMs = options?.debounceMs ?? 0
  const allowedRef = useRef<readonly T[] | undefined>(allowed)
  allowedRef.current = allowed

  const parse = useCallback(
    (raw: string): T => {
      const list = allowedRef.current
      if (list && !list.includes(raw as T)) return defaultValue
      return raw as T
    },
    [defaultValue],
  )

  const routerSearchStr = useRouterState({ select: (s) => s.location.searchStr })
  const [value, setValueState] = useState<T>(() => parse(readParam(key, defaultValue)))
  const pendingWriteRef = useRef(false)
  const mountedRef = useRef(false)

  // 同步外部导航（TanStack Router <Link>/navigate）导致的 URL search 变化
  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true
      return
    }
    const next = parse(readParam(key, defaultValue))
    pendingWriteRef.current = false
    setValueState((prev) => (prev === next ? prev : next))
  }, [routerSearchStr, key, defaultValue, parse])

  // 同步浏览器前进/后退
  useEffect(() => {
    const onPop = () => {
      const next = parse(readParam(key, defaultValue))
      pendingWriteRef.current = false
      setValueState((prev) => (prev === next ? prev : next))
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [key, defaultValue, parse])

  // 在 effect 中写回 URL（支持防抖），不在 state updater 里做副作用
  useEffect(() => {
    if (!pendingWriteRef.current) return
    if (debounceMs <= 0) {
      pendingWriteRef.current = false
      writeParam(key, value, defaultValue)
      return
    }
    const timer = window.setTimeout(() => {
      pendingWriteRef.current = false
      writeParam(key, value, defaultValue)
    }, debounceMs)
    return () => window.clearTimeout(timer)
  }, [key, value, defaultValue, debounceMs])

  const setValue = useCallback((next: T | ((prev: T) => T)) => {
    pendingWriteRef.current = true
    setValueState(next)
  }, [])

  return [value, setValue]
}

/**
 * 搜索框专用 URL 同步 hook：
 * - 中文/日文输入法组合（IME composition）期间不写 URL；
 * - 组合结束后立即按防抖节拍 replaceState 写回 URL；
 * - 外部路由变化（侧栏点击、前进/后退）自动同步输入框内容。
 */
export function useUrlSearchParam(
  key = 'q',
  debounceMs = 250,
): [
  string,
  (next: string) => void,
  { onCompositionStart: () => void; onCompositionEnd: (e: React.CompositionEvent<HTMLInputElement>) => void },
] {
  const routerSearchStr = useRouterState({ select: (s) => s.location.searchStr })
  const [value, setValueState] = useState<string>(() => readParam(key, ''))
  const composingRef = useRef(false)
  const pendingWriteRef = useRef(false)
  const mountedRef = useRef(false)
  const timerRef = useRef<number | null>(null)

  const scheduleWrite = useCallback(
    (val: string) => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
        timerRef.current = null
      }
      if (composingRef.current) return
      if (debounceMs <= 0) {
        pendingWriteRef.current = false
        writeParam(key, val, '')
        return
      }
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null
        pendingWriteRef.current = false
        writeParam(key, val, '')
      }, debounceMs)
    },
    [key, debounceMs],
  )

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true
      return
    }
    const next = readParam(key, '')
    pendingWriteRef.current = false
    setValueState((prev) => (prev === next ? prev : next))
  }, [routerSearchStr, key])

  useEffect(() => {
    const onPop = () => {
      const next = readParam(key, '')
      pendingWriteRef.current = false
      setValueState((prev) => (prev === next ? prev : next))
    }
    window.addEventListener('popstate', onPop)
    return () => {
      window.removeEventListener('popstate', onPop)
      if (timerRef.current !== null) window.clearTimeout(timerRef.current)
    }
  }, [key])

  useEffect(() => {
    if (!pendingWriteRef.current || composingRef.current) return
    scheduleWrite(value)
  }, [value, scheduleWrite])

  const setValue = useCallback((next: string) => {
    pendingWriteRef.current = true
    setValueState(next)
  }, [])

  const onCompositionStart = useCallback(() => {
    composingRef.current = true
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }, [])

  const onCompositionEnd = useCallback(
    (e: React.CompositionEvent<HTMLInputElement>) => {
      composingRef.current = false
      const finalVal = e.currentTarget.value
      pendingWriteRef.current = true
      setValueState(finalVal)
      scheduleWrite(finalVal)
    },
    [scheduleWrite],
  )

  return [value, setValue, { onCompositionStart, onCompositionEnd }]
}

/** 数值型 URL 查询参数（如页码、每页条数） */
export function useUrlIntParam(
  key: string,
  defaultValue: number,
  min = 1,
): [number, (next: number | ((prev: number) => number)) => void] {
  const [raw, setRaw] = useUrlParam(key, String(defaultValue))
  const parsed = Number(raw)
  const val = Number.isInteger(parsed) && parsed >= min ? parsed : defaultValue

  const setVal = useCallback(
    (next: number | ((prev: number) => number)) => {
      setRaw((prevRaw) => {
        const p = Number(prevRaw)
        const curr = Number.isInteger(p) && p >= min ? p : defaultValue
        const resolved = typeof next === 'function' ? next(curr) : next
        const clamped = Number.isFinite(resolved) ? Math.max(min, Math.floor(resolved)) : defaultValue
        return String(clamped)
      })
    },
    [setRaw, defaultValue, min],
  )

  return [val, setVal]
}
