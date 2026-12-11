import { useCallback, useEffect, useState } from 'react'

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

/**
 * 将列表页的搜索词、筛选条件、标签、页码同步到 URL 查询参数（UIPOLISH1 §3.6）：
 * - 等于默认值时自动从 URL 省略，保持地址栏整洁；
 * - 从详情页返回或刷新页面时自动恢复上次筛选状态；
 * - 支持浏览器前进/后退（popstate）。
 */
export function useUrlParam<T extends string>(
  key: string,
  defaultValue: T,
  allowed: readonly T[],
): [T, (next: T | ((prev: T) => T)) => void]
export function useUrlParam(
  key: string,
  defaultValue: string,
): [string, (next: string | ((prev: string) => string)) => void]
export function useUrlParam<T extends string = string>(
  key: string,
  defaultValue: T,
  allowed?: readonly T[],
): [T, (next: T | ((prev: T) => T)) => void] {
  const parse = useCallback(
    (raw: string): T => {
      if (allowed && !allowed.includes(raw as T)) return defaultValue
      return raw as T
    },
    [allowed, defaultValue],
  )

  const [value, setValueState] = useState<T>(() => parse(readParam(key, defaultValue)))

  useEffect(() => {
    const onPop = () => {
      setValueState(parse(readParam(key, defaultValue)))
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [key, defaultValue, parse])

  const setValue = useCallback(
    (next: T | ((prev: T) => T)) => {
      setValueState((prev) => {
        const resolved = typeof next === 'function' ? (next as (p: T) => T)(prev) : next
        writeParam(key, resolved, defaultValue)
        return resolved
      })
    },
    [key, defaultValue],
  )

  return [value, setValue]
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
        return String(resolved)
      })
    },
    [setRaw, defaultValue, min],
  )

  return [val, setVal]
}
