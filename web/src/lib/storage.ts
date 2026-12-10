/** 安全的 localStorage 封装，在隐私模式、禁用存储或配额不足时静默降级而非抛出异常。 */
export function safeGetItem(key: string): string | null {
  if (typeof window === 'undefined') return null
  try {
    return window.localStorage.getItem(key)
  } catch {
    return null
  }
}

export function safeSetItem(key: string, value: string): void {
  if (typeof window === 'undefined') return
  try {
    window.localStorage.setItem(key, value)
  } catch {
    // 隐私模式或存储配额已满时忽略
  }
}
