import { useCallback, useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'

/**
 * 复制文本到剪贴板：优先使用 Clipboard API，非安全上下文（如内网 HTTP 面板）降级为 textarea + execCommand。
 */
export async function copyText(text: string): Promise<boolean> {
  if (!text) return false
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // 降级到 execCommand
    }
  }
  if (typeof document === 'undefined') return false
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.top = '-9999px'
    ta.style.left = '-9999px'
    document.body.appendChild(ta)
    ta.focus()
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

/**
 * 带成功/失败 toast 与卸载清理定时器的剪贴板复制 Hook。
 */
export function useCopyFeedback(durationMs = 1600) {
  const [copied, setCopied] = useState(false)
  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
    }
  }, [])

  const copy = useCallback(
    async (text: string, label = '内容') => {
      const ok = await copyText(text)
      if (ok) {
        setCopied(true)
        toast.success(`已复制${label}`)
        if (timerRef.current !== null) window.clearTimeout(timerRef.current)
        timerRef.current = window.setTimeout(() => {
          setCopied(false)
          timerRef.current = null
        }, durationMs)
      } else {
        toast.error('复制失败，请手动选中复制')
      }
      return ok
    },
    [durationMs],
  )

  return { copied, copy }
}
