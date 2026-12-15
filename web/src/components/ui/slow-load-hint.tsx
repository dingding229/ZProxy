import { useEffect, useState } from 'react'
import { Loader2, RefreshCw } from 'lucide-react'
import { SLOW_LOAD_HINT_DELAY_MS } from '@/lib/requestTimeout'
import { Button } from './button'

export interface SlowLoadHintProps {
  loading: boolean
  onRetry?: () => void
  delayMs?: number
}

/**
 * 页面首次加载超过 5 秒仍无数据时，在骨架屏下方提示「网络较慢，正在重试…」并提供手动「重新加载」按钮。
 */
export function SlowLoadHint({
  loading,
  onRetry,
  delayMs = SLOW_LOAD_HINT_DELAY_MS,
}: SlowLoadHintProps) {
  const [visible, setVisible] = useState(false)

  useEffect(() => {
    if (!loading) {
      setVisible(false)
      return
    }
    const timer = window.setTimeout(() => setVisible(true), delayMs)
    return () => {
      window.clearTimeout(timer)
    }
  }, [loading, delayMs])

  if (!loading || !visible) return null

  return (
    <div
      data-testid="slow-load-hint"
      className="mt-2 flex flex-wrap items-center justify-center gap-3 rounded-[8px] border border-border bg-muted/40 px-4 py-2.5 text-[12.5px] text-muted-foreground"
    >
      <span className="inline-flex items-center gap-2">
        <Loader2 className="size-3.5 animate-spin" />
        <span>网络较慢，正在重试…</span>
      </span>
      {onRetry && (
        <Button variant="outline" size="xs" onClick={onRetry}>
          <RefreshCw className="size-3" />
          重新加载
        </Button>
      )}
    </div>
  )
}
