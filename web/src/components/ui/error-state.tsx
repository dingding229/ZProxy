import { AlertTriangle, RefreshCw } from 'lucide-react'
import { Button } from './button'

export function ErrorState({
  title = '加载失败',
  message,
  onRetry,
}: {
  title?: string
  message?: string
  onRetry?: () => void
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2.5 rounded-[10px] border border-destructive-border bg-destructive-soft px-6 py-10 text-center">
      <AlertTriangle className="size-[22px] text-destructive" />
      <div className="text-[15px] font-bold text-foreground">{title}</div>
      {message && (
        <p className="max-w-[420px] text-[13px] text-foreground-secondary">{message}</p>
      )}
      {onRetry && (
        <Button variant="default" size="sm" onClick={onRetry} className="mt-1">
          <RefreshCw />
          重试加载
        </Button>
      )}
    </div>
  )
}
