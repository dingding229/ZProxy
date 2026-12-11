import { useState } from 'react'
import { AlertTriangle, Check, Copy, RefreshCw } from 'lucide-react'
import { Button } from './button'

const REQ_ID_RE = /错误编号\s+([a-fA-F0-9]{8,32})/

export function ErrorState({
  title = '加载失败',
  message,
  onRetry,
}: {
  title?: string
  message?: string
  onRetry?: () => void
}) {
  const [copied, setCopied] = useState(false)
  const reqId = message ? REQ_ID_RE.exec(message)?.[1] : undefined

  const copyReqId = async () => {
    if (!reqId) return
    try {
      await navigator.clipboard.writeText(reqId)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      // ignore
    }
  }

  return (
    <div className="flex flex-col items-center justify-center gap-2.5 rounded-[10px] border border-destructive-border bg-destructive-soft px-6 py-10 text-center">
      <AlertTriangle className="size-[22px] text-destructive" />
      <div className="text-[15px] font-bold text-foreground">{title}</div>
      {message && (
        <p className="max-w-[460px] text-[13px] text-foreground-secondary">{message}</p>
      )}
      <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
        {reqId && (
          <Button variant="outline" size="sm" onClick={() => void copyReqId()}>
            {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
            {copied ? '已复制编号' : `复制错误编号 ${reqId}`}
          </Button>
        )}
        {onRetry && (
          <Button variant="default" size="sm" onClick={onRetry}>
            <RefreshCw />
            重试加载
          </Button>
        )}
      </div>
    </div>
  )
}
