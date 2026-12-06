import { useState } from 'react'
import { Eye, EyeOff } from 'lucide-react'
import { maskSecret } from '@/lib/format'
import { Button } from './button'
import { CopyButton } from './copy-button'

export function MaskedSecret({
  label,
  value,
}: {
  label: string
  value: string
}) {
  const [shown, setShown] = useState(false)

  return (
    <div className="flex items-center justify-between gap-2.5 rounded-[6px] border border-border bg-muted px-3 py-2">
      <div className="min-w-0">
        <div className="text-[11px] text-muted-foreground">{label}</div>
        <div
          className="tabular-mono mt-0.5 truncate text-[12px] text-foreground"
          title={shown ? value : '点击右侧按钮查看全文'}
        >
          {shown ? value : maskSecret(value)}
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-1">
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={() => setShown((v) => !v)}
          aria-label={shown ? '隐藏' : '显示'}
        >
          {shown ? <EyeOff /> : <Eye />}
        </Button>
        <CopyButton value={value} label={label} variant="ghost" size="icon-sm">
          {null}
        </CopyButton>
      </div>
    </div>
  )
}
