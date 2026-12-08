import { useState, type HTMLAttributes, type ReactNode, type TdHTMLAttributes, type ThHTMLAttributes } from 'react'
import { Check, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { cn } from '@/lib/utils'

export function Table({ className, ...props }: HTMLAttributes<HTMLTableElement>) {
  return (
    <div className="w-full min-w-0">
      <table className={cn('w-full table-fixed border-collapse text-[13px]', className)} {...props} />
    </div>
  )
}

export function TableHeader({ className, ...props }: HTMLAttributes<HTMLTableSectionElement>) {
  return <thead className={cn('[&_tr]:border-b [&_tr]:border-border', className)} {...props} />
}

export function TableBody({ className, ...props }: HTMLAttributes<HTMLTableSectionElement>) {
  return <tbody className={cn('[&_tr:last-child]:border-0', className)} {...props} />
}

export function TableRow({ className, ...props }: HTMLAttributes<HTMLTableRowElement>) {
  return (
    <tr
      className={cn('border-b border-border transition-colors hover:bg-accent/70', className)}
      {...props}
    />
  )
}

export function TableHead({ className, ...props }: ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <th
      className={cn(
        'bg-muted px-3 py-2.5 text-left text-[12px] font-semibold text-muted-foreground first:pl-4 last:pr-4',
        className,
      )}
      {...props}
    />
  )
}

export function TableCell({ className, ...props }: TdHTMLAttributes<HTMLTableCellElement>) {
  return (
    <td
      className={cn(
        'min-w-0 px-3 py-2.5 align-middle break-words [overflow-wrap:anywhere] first:pl-4 last:pr-4',
        className,
      )}
      {...props}
    />
  )
}

export function TruncateCell({
  text,
  copyable = false,
  copyLabel = '内容',
  className,
}: {
  text: string
  copyable?: boolean
  copyLabel?: string
  className?: string
}) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation()
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      toast.success(`已复制${copyLabel}`)
      window.setTimeout(() => setCopied(false), 1600)
    } catch {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <div className="flex min-w-0 items-center gap-1">
      <span title={text} className={cn('block min-w-0 flex-1 truncate', className)}>
        {text}
      </span>
      {copyable && text && (
        <button
          type="button"
          onClick={(e) => void handleCopy(e)}
          title={copied ? '已复制' : `复制${copyLabel}`}
          aria-label={`复制${copyLabel}`}
          className="inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          {copied ? <Check className="size-3 text-success" /> : <Copy className="size-3" />}
        </button>
      )}
    </div>
  )
}

export function TwoLineCell({
  primary,
  secondary,
  primaryTitle,
  secondaryTitle,
  primaryClassName,
  secondaryClassName,
  className,
}: {
  primary: ReactNode
  secondary?: ReactNode
  primaryTitle?: string
  secondaryTitle?: string
  primaryClassName?: string
  secondaryClassName?: string
  className?: string
}) {
  return (
    <div className={cn('min-w-0', className)}>
      <div
        className={cn('truncate text-[13px] text-foreground', primaryClassName)}
        title={primaryTitle ?? (typeof primary === 'string' ? primary : undefined)}
      >
        {primary}
      </div>
      {secondary != null && secondary !== '' && (
        <div
          className={cn('mt-0.5 truncate text-[11px] text-muted-foreground', secondaryClassName)}
          title={secondaryTitle ?? (typeof secondary === 'string' ? secondary : undefined)}
        >
          {secondary}
        </div>
      )}
    </div>
  )
}

export function EllipsisCell({
  text,
  className,
}: {
  text: string
  className?: string
}) {
  return (
    <span title={text} className={cn('block min-w-0 truncate', className)}>
      {text}
    </span>
  )
}
