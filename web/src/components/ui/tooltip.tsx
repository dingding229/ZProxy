import { useCallback, useId, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { cn } from '@/lib/utils'
import { useFloatingPosition } from './use-floating-position'

export function Tooltip({
  content,
  children,
  side = 'top',
  className,
  contentClassName,
}: {
  content: ReactNode
  children: ReactNode
  side?: 'top' | 'right' | 'bottom'
  className?: string
  contentClassName?: string
}) {
  const [open, setOpen] = useState(false)
  const triggerRef = useRef<HTMLSpanElement>(null)
  const tipRef = useRef<HTMLDivElement>(null)
  const tipId = useId()

  const handleClose = useCallback(() => {
    setOpen(false)
  }, [])

  const floating = useFloatingPosition({
    open,
    triggerRef,
    floatingRef: tipRef,
    preferredSide: side,
    align: 'center',
    offset: 6,
    viewportPadding: 8,
    maxHeight: 0,
    matchTriggerWidth: false,
    onTriggerOutOfView: handleClose,
  })

  return (
    <span
      ref={triggerRef}
      aria-describedby={open ? tipId : undefined}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
      className={cn('inline-flex', className)}
    >
      {children}
      {open &&
        createPortal(
          <div
            ref={tipRef}
            id={tipId}
            role="tooltip"
            data-side={floating.side}
            style={floating.style}
            className={cn(
              'pointer-events-none z-[70] w-max max-w-[260px] whitespace-normal rounded-[6px] bg-foreground px-2.5 py-1 text-center text-[12px] font-medium text-card shadow-[var(--shadow-popover)]',
              contentClassName,
            )}
          >
            {content}
          </div>,
          document.body,
        )}
    </span>
  )
}
