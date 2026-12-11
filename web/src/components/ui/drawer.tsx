import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'
import { cn } from '@/lib/utils'
import { DiscardConfirmOverlay, type ModalFooter } from './dialog'
import { ModalCloseProvider, useModalBehavior } from './modal-shared'

interface DrawerProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  children: ReactNode
  footer?: ModalFooter
  closeable?: boolean
  dirty?: boolean
  className?: string
}

export function Drawer({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  closeable = true,
  dirty = false,
  className,
}: DrawerProps) {
  const panelRef = useRef<HTMLDivElement>(null)
  const [confirmDiscard, setConfirmDiscard] = useState(false)

  useEffect(() => {
    if (!open) setConfirmDiscard(false)
  }, [open])

  const handleRequestClose = useCallback(() => {
    if (!closeable) return
    if (confirmDiscard) {
      setConfirmDiscard(false)
      return
    }
    if (dirty) {
      setConfirmDiscard(true)
      return
    }
    onOpenChange(false)
  }, [closeable, confirmDiscard, dirty, onOpenChange])

  useModalBehavior(
    open,
    (next) => {
      if (!next) handleRequestClose()
      else onOpenChange(true)
    },
    panelRef,
    closeable,
  )

  if (!open) return null

  const renderedFooter =
    typeof footer === 'function' ? footer({ requestClose: handleRequestClose }) : footer

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex justify-end bg-overlay backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          if (confirmDiscard) {
            setConfirmDiscard(false)
          } else if (closeable) {
            handleRequestClose()
          }
        }
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        className={cn(
          'relative flex h-full w-full max-w-[480px] flex-col border-l border-border bg-card text-card-foreground shadow-[var(--shadow-popover)] outline-none',
          className,
        )}
      >
        <ModalCloseProvider value={handleRequestClose}>
          <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
            <div className="min-w-0">
              <h3 className="m-0 text-[15px] font-bold text-foreground">{title}</h3>
              {description && (
                <p className="mt-0.5 text-[12px] text-muted-foreground">{description}</p>
              )}
            </div>
            {closeable && (
              <button
                type="button"
                onClick={handleRequestClose}
                aria-label="关闭"
                className="inline-flex size-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
              >
                <X className="size-4" />
              </button>
            )}
          </div>
          <div className="flex-1 overflow-y-auto p-5">{children}</div>
          {renderedFooter && (
            <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3.5">
              {renderedFooter}
            </div>
          )}
        </ModalCloseProvider>

        <DiscardConfirmOverlay
          open={confirmDiscard}
          maxWidthClass="max-w-[340px]"
          onContinue={() => setConfirmDiscard(false)}
          onDiscard={() => {
            setConfirmDiscard(false)
            onOpenChange(false)
          }}
        />
      </div>
    </div>,
    document.body,
  )
}
