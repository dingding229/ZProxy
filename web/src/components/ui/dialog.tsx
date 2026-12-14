import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'
import { cn } from '@/lib/utils'
import { Button } from './button'
import { ModalCloseProvider, useModalBehavior } from './modal-shared'

export type ModalFooter = ReactNode | ((helpers: { requestClose: () => void }) => ReactNode)

interface DialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  children: ReactNode
  footer?: ModalFooter
  wide?: boolean
  closeable?: boolean
  /** 存在未保存修改时，点遮罩、按 Esc、点 × 或点取消将弹出二次确认防止误触丢数据 */
  dirty?: boolean
  className?: string
}

function DiscardConfirmOverlay({
  open,
  onContinue,
  onDiscard,
  maxWidthClass = 'max-w-[380px]',
}: {
  open: boolean
  onContinue: () => void
  onDiscard: () => void
  maxWidthClass?: string
}) {
  const boxRef = useRef<HTMLDivElement>(null)

  // 确认框入栈：自动将焦点移至第一个按钮（继续编辑），锁定 Tab，按 Esc 等同于「继续编辑」
  useModalBehavior(
    open,
    (next) => {
      if (!next) onContinue()
    },
    boxRef,
    true,
  )

  if (!open) return null

  return createPortal(
    <div
      data-discard-confirm-backdrop=""
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/25 p-4 dark:bg-black/45"
      onMouseDown={(e) => {
        // 点确认框遮罩等同于「继续编辑」，避免误触丢失已填内容
        if (e.target === e.currentTarget) {
          e.stopPropagation()
          onContinue()
        }
      }}
    >
      <div
        ref={boxRef}
        role="alertdialog"
        aria-modal="true"
        aria-label="放弃未保存的修改？"
        tabIndex={-1}
        className={cn(
          'w-full rounded-[14px] border border-border bg-card p-5 text-card-foreground shadow-2xl ring-1 ring-black/5 outline-none dark:ring-white/10',
          maxWidthClass,
        )}
      >
        <h4 className="m-0 text-[15px] font-bold text-foreground">放弃未保存的修改？</h4>
        <p className="mt-1.5 mb-4 text-[13px] leading-relaxed text-muted-foreground">
          当前表单有未保存的内容，关闭后所填内容将丢失。
        </p>
        <div className="flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" onClick={onContinue}>
            继续编辑
          </Button>
          <Button variant="destructive" size="sm" onClick={onDiscard}>
            放弃修改
          </Button>
        </div>
      </div>
    </div>,
    document.body,
  )
}

export { DiscardConfirmOverlay }

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  wide,
  closeable = true,
  dirty = false,
  className,
}: DialogProps) {
  const panelRef = useRef<HTMLDivElement>(null)
  const [confirmDiscard, setConfirmDiscard] = useState(false)

  useEffect(() => {
    if (!open) setConfirmDiscard(false)
  }, [open])

  const handleRequestClose = useCallback(() => {
    if (!closeable) return
    if (confirmDiscard) {
      // 确认框已打开时，再按 Esc/点外层遮罩等同于「继续编辑」，绝不直接丢弃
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
      className="fixed inset-0 z-50 flex items-end justify-center bg-overlay p-0 backdrop-blur-[2px] sm:items-center sm:p-4"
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
          'relative flex max-h-[92vh] w-full flex-col overflow-hidden rounded-t-[14px] border border-b-0 border-border bg-card text-card-foreground shadow-[var(--shadow-popover)] outline-none sm:max-h-[88vh] sm:rounded-[14px] sm:border-b',
          wide ? 'sm:max-w-[680px]' : 'sm:max-w-[540px]',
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
