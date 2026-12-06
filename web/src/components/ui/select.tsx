import { useEffect, useRef, useState } from 'react'
import { Check, ChevronDown } from 'lucide-react'
import { cn } from '@/lib/utils'

export interface SelectOption {
  value: string
  label: string
  dot?: string
  disabled?: boolean
  badge?: string
}

interface SelectProps {
  value: string
  onChange: (value: string) => void
  options: SelectOption[]
  placeholder?: string
  className?: string
  menuClassName?: string
  disabled?: boolean
  ariaLabel?: string
}

export function Select({
  value,
  onChange,
  options,
  placeholder = '请选择',
  className,
  menuClassName,
  disabled,
  ariaLabel,
}: SelectProps) {
  const [open, setOpen] = useState(false)
  const wrapRef = useRef<HTMLDivElement>(null)
  const selected = options.find((o) => o.value === value)

  useEffect(() => {
    if (!open) return
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onDocClick)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDocClick)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  return (
    <div ref={wrapRef} className={cn('relative inline-block', className)}>
      <button
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        onClick={() => setOpen((v) => !v)}
        className="flex h-[34px] w-full min-w-[126px] items-center justify-between gap-2 whitespace-nowrap rounded-[6px] border border-border-strong bg-card px-2.5 text-[13px] font-medium text-foreground transition-colors hover:bg-accent hover:border-muted-subtle disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
      >
        <span className="inline-flex items-center gap-1.5 truncate">
          {selected?.dot && (
            <span className="size-[7px] shrink-0 rounded-full" style={{ backgroundColor: selected.dot }} />
          )}
          <span className={cn(!selected && 'text-muted-subtle')}>
            {selected ? selected.label : placeholder}
          </span>
        </span>
        <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />
      </button>

      {open && (
        <div
          role="listbox"
          className={cn(
            'absolute left-0 top-[calc(100%+4px)] z-50 min-w-[180px] rounded-[10px] border border-border bg-popover p-1 shadow-[var(--shadow-popover)]',
            menuClassName,
          )}
        >
          {options.map((opt) => {
            const isSel = opt.value === value
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={isSel}
                disabled={opt.disabled}
                onClick={() => {
                  if (opt.disabled) return
                  onChange(opt.value)
                  setOpen(false)
                }}
                className={cn(
                  'flex w-full items-center justify-between gap-2 whitespace-nowrap rounded-[6px] px-2.5 py-1.5 text-left text-[13px] transition-colors',
                  opt.disabled
                    ? 'cursor-not-allowed opacity-45 text-muted-foreground'
                    : isSel
                      ? 'bg-primary-soft text-primary-ink font-semibold cursor-pointer'
                      : 'text-foreground-secondary hover:bg-accent hover:text-foreground cursor-pointer',
                )}
              >
                <span className="inline-flex items-center gap-2">
                  {opt.dot && (
                    <span className="size-[7px] shrink-0 rounded-full" style={{ backgroundColor: opt.dot }} />
                  )}
                  <span>{opt.label}</span>
                  {opt.badge && (
                    <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] font-normal text-muted-foreground">
                      {opt.badge}
                    </span>
                  )}
                </span>
                {isSel && <Check className="size-3.5 shrink-0" />}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
