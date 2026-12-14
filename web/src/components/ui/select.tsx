import { useEffect, useMemo, useRef, useState } from 'react'
import { Check, ChevronDown, Search } from 'lucide-react'
import { cn } from '@/lib/utils'

export interface SelectOption {
  value: string
  label: string
  dot?: string
  disabled?: boolean
  badge?: string
  searchText?: string
}

interface SelectProps {
  id?: string
  value: string
  onChange: (value: string) => void
  options: SelectOption[]
  placeholder?: string
  className?: string
  menuClassName?: string
  disabled?: boolean
  ariaLabel?: string
  searchable?: boolean
  searchPlaceholder?: string
}

function findNextEnabled(options: SelectOption[], from: number, step: 1 | -1): number {
  const len = options.length
  if (len === 0) return -1
  for (let i = 1; i <= len; i += 1) {
    const idx = (from + i * step + len) % len
    if (!options[idx]?.disabled) return idx
  }
  return -1
}

export function Select({
  id,
  value,
  onChange,
  options,
  placeholder = '请选择',
  className,
  menuClassName,
  disabled,
  ariaLabel,
  searchable = false,
  searchPlaceholder = '搜索…',
}: SelectProps) {
  const [open, setOpen] = useState(false)
  const [activeIdx, setActiveIdx] = useState(-1)
  const [search, setSearch] = useState('')
  const wrapRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const searchRef = useRef<HTMLInputElement>(null)
  const selected = options.find((o) => o.value === value)

  const visibleOptions = useMemo(() => {
    if (!searchable) return options
    const kw = search.trim().toLowerCase()
    if (!kw) return options
    return options.filter((o) => {
      const hay = `${o.label} ${o.badge ?? ''} ${o.searchText ?? ''}`.toLowerCase()
      return hay.includes(kw)
    })
  }, [options, searchable, search])

  useEffect(() => {
    if (!open) return
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        setOpen(false)
        triggerRef.current?.focus()
      }
    }
    document.addEventListener('mousedown', onDocClick)
    document.addEventListener('keydown', onKey, true)
    return () => {
      document.removeEventListener('mousedown', onDocClick)
      document.removeEventListener('keydown', onKey, true)
    }
  }, [open])

  useEffect(() => {
    if (!open || activeIdx < 0) return
    const el = listRef.current?.querySelector<HTMLButtonElement>(`[data-opt-idx="${activeIdx}"]`)
    el?.scrollIntoView({ block: 'nearest' })
  }, [open, activeIdx])

  const [alignRight, setAlignRight] = useState(false)
  const openMenu = () => {
    const rect = triggerRef.current?.getBoundingClientRect()
    setAlignRight(Boolean(rect && window.innerWidth - rect.left < 200 && rect.right > 200))
    setSearch('')
    const cur = options.findIndex((o) => o.value === value && !o.disabled)
    setActiveIdx(cur >= 0 ? cur : findNextEnabled(options, -1, 1))
    setOpen(true)
    if (searchable) {
      window.setTimeout(() => searchRef.current?.focus(), 0)
    }
  }

  const commitIndex = (idx: number) => {
    const opt = visibleOptions[idx]
    if (!opt || opt.disabled) return
    onChange(opt.value)
    setOpen(false)
    setSearch('')
    triggerRef.current?.focus()
  }

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault()
        openMenu()
      }
      return
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIdx((cur) => findNextEnabled(visibleOptions, cur, 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIdx((cur) => findNextEnabled(visibleOptions, cur < 0 ? 0 : cur, -1))
    } else if (e.key === 'Home') {
      e.preventDefault()
      setActiveIdx(findNextEnabled(visibleOptions, -1, 1))
    } else if (e.key === 'End') {
      e.preventDefault()
      setActiveIdx(findNextEnabled(visibleOptions, 0, -1))
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      if (activeIdx >= 0) commitIndex(activeIdx)
    } else if (e.key === 'Tab') {
      setOpen(false)
    }
  }

  return (
    <div ref={wrapRef} className={cn('relative inline-block', className)}>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={handleKeyDown}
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
          ref={listRef}
          role="listbox"
          className={cn(
            'absolute top-[calc(100%+4px)] z-50 max-h-64 min-w-[180px] max-w-[calc(100vw-2rem)] overflow-y-auto rounded-[10px] border border-border bg-popover p-1 shadow-[var(--shadow-popover)]',
            alignRight ? 'right-0' : 'left-0',
            menuClassName,
          )}
        >
          {searchable && (
            <div className="sticky top-0 z-10 bg-popover pb-1">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <input
                  ref={searchRef}
                  type="text"
                  value={search}
                  onChange={(e) => {
                    setSearch(e.target.value)
                    setActiveIdx(0)
                  }}
                  placeholder={searchPlaceholder}
                  className="h-8 w-full rounded-[6px] border border-border bg-background pl-7 pr-2 text-[12.5px] text-foreground outline-none focus:border-primary"
                />
              </div>
            </div>
          )}
          {visibleOptions.length === 0 ? (
            <div className="px-2.5 py-2 text-center text-[12px] text-muted-foreground">无匹配项</div>
          ) : (
            visibleOptions.map((opt, idx) => {
            const isSel = opt.value === value
            const isActive = idx === activeIdx
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={isSel}
                data-opt-idx={idx}
                disabled={opt.disabled}
                onMouseEnter={() => {
                  if (!opt.disabled) setActiveIdx(idx)
                }}
                onClick={() => commitIndex(idx)}
                className={cn(
                  'flex w-full items-center justify-between gap-2 whitespace-nowrap rounded-[6px] px-2.5 py-1.5 text-left text-[13px] transition-colors',
                  opt.disabled
                    ? 'cursor-not-allowed opacity-45 text-muted-foreground'
                    : isSel
                      ? 'bg-primary-soft text-primary-ink font-semibold cursor-pointer'
                      : isActive
                        ? 'bg-accent text-foreground cursor-pointer'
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
          })
          )}
        </div>
      )}
    </div>
  )
}
