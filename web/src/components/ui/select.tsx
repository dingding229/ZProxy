import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Check, ChevronDown, Search } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useFloatingPosition } from './use-floating-position'

export interface SelectOption {
  value: string
  label: string
  description?: string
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
  const listboxId = useId()
  const selected = options.find((o) => o.value === value)

  const visibleOptions = useMemo(() => {
    if (!searchable) return options
    const kw = search.trim().toLowerCase()
    if (!kw) return options
    return options.filter((o) => {
      const hay = `${o.label} ${o.description ?? ''} ${o.badge ?? ''} ${o.searchText ?? ''}`.toLowerCase()
      return hay.includes(kw)
    })
  }, [options, searchable, search])

  const handleClose = useCallback(() => {
    setOpen(false)
    setSearch('')
  }, [])

  const floating = useFloatingPosition({
    open,
    triggerRef,
    floatingRef: listRef,
    preferredSide: 'bottom',
    align: 'start',
    offset: 4,
    viewportPadding: 8,
    maxHeight: 256, // max-h-64
    matchTriggerWidth: true,
    minWidth: 180,
    onTriggerOutOfView: handleClose,
  })

  useEffect(() => {
    if (!open) return
    const onDocMouseDown = (e: MouseEvent) => {
      const target = e.target as Node | null
      if (!target) return
      if (wrapRef.current?.contains(target) || listRef.current?.contains(target)) {
        return
      }
      setOpen(false)
      setSearch('')
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        setOpen(false)
        setSearch('')
        triggerRef.current?.focus()
      }
    }
    document.addEventListener('mousedown', onDocMouseDown)
    document.addEventListener('keydown', onKey, true)
    return () => {
      document.removeEventListener('mousedown', onDocMouseDown)
      document.removeEventListener('keydown', onKey, true)
    }
  }, [open])

  // 可搜索模式打开且定位就绪后，自动将焦点移至搜索框
  useEffect(() => {
    if (!open || !searchable || !floating.ready) return
    searchRef.current?.focus({ preventScroll: true })
  }, [open, searchable, floating.ready])

  // 打开或键盘切换高亮项时，确保当前选中/高亮项滚动到面板可见区域内
  useEffect(() => {
    if (!open || !floating.ready || activeIdx < 0) return
    const el = listRef.current?.querySelector<HTMLButtonElement>(`[data-opt-idx="${activeIdx}"]`)
    el?.scrollIntoView({ block: 'nearest' })
  }, [open, floating.ready, activeIdx])

  const openMenu = () => {
    setSearch('')
    const cur = options.findIndex((o) => o.value === value && !o.disabled)
    setActiveIdx(cur >= 0 ? cur : findNextEnabled(options, -1, 1))
    setOpen(true)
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
      setSearch('')
    }
  }

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIdx((cur) => findNextEnabled(visibleOptions, cur, 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIdx((cur) => findNextEnabled(visibleOptions, cur < 0 ? 0 : cur, -1))
    } else if (e.key === 'Enter') {
      e.preventDefault()
      if (activeIdx >= 0) commitIndex(activeIdx)
    } else if (e.key === 'Tab') {
      setOpen(false)
      setSearch('')
    }
  }

  const activeDescendant =
    open && activeIdx >= 0 && activeIdx < visibleOptions.length ? `${listboxId}-opt-${activeIdx}` : undefined

  return (
    <div ref={wrapRef} className={cn('relative inline-block min-w-[126px]', className)}>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        aria-activedescendant={activeDescendant}
        aria-label={ariaLabel}
        onClick={() => (open ? handleClose() : openMenu())}
        onKeyDown={handleKeyDown}
        className="flex h-[34px] w-full min-w-0 items-center justify-between gap-2 whitespace-nowrap rounded-[6px] border border-border-strong bg-card px-2.5 text-[13px] font-medium text-foreground transition-colors hover:bg-accent hover:border-muted-subtle disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
      >
        <span className="inline-flex items-center gap-1.5 truncate">
          {selected?.dot && (
            <span className="size-[7px] shrink-0 rounded-full" style={{ backgroundColor: selected.dot }} />
          )}
          <span className={cn(!selected && 'text-muted-subtle')}>
            {selected ? selected.label : placeholder}
          </span>
        </span>
        <ChevronDown className={cn('size-3.5 shrink-0 text-muted-foreground transition-transform', open && 'rotate-180')} />
      </button>

      {open &&
        createPortal(
          <div
            ref={listRef}
            id={listboxId}
            role="listbox"
            aria-label={ariaLabel}
            data-side={floating.side}
            style={floating.style}
            className={cn(
              'z-[70] overflow-y-auto rounded-[10px] border border-border bg-popover p-1 shadow-[var(--shadow-popover)]',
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
                      const next = e.target.value
                      setSearch(next)
                      const kw = next.trim().toLowerCase()
                      const nextList = kw
                        ? options.filter((o) =>
                            `${o.label} ${o.description ?? ''} ${o.badge ?? ''} ${o.searchText ?? ''}`.toLowerCase().includes(kw),
                          )
                        : options
                      setActiveIdx(findNextEnabled(nextList, -1, 1))
                    }}
                    onKeyDown={handleSearchKeyDown}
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
                    id={`${listboxId}-opt-${idx}`}
                    type="button"
                    role="option"
                    aria-selected={isSel}
                    aria-disabled={opt.disabled || undefined}
                    data-opt-idx={idx}
                    disabled={opt.disabled}
                    onMouseEnter={() => {
                      if (!opt.disabled) setActiveIdx(idx)
                    }}
                    onClick={() => commitIndex(idx)}
                    className={cn(
                      'flex w-full items-center justify-between gap-2 rounded-[6px] px-2.5 py-1.5 text-left text-[13px] transition-colors',
                      opt.description ? 'whitespace-normal' : 'whitespace-nowrap',
                      opt.disabled
                        ? 'cursor-not-allowed opacity-45 text-muted-foreground'
                        : isSel
                          ? 'bg-primary-soft text-primary-ink font-semibold cursor-pointer'
                          : isActive
                            ? 'bg-accent text-foreground cursor-pointer'
                            : 'text-foreground-secondary hover:bg-accent hover:text-foreground cursor-pointer',
                    )}
                  >
                    <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                      <span className="inline-flex items-center gap-2">
                        {opt.dot && (
                          <span className="size-[7px] shrink-0 rounded-full" style={{ backgroundColor: opt.dot }} />
                        )}
                        <span className="truncate">{opt.label}</span>
                        {opt.badge && (
                          <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] font-normal text-muted-foreground">
                            {opt.badge}
                          </span>
                        )}
                      </span>
                      {opt.description && (
                        <span className="text-[11.5px] font-normal leading-snug text-muted-foreground">
                          {opt.description}
                        </span>
                      )}
                    </span>
                    {isSel && <Check className="size-3.5 shrink-0" />}
                  </button>
                )
              })
            )}
          </div>,
          document.body,
        )}
    </div>
  )
}
