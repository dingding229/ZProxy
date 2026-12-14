import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Check, ChevronDown, Search } from 'lucide-react'
import { countryFlag, useIpGeo } from '@/lib/ipgeo'
import { countryCodeToFlag } from '@/lib/protocols'
import { cn } from '@/lib/utils'
import { useFloatingPosition } from '@/components/ui/use-floating-position'
import { COMMON_REGIONS, formatRegionDisplay, formatRegionShort } from './nodeRegions'

interface NodeRegionSelectProps {
  id?: string
  value: string
  onChange: (value: string) => void
  /** 用于解析“自动（按 IP 归属地：...）”展示的节点 IP */
  autoGeoIp?: string | null
  /** 若已知当前生效国家码（自动模式下），在 IP 查询未返回时作兜底展示 */
  effectiveCountryCode?: string | null
  disabled?: boolean
  className?: string
  ariaLabel?: string
}

export function NodeRegionSelect({
  id,
  value,
  onChange,
  autoGeoIp,
  effectiveCountryCode,
  disabled,
  className,
  ariaLabel = '所在地区',
}: NodeRegionSelectProps) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const wrapRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const searchRef = useRef<HTMLInputElement>(null)
  const listboxId = useId()
  const { data: geo } = useIpGeo(autoGeoIp)

  const normValue = value.trim().toUpperCase()

  const autoHint = useMemo(() => {
    if (geo && !geo.private) {
      const f = countryFlag(geo.country, geo.region)
      const label = [f, geo.country || geo.region].filter(Boolean).join(' ').trim()
      if (label) return label
    }
    if (effectiveCountryCode) {
      return formatRegionShort(effectiveCountryCode)
    }
    return ''
  }, [geo, effectiveCountryCode])

  const autoOptionLabel = autoHint
    ? `自动（按 IP 归属地：${autoHint}）`
    : '自动（按 IP 归属地）'

  const trimmedQuery = query.trim()
  const upperQuery = trimmedQuery.toUpperCase()
  const lowerQuery = trimmedQuery.toLowerCase()

  const filteredRegions = useMemo(() => {
    if (!lowerQuery) return COMMON_REGIONS
    return COMMON_REGIONS.filter(
      (r) =>
        r.code.toLowerCase().includes(lowerQuery) ||
        r.name.toLowerCase().includes(lowerQuery) ||
        (r.keywords && r.keywords.toLowerCase().includes(lowerQuery)),
    )
  }, [lowerQuery])

  const customCode = useMemo(() => {
    if (!/^[A-Z]{2}$/.test(upperQuery)) return ''
    if (COMMON_REGIONS.some((r) => r.code === upperQuery)) return ''
    return upperQuery
  }, [upperQuery])

  const showAutoOption =
    !lowerQuery ||
    '自动'.includes(lowerQuery) ||
    'auto'.includes(lowerQuery) ||
    autoOptionLabel.toLowerCase().includes(lowerQuery)

  const handleClose = useCallback(() => {
    setOpen(false)
    setQuery('')
  }, [])

  const floating = useFloatingPosition({
    open,
    triggerRef,
    floatingRef: menuRef,
    preferredSide: 'bottom',
    align: 'start',
    offset: 4,
    viewportPadding: 8,
    maxHeight: 296, // 搜索栏 + 列表区
    matchTriggerWidth: true,
    minWidth: 240,
    onTriggerOutOfView: handleClose,
  })

  useEffect(() => {
    if (!open) return
    const timer = window.setTimeout(() => searchRef.current?.focus({ preventScroll: true }), 0)
    const onDocMouseDown = (e: MouseEvent) => {
      const target = e.target as Node | null
      if (!target) return
      if (wrapRef.current?.contains(target) || menuRef.current?.contains(target)) {
        return
      }
      setOpen(false)
      setQuery('')
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        setOpen(false)
        setQuery('')
        triggerRef.current?.focus()
      }
    }
    document.addEventListener('mousedown', onDocMouseDown)
    document.addEventListener('keydown', onKey, true)
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener('mousedown', onDocMouseDown)
      document.removeEventListener('keydown', onKey, true)
    }
  }, [open])

  // 打开面板时将当前选中项滚动到可见位置
  useEffect(() => {
    if (!open || !floating.ready) return
    const selEl = listRef.current?.querySelector<HTMLElement>('[aria-selected="true"]')
    selEl?.scrollIntoView({ block: 'nearest' })
  }, [open, floating.ready])

  const triggerLabel = normValue ? formatRegionDisplay(normValue) : autoOptionLabel

  const selectValue = (next: string) => {
    onChange(next)
    setOpen(false)
    setQuery('')
    triggerRef.current?.focus()
  }

  return (
    <div ref={wrapRef} className={cn('relative w-full', className)}>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        aria-label={ariaLabel}
        onClick={() => setOpen((v) => !v)}
        className="flex h-[34px] w-full items-center justify-between gap-2 rounded-[6px] border border-border-strong bg-card px-2.5 text-[13px] font-medium text-foreground transition-colors hover:bg-accent hover:border-muted-subtle disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
      >
        <span className="truncate">{triggerLabel}</span>
        <ChevronDown className={cn('size-3.5 shrink-0 text-muted-foreground transition-transform', open && 'rotate-180')} />
      </button>

      {open &&
        createPortal(
          <div
            ref={menuRef}
            id={listboxId}
            role="listbox"
            aria-label={ariaLabel}
            data-side={floating.side}
            style={floating.style}
            className="z-[70] flex flex-col overflow-hidden rounded-[10px] border border-border bg-popover p-1.5 shadow-[var(--shadow-popover)]"
          >
            <div className="relative mb-1.5 shrink-0">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
              <input
                ref={searchRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Tab') {
                    setOpen(false)
                    setQuery('')
                    triggerRef.current?.focus()
                  }
                }}
                placeholder="搜索地区或输入两位代码（如 JP）..."
                className="h-[32px] w-full rounded-[6px] border border-border bg-card pl-8 pr-2.5 text-[12.5px] text-foreground placeholder:text-muted-subtle focus:border-primary focus:outline-none"
              />
            </div>

            <div ref={listRef} className="min-h-0 flex-1 overflow-y-auto">
              {showAutoOption && (
                <button
                  type="button"
                  role="option"
                  aria-selected={normValue === ''}
                  onClick={() => selectValue('')}
                  className={cn(
                    'flex w-full items-center justify-between gap-2 rounded-[6px] px-2.5 py-1.5 text-left text-[13px] transition-colors cursor-pointer',
                    normValue === ''
                      ? 'bg-primary-soft text-primary-ink font-semibold'
                      : 'text-foreground-secondary hover:bg-accent hover:text-foreground',
                  )}
                >
                  <span className="truncate">{autoOptionLabel}</span>
                  {normValue === '' && <Check className="size-3.5 shrink-0" />}
                </button>
              )}

              {customCode && (
                <button
                  type="button"
                  role="option"
                  aria-selected={normValue === customCode}
                  onClick={() => selectValue(customCode)}
                  className={cn(
                    'flex w-full items-center justify-between gap-2 rounded-[6px] px-2.5 py-1.5 text-left text-[13px] transition-colors cursor-pointer',
                    normValue === customCode
                      ? 'bg-primary-soft text-primary-ink font-semibold'
                      : 'text-foreground-secondary hover:bg-accent hover:text-foreground',
                  )}
                >
                  <span className="inline-flex min-w-0 items-center gap-2 truncate">
                    <span>{countryCodeToFlag(customCode)}</span>
                    <span className="truncate">使用代码 {customCode}</span>
                  </span>
                  <span className="tabular-mono rounded bg-muted px-1.5 py-0.5 text-[11px] font-normal text-muted-foreground">
                    {customCode}
                  </span>
                </button>
              )}

              {filteredRegions.map((opt) => {
                const isSel = normValue === opt.code
                return (
                  <button
                    key={opt.code}
                    type="button"
                    role="option"
                    aria-selected={isSel}
                    onClick={() => selectValue(opt.code)}
                    className={cn(
                      'flex w-full items-center justify-between gap-2 rounded-[6px] px-2.5 py-1.5 text-left text-[13px] transition-colors cursor-pointer',
                      isSel
                        ? 'bg-primary-soft text-primary-ink font-semibold'
                        : 'text-foreground-secondary hover:bg-accent hover:text-foreground',
                    )}
                  >
                    <span className="inline-flex min-w-0 items-center gap-2 truncate">
                      <span className="shrink-0">{countryCodeToFlag(opt.code)}</span>
                      <span className="truncate">{opt.name}</span>
                    </span>
                    <span className="inline-flex shrink-0 items-center gap-1.5">
                      <span className="tabular-mono rounded bg-muted px-1.5 py-0.5 text-[11px] font-normal text-muted-foreground">
                        {opt.code}
                      </span>
                      {isSel && <Check className="size-3.5 shrink-0" />}
                    </span>
                  </button>
                )
              })}

              {!showAutoOption && !customCode && filteredRegions.length === 0 && (
                <div className="px-2.5 py-4 text-center text-[12px] text-muted-foreground">
                  未匹配常用地区，可直接输入两位 ISO 国家代码（如 JP）
                </div>
              )}
            </div>
          </div>,
          document.body,
        )}
    </div>
  )
}
