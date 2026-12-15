import { useEffect, useMemo, useRef, useState } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'
import { fmtBytes } from '@/lib/format'
import { ChartTooltip } from './ChartTooltip'
import {
  DEFAULT_CATEGORY_BAR_LIMIT,
  prepareCategoryBarData,
  type CategoryBarItem,
  type CategoryBarRow,
} from './category-bar-utils'

export type { CategoryBarItem }

export interface CategoryBarChartProps {
  items: CategoryBarItem[]
  limit?: number
  emptyText?: string
  ariaLabel?: string
}

export function CategoryBarChart({
  items,
  limit = DEFAULT_CATEGORY_BAR_LIMIT,
  emptyText = '暂无数据',
  ariaLabel = '分类流量分布条形图',
}: CategoryBarChartProps) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const [containerSize, setContainerSize] = useState<{ width: number; height: number }>({
    width: 640,
    height: 224,
  })
  const [expanded, setExpanded] = useState(false)
  const [activeKey, setActiveKey] = useState<string | null>(null)
  const [anchor, setAnchor] = useState<{ x: number; y: number }>({ x: 0, y: 0 })

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const update = () => {
      setContainerSize({
        width: Math.max(200, Math.floor(el.clientWidth || 640)),
        height: Math.max(80, Math.floor(el.clientHeight || 224)),
      })
    }
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [items.length, expanded])

  const prepared = useMemo(
    () => prepareCategoryBarData(items, { limit, expanded }),
    [items, limit, expanded],
  )

  const activeRow: CategoryBarRow | null = useMemo(() => {
    if (!activeKey) return null
    return prepared.rows.find((r) => r.key === activeKey) ?? null
  }, [activeKey, prepared.rows])

  if (prepared.rows.length === 0) {
    return (
      <div
        ref={wrapRef}
        data-chart="category-bar"
        className="flex min-h-[110px] w-full min-w-0 items-center justify-center text-[13px] text-muted-foreground"
      >
        {emptyText}
      </div>
    )
  }

  const updateAnchorFromElement = (el: HTMLElement, clientX?: number) => {
    const wrap = wrapRef.current
    if (!wrap) return
    const wRect = wrap.getBoundingClientRect()
    const rRect = el.getBoundingClientRect()
    const x = clientX !== undefined ? clientX - wRect.left : rRect.left - wRect.left + rRect.width * 0.5
    const y = rRect.top - wRect.top + rRect.height / 2
    setAnchor({ x, y })
  }

  return (
    <div
      ref={wrapRef}
      data-chart="category-bar"
      role="region"
      aria-label={ariaLabel}
      className="relative w-full min-w-0"
      onMouseLeave={() => setActiveKey(null)}
    >
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-muted-foreground">
        <div className="flex items-center gap-3.5">
          <span className="inline-flex items-center gap-1.5">
            <span
              className="inline-block size-2.5 rounded-[2px]"
              style={{ backgroundColor: 'var(--chart-down)' }}
            />
            下行
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span
              className="inline-block size-2.5 rounded-[2px]"
              style={{ backgroundColor: 'var(--chart-up)' }}
            />
            上行
          </span>
        </div>
        {prepared.totalCount > limit && (
          <button
            type="button"
            className="inline-flex items-center gap-1 text-[11.5px] font-medium text-primary-ink hover:underline"
            onClick={() => setExpanded((v) => !v)}
          >
            {expanded ? (
              <>
                收起（仅看前 {limit} 项）
                <ChevronUp className="size-3.5" />
              </>
            ) : (
              <>
                展开全部 {prepared.totalCount} 项
                <ChevronDown className="size-3.5" />
              </>
            )}
          </button>
        )}
      </div>

      <div role="list" className="flex flex-col gap-1.5">
        {prepared.rows.map((row) => {
          const isActive = activeKey === row.key
          const barPct =
            row.total > 0 && prepared.maxTotal > 0 ? (row.total / prepared.maxTotal) * 100 : 0
          const downShare = row.total > 0 ? (row.down / row.total) * barPct : 0
          const upShare = row.total > 0 ? (row.up / row.total) * barPct : 0
          const fullTitle = row.sublabel ? `${row.label} · ${row.sublabel}` : row.label
          const percentLabel = prepared.grandTotal > 0 ? `${row.percent.toFixed(1)}%` : '0%'

          return (
            <div
              key={row.key}
              role="listitem"
              tabIndex={0}
              data-category-row={row.key}
              className={`group rounded-[6px] px-2 py-1.5 outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring ${
                isActive ? 'bg-accent/60' : 'hover:bg-accent/40'
              } ${row.isOthers ? 'cursor-pointer' : ''}`}
              onClick={() => {
                if (row.isOthers) setExpanded(true)
              }}
              onKeyDown={(e) => {
                if (row.isOthers && (e.key === 'Enter' || e.key === ' ')) {
                  e.preventDefault()
                  setExpanded(true)
                }
              }}
              onMouseEnter={(e) => {
                setActiveKey(row.key)
                updateAnchorFromElement(e.currentTarget, e.clientX)
              }}
              onMouseMove={(e) => {
                if (activeKey === row.key) {
                  updateAnchorFromElement(e.currentTarget, e.clientX)
                }
              }}
              onFocus={(e) => {
                setActiveKey(row.key)
                updateAnchorFromElement(e.currentTarget)
              }}
              onBlur={() => {
                setActiveKey((cur) => (cur === row.key ? null : cur))
              }}
            >
              {/* Desktop (>=640px): single compact row [label | bar | total+pct]; Mobile (<640px): label+value on top, bar below */}
              <div className="flex flex-col gap-1.5 sm:grid sm:min-h-[30px] sm:grid-cols-[minmax(132px,34%)_1fr_auto] sm:items-center sm:gap-3">
                <div className="flex min-w-0 items-baseline justify-between gap-2 sm:block">
                  <div className="flex min-w-0 flex-col">
                    <span
                      data-category-label="true"
                      className={`truncate text-[12.5px] leading-snug font-medium ${
                        row.isOthers ? 'text-primary-ink' : 'text-foreground'
                      }`}
                      title={fullTitle}
                    >
                      {row.label}
                    </span>
                    {row.sublabel && (
                      <span
                        data-category-sublabel="true"
                        className="truncate text-[11px] leading-tight text-muted-foreground"
                        title={row.sublabel}
                      >
                        {row.sublabel}
                      </span>
                    )}
                  </div>
                  <div className="tabular-mono shrink-0 text-right text-[12px] sm:hidden">
                    <span className="font-semibold text-foreground">{fmtBytes(row.total)}</span>
                    {row.total > 0 && (
                      <span className="ml-1.5 text-[11px] text-muted-foreground">
                        {percentLabel}
                      </span>
                    )}
                  </div>
                </div>

                <div className="h-3 w-full overflow-hidden rounded-[4px] bg-muted/60">
                  {row.total > 0 && (
                    <div className="flex h-full w-full">
                      {row.down > 0 && (
                        <div
                          className="h-full transition-[width] duration-200"
                          style={{
                            width: `${downShare}%`,
                            minWidth: '2px',
                            backgroundColor: 'var(--chart-down)',
                          }}
                        />
                      )}
                      {row.up > 0 && (
                        <div
                          className="h-full transition-[width] duration-200"
                          style={{
                            width: `${upShare}%`,
                            minWidth: '2px',
                            backgroundColor: 'var(--chart-up)',
                          }}
                        />
                      )}
                    </div>
                  )}
                </div>

                <div className="tabular-mono hidden shrink-0 items-baseline justify-end gap-1.5 text-right text-[12px] sm:flex sm:min-w-[104px]">
                  <span className="font-semibold text-foreground">{fmtBytes(row.total)}</span>
                  {row.total > 0 && (
                    <span className="text-[11px] text-muted-foreground">{percentLabel}</span>
                  )}
                </div>
              </div>
            </div>
          )
        })}
      </div>

      {activeRow && (
        <ChartTooltip
          anchorX={anchor.x}
          anchorY={anchor.y}
          containerWidth={containerSize.width}
          containerHeight={containerSize.height}
        >
          <div className="mb-1 font-semibold leading-snug">
            <div className="break-words">{activeRow.label}</div>
            {activeRow.sublabel && (
              <div className="text-[11px] font-normal opacity-75 break-words">
                {activeRow.sublabel}
              </div>
            )}
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span
                className="inline-block size-2 rounded-[2px]"
                style={{ backgroundColor: 'var(--chart-down)' }}
              />
              下行
            </span>
            <span className="tabular-mono shrink-0">{fmtBytes(activeRow.down)}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span
                className="inline-block size-2 rounded-[2px]"
                style={{ backgroundColor: 'var(--chart-up)' }}
              />
              上行
            </span>
            <span className="tabular-mono shrink-0">{fmtBytes(activeRow.up)}</span>
          </div>
          <div className="mt-1 flex items-center justify-between gap-4 border-t border-white/20 pt-1">
            <span>合计</span>
            <span className="tabular-mono shrink-0">
              {fmtBytes(activeRow.total)}
              {prepared.grandTotal > 0 ? ` (${activeRow.percent.toFixed(1)}%)` : ''}
            </span>
          </div>
        </ChartTooltip>
      )}
    </div>
  )
}
