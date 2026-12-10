import { useMemo } from 'react'
import qrcode from 'qrcode-generator'
import { cn } from '@/lib/utils'

export interface QRCodeSvgProps {
  value: string
  size?: number
  ariaLabel?: string
  className?: string
}

/**
 * 统一二维码 SVG 渲染组件（纠错等级 M，4 模块静区，白底深色前景保证暗色模式下可扫码）。
 */
export function QRCodeSvg({
  value,
  size = 180,
  ariaLabel = '二维码',
  className,
}: QRCodeSvgProps) {
  const { modules, count } = useMemo(() => {
    if (!value) return { modules: [] as Array<{ x: number; y: number }>, count: 0 }
    const qr = qrcode(0, 'M')
    qr.addData(value)
    qr.make()
    const n = qr.getModuleCount()
    const pts: Array<{ x: number; y: number }> = []
    for (let y = 0; y < n; y += 1) {
      for (let x = 0; x < n; x += 1) {
        if (qr.isDark(y, x)) {
          pts.push({ x, y })
        }
      }
    }
    return { modules: pts, count: n }
  }, [value])

  if (!count) return null

  const quiet = 4
  const total = count + quiet * 2

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${total} ${total}`}
      role="img"
      aria-label={ariaLabel}
      className={cn('rounded-[8px] border border-border bg-white p-1', className)}
    >
      <rect width={total} height={total} fill="#ffffff" />
      {modules.map((m) => (
        <rect
          key={`${m.x}-${m.y}`}
          x={m.x + quiet}
          y={m.y + quiet}
          width={1}
          height={1}
          fill="#101828"
        />
      ))}
    </svg>
  )
}
