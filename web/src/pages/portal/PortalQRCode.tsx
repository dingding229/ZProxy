import { useMemo } from 'react'
import qrcode from 'qrcode-generator'

/**
 * 门户二维码渲染组件（待 R6 合并 components/ui/qr-code.tsx 后可直接替换为共享组件）。
 */
export function PortalQRCode({ value, size = 180 }: { value: string; size?: number }) {
  const { modules, count } = useMemo(() => {
    const qr = qrcode(0, 'M')
    qr.addData(value)
    qr.make()
    const n = qr.getModuleCount()
    const cells: Array<{ r: number; c: number }> = []
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (qr.isDark(r, c)) cells.push({ r, c })
      }
    }
    return { modules: cells, count: n }
  }, [value])

  const quiet = 3
  const vb = count + quiet * 2
  return (
    <svg
      viewBox={`0 0 ${vb} ${vb}`}
      width={size}
      height={size}
      role="img"
      aria-label="二维码"
      className="block shrink-0 rounded-[10px] border border-border bg-white"
    >
      <rect x={0} y={0} width={vb} height={vb} fill="#ffffff" />
      {modules.map(({ r, c }) => (
        <rect key={`${r}-${c}`} x={c + quiet} y={r + quiet} width={1} height={1} fill="#111827" />
      ))}
    </svg>
  )
}
