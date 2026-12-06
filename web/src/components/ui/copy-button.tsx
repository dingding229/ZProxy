import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { Button, type ButtonProps } from './button'

export function CopyButton({
  value,
  label = '内容',
  children,
  size = 'xs',
  variant = 'outline',
  ...props
}: Omit<ButtonProps, 'onClick'> & {
  value: string
  label?: string
}) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      toast.success(`已复制${label}`)
      setTimeout(() => setCopied(false), 1800)
    } catch {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <Button variant={variant} size={size} onClick={() => void handleCopy()} {...props}>
      {copied ? <Check className="text-success" /> : <Copy />}
      {children ?? (copied ? '已复制' : '复制')}
    </Button>
  )
}
