import { Check, Copy } from 'lucide-react'
import { useCopyFeedback } from '@/lib/clipboard'
import { Button, type ButtonProps } from './button'

export function CopyButton({
  value,
  label = '内容',
  children,
  size = 'xs',
  variant = 'outline',
  ...props
}: Omit<ButtonProps, 'onClick' | 'variant'> & {
  variant?: ButtonProps['variant']
  value: string
  label?: string
}) {
  const { copied, copy } = useCopyFeedback(1800)

  return (
    <Button variant={variant} size={size} onClick={() => void copy(value, label)} {...props}>
      {copied ? <Check className="text-success" /> : <Copy />}
      {children ?? (copied ? '已复制' : '复制')}
    </Button>
  )
}
