import { type InputHTMLAttributes, forwardRef } from 'react'
import { cn } from '@/lib/utils'

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  ({ className, type = 'text', ...props }, ref) => (
    <input
      ref={ref}
      type={type}
      className={cn(
        'flex h-[36px] w-full rounded-[6px] border border-border-strong bg-card px-2.5 text-[13px] text-foreground transition-colors placeholder:font-sans placeholder:text-muted-subtle focus:border-primary focus:outline-none focus:ring-[3px] focus:ring-primary-soft disabled:cursor-not-allowed disabled:opacity-50 sm:h-[34px]',
        className,
      )}
      {...props}
    />
  ),
)
Input.displayName = 'Input'
