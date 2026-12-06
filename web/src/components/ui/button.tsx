import { type ButtonHTMLAttributes, forwardRef } from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[6px] text-[13px] font-medium transition-colors cursor-pointer disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-[15px] [&_svg]:shrink-0 active:translate-y-[0.5px]',
  {
    variants: {
      variant: {
        default: 'bg-primary text-primary-foreground border border-primary hover:bg-primary-hover hover:border-primary-hover',
        outline: 'bg-card text-foreground border border-border-strong hover:bg-accent hover:border-muted-subtle',
        secondary: 'bg-secondary text-secondary-foreground border border-border hover:bg-accent',
        ghost: 'bg-transparent text-muted-foreground border border-transparent hover:bg-accent hover:text-foreground',
        destructive: 'bg-destructive text-destructive-foreground border border-destructive hover:brightness-95',
        'destructive-outline': 'bg-transparent text-destructive border border-destructive-border hover:bg-destructive-soft',
      },
      size: {
        default: 'h-[34px] px-3.5',
        sm: 'h-[30px] px-2.5 text-[12px]',
        xs: 'h-[26px] px-2 text-[12px]',
        icon: 'h-8 w-8 p-0',
        'icon-sm': 'h-7 w-7 p-0',
      },
    },
    defaultVariants: {
      variant: 'outline',
      size: 'default',
    },
  },
)

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, type = 'button', ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  ),
)
Button.displayName = 'Button'
