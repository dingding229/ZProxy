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
        default: 'h-[36px] px-3.5 sm:h-[34px]',
        sm: 'h-[36px] px-2.5 text-[12px] sm:h-[30px]',
        xs: 'h-[30px] px-2 text-[12px] sm:h-[26px]',
        icon: 'h-9 w-9 p-0 sm:h-8 sm:w-8',
        'icon-sm': 'h-8 w-8 p-0 sm:h-7 sm:w-7',
      },
    },
    defaultVariants: {
      size: 'default',
    },
  },
)

export type ButtonVariant = NonNullable<VariantProps<typeof buttonVariants>['variant']>

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement>,
    Omit<VariantProps<typeof buttonVariants>, 'variant'> {
  variant: ButtonVariant
}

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
