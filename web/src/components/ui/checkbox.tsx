import * as React from 'react'
import { Check } from 'lucide-react'
import { cn } from '@/lib/utils'

export interface CheckboxProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type' | 'onChange'> {
  checked?: boolean
  onChange?: (checked: boolean) => void
  onCheckedChange?: (checked: boolean) => void
  ariaLabel?: string
}

export const Checkbox = React.forwardRef<HTMLInputElement, CheckboxProps>(
  ({ checked = false, onChange, onCheckedChange, ariaLabel, className, disabled, ...rest }, ref) => {
    const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
      onChange?.(e.target.checked)
      onCheckedChange?.(e.target.checked)
    }

    return (
      <span
        className={cn(
          'relative inline-flex size-4 shrink-0 items-center justify-center align-middle',
          className,
        )}
      >
        <input
          ref={ref}
          type="checkbox"
          checked={checked}
          disabled={disabled}
          aria-label={ariaLabel ?? rest['aria-label']}
          onChange={handleChange}
          className="peer absolute inset-0 m-0 size-full cursor-pointer opacity-0 disabled:cursor-not-allowed"
          {...rest}
        />
        <span
          aria-hidden="true"
          className={cn(
            'pointer-events-none inline-flex size-4 items-center justify-center rounded-[4px] border transition-colors',
            checked
              ? 'border-primary bg-primary text-primary-foreground'
              : 'border-border-strong bg-card text-transparent peer-hover:border-primary/60',
            'peer-focus-visible:ring-2 peer-focus-visible:ring-ring peer-focus-visible:ring-offset-1',
            disabled && 'opacity-50',
          )}
        >
          <Check className="size-3 stroke-[2.75]" />
        </span>
      </span>
    )
  },
)
Checkbox.displayName = 'Checkbox'
