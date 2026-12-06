import type { FieldError, FieldErrors, FieldValues, Resolver } from 'react-hook-form'
import type { ZodType } from 'zod'

/**
 * 轻量 zodResolver，将 Zod 校验结果映射为 react-hook-form 的 FieldErrors。
 */
export function zodResolver<T extends FieldValues>(schema: ZodType<T>): Resolver<T> {
  return async (values) => {
    const parsed = schema.safeParse(values)
    if (parsed.success) {
      return { values: parsed.data, errors: {} }
    }
    const errors: Record<string, FieldError> = {}
    for (const issue of parsed.error.issues) {
      const key = issue.path.join('.')
      if (key && !errors[key]) {
        errors[key] = { type: issue.code, message: issue.message }
      }
    }
    return { values: {}, errors: errors as FieldErrors<T> }
  }
}
