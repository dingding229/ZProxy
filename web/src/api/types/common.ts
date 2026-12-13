import { z } from 'zod'
import { type ProtocolId } from '@/lib/protocols'

export type { ProtocolId }

// ==================== 通用响应 ====================

export const okResponseSchema = z.object({
  ok: z.boolean(),
})
export type OkResponse = z.infer<typeof okResponseSchema>
