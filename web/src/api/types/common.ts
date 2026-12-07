import { z } from 'zod'
import { PROTOCOL_IDS, type ProtocolId } from '@/lib/protocols'

// ==================== 协议 Schema（元数据单一来源见 lib/protocols.ts） ====================

export const protocolSchema = z.enum(PROTOCOL_IDS)
export type { ProtocolId }

// ==================== 通用响应 ====================

export const okResponseSchema = z.object({
  ok: z.boolean(),
})
export type OkResponse = z.infer<typeof okResponseSchema>
