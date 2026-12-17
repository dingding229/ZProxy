import { z } from 'zod'

// ==================== Conns（internal/master/server/stats.go & wire.go） ====================

export const connInfoSchema = z.object({
  id: z.string(),
  user_id: z.number().int(),
  inbound_tag: z.string(),
  network: z.string(), // "tcp" | "udp"
  source: z.string(),
  destination: z.string().optional().default(''),
  start: z.number().int(),
  up: z.number().int(),
  down: z.number().int(),
  upstream_local: z.string().optional(),
  merge_reason: z.string().optional(),
  is_forward: z.boolean().optional(),
  forward_id: z.number().int().optional(),
  forward_name: z.string().optional(),
  forward_deleted: z.boolean().optional(),
  resolved_user_id: z.number().int().optional(),
})
export type ConnInfo = z.infer<typeof connInfoSchema>

export const aggregatedConnSchema = connInfoSchema.extend({
  node_id: z.number().int(),
  via: z.array(z.object({
    node_id: z.number().int(), id: z.string(), node_name: z.string(),
    forward_id: z.number().int(), forward_name: z.string(),
  })).optional(),
})
export type AggregatedConn = z.infer<typeof aggregatedConnSchema>

export const allConnsResponseSchema = z.object({
  conns: z.array(aggregatedConnSchema).nullable().transform((v) => v ?? []),
  partial_nodes: z.array(z.number().int()).nullable().transform((v) => v ?? []),
})
export type AllConnsResponse = z.infer<typeof allConnsResponseSchema>

export const nodeConnsResponseSchema = z.object({
  conns: z.array(connInfoSchema).nullable().transform((v) => v ?? []),
})
export type NodeConnsResponse = z.infer<typeof nodeConnsResponseSchema>

export const killConnsRequestSchema = z
  .object({
    ids: z.array(z.string()).optional(),
    user_id: z.number().int().positive().optional(),
  })
  .refine((v) => (v.ids && v.ids.length > 0) || (v.user_id !== undefined && v.user_id > 0), {
    message: '必须提供 ids 或 user_id',
  })
export type KillConnsRequest = z.infer<typeof killConnsRequestSchema>
