import { z } from 'zod'

// ==================== Node Metrics & Resync（internal/master/server/nodes.go & hub.go） ====================

export const nodeMetricPointSchema = z.object({
  t: z.number().int(),
  cpu_pct: z.number(),
  mem_used: z.number().int(),
  net_rx_bps: z.number().int(),
  net_tx_bps: z.number().int(),
  proxy_conns: z.number().int(),
})
export type NodeMetricPoint = z.infer<typeof nodeMetricPointSchema>

export const nodeMetricsResponseSchema = z.object({
  node_id: z.number().int(),
  minutes: z.number().int(),
  points: z.array(nodeMetricPointSchema).nullable().transform((v) => v ?? []),
})
export type NodeMetricsResponse = z.infer<typeof nodeMetricsResponseSchema>

export const resyncNodeResponseSchema = z.object({
  ok: z.boolean(),
  revision: z.number().int(),
})
export type ResyncNodeResponse = z.infer<typeof resyncNodeResponseSchema>
