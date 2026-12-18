import { z } from 'zod'
import type { TrafficGranularity } from './stats'

// ==================== Forwards & Relays（internal/master/server/forwards.go & F1b） ====================

export const forwardNetworkSchema = z.enum(['tcp', 'udp', 'tcp+udp', 'tcp_udp'])
export type ForwardNetwork = z.infer<typeof forwardNetworkSchema>

export interface ListForwardsParams {
  node_id?: number
}

export interface ForwardTrafficParams {
  from?: number
  to?: number
  granularity?: TrafficGranularity
}

export interface ForwardConnLogsParams {
  before_id?: number
  limit?: number
}

export const forwardTargetSchema = z.object({
  addr: z.string(),
  weight: z.number().int().default(1),
})
export type ForwardTarget = z.infer<typeof forwardTargetSchema>

export const targetHealthSchema = z.object({
  addr: z.string(),
  ok: z.boolean(),
  error: z.string().optional().default(''),
  latency_ms: z.number().int().optional().default(0),
  checked_at: z.number().int().optional().default(0),
})
export type TargetHealth = z.infer<typeof targetHealthSchema>

export const relayInboundSummarySchema = z.object({
  id: z.number().int(),
  node_id: z.number().int(),
  node_name: z.string(),
  protocol: z.string(),
  port: z.number().int(),
  port_end: z.number().int().optional(),
  port_range_start: z.number().int().optional(),
  port_range_end: z.number().int().optional(),
  name: z.string().optional().default(''),
  tag: z.string().optional().default(''),
})
export type RelayInboundSummary = z.infer<typeof relayInboundSummarySchema>

export const forwardChainHopSchema = z.object({
  forward_id: z.number().int().optional(),
  inbound_id: z.number().int().optional(),
  id: z.number().int().optional(),
  node_id: z.number().int().optional().default(0),
  node_name: z.string().optional().default(''),
  port: z.number().int().optional().default(0),
  port_end: z.number().int().optional(),
  port_range_start: z.number().int().optional(),
  port_range_end: z.number().int().optional(),
  protocol: z.string().optional(),
  name: z.string().optional().default(''),
  tag: z.string().optional().default(''),
})
export type ForwardChainHop = z.infer<typeof forwardChainHopSchema>

export const forwardChainObjectSchema = z.object({
  hops: z
    .array(forwardChainHopSchema)
    .nullish()
    .transform((v) => v ?? []),
  inbound: relayInboundSummarySchema.nullish(),
})
export type ForwardChain = z.infer<typeof forwardChainObjectSchema>

export const forwardSchema = z.object({
  id: z.number().int(),
  node_id: z.number().int(),
  node_name: z.string(),
  tag: z.string(),
  name: z.string(),
  relay_inbound_id: z.number().int().nullish(),
  relay_forward_id: z.number().int().nullish(),
  relay_target_host: z.string().optional().default(''),
  relay_inbound: relayInboundSummarySchema.nullish(),
  chain: z
    .union([forwardChainObjectSchema, z.array(forwardChainHopSchema)])
    .nullish()
    .transform((v): ForwardChain | null => {
      if (!v) return null
      if (Array.isArray(v)) {
        return { hops: v, inbound: null }
      }
      return v
    }),
  listen: z.string(),
  send_through: z.string().optional().default(''),
  send_through_status: z.enum(['', 'applied', 'stripped']).optional().default(''),
  warnings: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  port: z.number().int(),
  public_port: z.number().int().optional().default(0),
  port_end: z.number().int().optional(),
  network: forwardNetworkSchema,
  targets: z
    .array(forwardTargetSchema)
    .nullish()
    .transform((v) => v ?? []),
  health_check: z.boolean(),
  conn_log: z.boolean(),
  udp_idle_sec: z.number().int(),
  enabled: z.boolean(),
  remark: z.string().default(''),
  status: z.string(), // ok | error | offline | landing_disabled
  error: z.string().optional().default(''),
  health: z
    .array(targetHealthSchema)
    .nullish()
    .transform((v) => v ?? []),
  no_assigned_users: z.boolean().optional().default(false),
  ext_entry_count: z.number().int().optional().default(0),
  today_up: z.number().int().default(0),
  today_down: z.number().int().default(0),
  month_up: z.number().int().default(0),
  month_down: z.number().int().default(0),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type Forward = z.infer<typeof forwardSchema>

export const forwardsListResponseSchema = z.object({
  forwards: z
    .array(forwardSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type ForwardsListResponse = z.infer<typeof forwardsListResponseSchema>

export const createForwardRequestSchema = z.object({
  node_id: z.number().int().positive(),
  name: z.string().trim().optional(),
  listen: z.string().optional(),
  send_through: z.string().optional(),
  port: z.number().int().min(0).max(65535),
  public_port: z.number().int().min(0).max(65535).optional(),
  network: forwardNetworkSchema.optional(),
  relay_inbound_id: z.number().int().positive().optional(),
  relay_forward_id: z.number().int().positive().optional(),
  relay_target_host: z.string().optional(),
  targets: z.array(forwardTargetSchema).min(1).max(16).optional(),
  health_check: z.boolean().optional(),
  conn_log: z.boolean().optional(),
  udp_idle_sec: z.number().int().optional(),
  enabled: z.boolean().optional(),
  remark: z.string().optional(),
})
export type CreateForwardRequest = z.infer<typeof createForwardRequestSchema>

export const updateForwardRequestSchema = z.object({
  name: z.string().trim().min(1).optional(),
  listen: z.string().optional(),
  send_through: z.string().optional(),
  port: z.number().int().min(1).max(65535).optional(),
  public_port: z.number().int().min(0).max(65535).optional(),
  network: forwardNetworkSchema.optional(),
  relay_inbound_id: z.number().int().positive().nullable().optional(),
  relay_forward_id: z.number().int().positive().nullable().optional(),
  relay_target_host: z.string().optional(),
  targets: z.array(forwardTargetSchema).min(1).max(16).optional(),
  health_check: z.boolean().optional(),
  conn_log: z.boolean().optional(),
  udp_idle_sec: z.number().int().optional(),
  enabled: z.boolean().optional(),
  remark: z.string().optional(),
})
export type UpdateForwardRequest = z.infer<typeof updateForwardRequestSchema>

export const forwardConnLogSchema = z.object({
  source_kind: z.enum(['visitor', 'relay_server', 'ext_entry', 'unknown']).optional(),
  source_node_id: z.number().int().optional(),
  source_name: z.string().optional(),
  id: z.number().int(),
  ts: z.number().int(),
  forward_id: z.number().int(),
  forward_name: z.string().optional().default(''),
  node_id: z.number().int().optional().default(0),
  node_name: z.string().optional().default(''),
  network: z.string(),
  source: z.string(),
  target: z.string(),
})
export type ForwardConnLog = z.infer<typeof forwardConnLogSchema>

export const forwardConnLogsResponseSchema = z.object({
  logs: z
    .array(forwardConnLogSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type ForwardConnLogsResponse = z.infer<typeof forwardConnLogsResponseSchema>

export const inboundRelaysResponseSchema = z.object({
  relays: z
    .array(forwardSchema)
    .nullish()
    .transform((v) => v ?? []),
  warnings: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
})
export type InboundRelaysResponse = z.infer<typeof inboundRelaysResponseSchema>

export const createInboundRelaysRequestSchema = z.object({
  items: z
    .array(
      z.object({
        node_id: z.number().int().positive(),
        port: z.number().int().min(0).max(65535).optional(),
        public_port: z.number().int().min(0).max(65535).optional(),
        listen: z.string().optional(),
        send_through: z.string().optional(),
        relay_target_host: z.string().optional(),
        name: z.string().optional(),
        network: forwardNetworkSchema.optional(),
        health_check: z.boolean().optional(),
        conn_log: z.boolean().optional(),
        enabled: z.boolean().optional(),
        remark: z.string().optional(),
      }),
    )
    .min(1),
})
export type CreateInboundRelaysRequest = z.infer<typeof createInboundRelaysRequestSchema>

export const relayPortSuggestItemSchema = z.object({
  node_id: z.number().int(),
  node_name: z.string().optional().default(''),
  port: z.number().int(),
  port_end: z.number().int().optional(),
  conflict_avoided: z.boolean().optional().default(false),
})
export type RelayPortSuggestItem = z.infer<typeof relayPortSuggestItemSchema>

export const relayPortSuggestResponseSchema = z.object({
  suggestions: z
    .array(relayPortSuggestItemSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type RelayPortSuggestResponse = z.infer<typeof relayPortSuggestResponseSchema>
