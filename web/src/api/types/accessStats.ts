import { z } from 'zod'

export const accessStatsDaySchema = z.object({
  day: z.string(),
  count: z.number(),
  up: z.number(),
  down: z.number(),
  domains: z.number(),
})
export type AccessStatsDay = z.infer<typeof accessStatsDaySchema>

export const accessStatsDomainSchema = z.object({
  domain: z.string(),
  count: z.number(),
  up: z.number(),
  down: z.number(),
  first: z.number(),
  last: z.number(),
})
export type AccessStatsDomain = z.infer<typeof accessStatsDomainSchema>

export const accessStatsNodeSchema = z.object({
  node_id: z.number(),
  node_name: z.string(),
  count: z.number(),
  up: z.number(),
  down: z.number(),
  domains: z.number(),
})
export type AccessStatsNode = z.infer<typeof accessStatsNodeSchema>

export const accessStatsFailedNodeSchema = z.object({
  node_id: z.number(),
  node_name: z.string(),
  reason: z.string(),
})
export type AccessStatsFailedNode = z.infer<typeof accessStatsFailedNodeSchema>

export const accessStatsUnsupportedNodeSchema = z.object({
  node_id: z.number(),
  node_name: z.string(),
  agent_version: z.string(),
})
export type AccessStatsUnsupportedNode = z.infer<typeof accessStatsUnsupportedNodeSchema>

export const accessStatsResponseSchema = z.object({
  summary: z.object({
    count: z.number(),
    up: z.number(),
    down: z.number(),
    domains: z.number(),
  }),
  daily: z.array(accessStatsDaySchema).nullish().transform((v) => v ?? []),
  top_domains_by_count: z.array(accessStatsDomainSchema).nullish().transform((v) => v ?? []),
  top_domains_by_traffic: z.array(accessStatsDomainSchema).nullish().transform((v) => v ?? []),
  nodes: z.array(accessStatsNodeSchema).nullish().transform((v) => v ?? []),
  failed_nodes: z.array(accessStatsFailedNodeSchema).nullish().transform((v) => v ?? []),
  unsupported_nodes: z.array(accessStatsUnsupportedNodeSchema).nullish().transform((v) => v ?? []),
  truncated: z.boolean().optional().default(false),
})
export type AccessStatsResponse = z.infer<typeof accessStatsResponseSchema>

export interface AccessStatsQueryParams {
  user_id?: number
  node_id?: number
  from?: number
  to?: number
  tz_offset?: number
}
