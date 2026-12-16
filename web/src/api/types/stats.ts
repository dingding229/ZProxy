import { z } from 'zod'

// ==================== Stats（internal/master/server/stats.go & store/traffic.go） ====================

export const trafficPairSchema = z.object({
  up: z.number().int(),
  down: z.number().int(),
})
export type TrafficPair = z.infer<typeof trafficPairSchema>

export const nodeTrafficSummarySchema = z.object({
  node_id: z.number().int(),
  node_name: z.string(),
  up: z.number().int(),
  down: z.number().int(),
})
export type NodeTrafficSummary = z.infer<typeof nodeTrafficSummarySchema>

export const overviewUserTrafficSchema = z.object({
  user_id: z.number().int(),
  name: z.string(),
  today_up: z.number().int(),
  today_down: z.number().int(),
  month_up: z.number().int(),
  month_down: z.number().int(),
})
export type OverviewUserTraffic = z.infer<typeof overviewUserTrafficSchema>

export const statsOverviewResponseSchema = z.object({
  today: trafficPairSchema,
  month: trafficPairSchema,
  nodes: z.array(nodeTrafficSummarySchema),
  users: z.array(overviewUserTrafficSchema),
  online_users: z.number().int(),
  yesterday_same_time: trafficPairSchema.nullish(),
  last_month_same_time: trafficPairSchema.nullish(),
  today_peak_bps: z.number().int().optional().default(0),
})
export type StatsOverviewResponse = z.infer<typeof statsOverviewResponseSchema>

export const subNodeStatsRangeSchema = z.enum(['today', '7d', 'month'])
export type SubNodeStatsRange = z.infer<typeof subNodeStatsRangeSchema>

export const subNodeTrafficItemSchema = z.object({
  id: z.number().int(),
  kind: z.enum(['direct', 'relay', 'external']),
  display_name: z.string(),
  protocol: z.string(),
  inbound_id: z.number().int(),
  forward_id: z.number().int().nullish(),
  ext_entry_id: z.number().int().nullish(),
  landing_node_id: z.number().int(),
  landing_node_name: z.string(),
  relay_node_id: z.number().int().optional(),
  relay_node_name: z.string().optional(),
  visible: z.boolean(),
  disabled: z.boolean(),
  up: z.number().int(),
  down: z.number().int(),
  estimated: z.boolean(),
  merged_target: z.enum(['', 'direct', 'relay']).optional().default(''),
})
export type SubNodeTrafficItem = z.infer<typeof subNodeTrafficItemSchema>

export const statsSubNodesResponseSchema = z.object({
  range: subNodeStatsRangeSchema,
  from: z.number().int(),
  to: z.number().int(),
  total_up: z.number().int(),
  total_down: z.number().int(),
  has_estimated: z.boolean(),
  items: z.array(subNodeTrafficItemSchema).nullable().transform((v) => v ?? []),
})
export type StatsSubNodesResponse = z.infer<typeof statsSubNodesResponseSchema>

export const trafficGranularitySchema = z.enum(['hour', 'day'])
export type TrafficGranularity = z.infer<typeof trafficGranularitySchema>

export const trafficPointSchema = z.object({
  time: z.number().int(),
  up: z.number().int(),
  down: z.number().int(),
})
export type TrafficPoint = z.infer<typeof trafficPointSchema>

export const statsTrafficResponseSchema = z.object({
  granularity: trafficGranularitySchema,
  from: z.number().int(),
  to: z.number().int(),
  points: z.array(trafficPointSchema).nullable().transform((v) => v ?? []),
})
export type StatsTrafficResponse = z.infer<typeof statsTrafficResponseSchema>

export const trafficGroupBySchema = z.enum(['user', 'node', 'inbound'])
export type TrafficGroupBy = z.infer<typeof trafficGroupBySchema>

export const groupTrafficPointSchema = z.object({
  t: z.number().int(),
  up: z.number().int(),
  down: z.number().int(),
})
export type GroupTrafficPoint = z.infer<typeof groupTrafficPointSchema>

export const groupedTrafficSeriesSchema = z.object({
  key: z.string(),
  label: z.string(),
  points: z.array(groupTrafficPointSchema).nullable().transform((v) => v ?? []),
})
export type GroupedTrafficSeries = z.infer<typeof groupedTrafficSeriesSchema>

export const statsTrafficGroupedResponseSchema = z.object({
  granularity: trafficGranularitySchema,
  from: z.number().int(),
  to: z.number().int(),
  group_by: trafficGroupBySchema,
  series: z.array(groupedTrafficSeriesSchema).nullable().transform((v) => v ?? []),
})
export type StatsTrafficGroupedResponse = z.infer<typeof statsTrafficGroupedResponseSchema>

export interface StatsTrafficParams {
  user_id?: number
  node_id?: number
  inbound_id?: number
  from?: number
  to?: number
  granularity?: TrafficGranularity
}

export interface StatsTrafficGroupedParams extends StatsTrafficParams {
  group_by: TrafficGroupBy
}
