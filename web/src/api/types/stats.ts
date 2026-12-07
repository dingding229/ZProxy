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
})
export type StatsOverviewResponse = z.infer<typeof statsOverviewResponseSchema>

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
