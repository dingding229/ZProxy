import { useQuery } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import {
  statsOverviewResponseSchema,
  statsSubNodesResponseSchema,
  statsTrafficGroupedResponseSchema,
  statsTrafficResponseSchema,
  type StatsOverviewResponse,
  type StatsSubNodesResponse,
  type StatsTrafficGroupedParams,
  type StatsTrafficGroupedResponse,
  type StatsTrafficParams,
  type StatsTrafficResponse,
  type SubNodeStatsRange,
} from '@/api/types'

export const statsKeys = {
  all: ['stats'] as const,
  overview: () => ['stats', 'overview'] as const,
  subNodes: (range: SubNodeStatsRange) => ['stats', 'sub-nodes', range] as const,
  traffic: (params: StatsTrafficParams) => ['stats', 'traffic', params] as const,
  trafficGrouped: (params: StatsTrafficGroupedParams) => ['stats', 'traffic', 'grouped', params] as const,
}

// ---------- API Functions ----------

function buildTrafficQuery(params: StatsTrafficParams & { group_by?: string }): string {
  const qs = new URLSearchParams()
  if (params.user_id && params.user_id > 0) qs.set('user_id', String(params.user_id))
  if (params.node_id && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.inbound_id && params.inbound_id > 0) qs.set('inbound_id', String(params.inbound_id))
  if (params.from && params.from > 0) qs.set('from', String(params.from))
  if (params.to && params.to > 0) qs.set('to', String(params.to))
  if (params.granularity) qs.set('granularity', params.granularity)
  if (params.group_by) qs.set('group_by', params.group_by)
  return qs.toString() ? `?${qs.toString()}` : ''
}

export function getStatsOverview(signal?: AbortSignal): Promise<StatsOverviewResponse> {
  return requestJSON('api/stats/overview', statsOverviewResponseSchema, { signal })
}

export function getStatsSubNodes(
  range: SubNodeStatsRange = 'today',
  signal?: AbortSignal,
): Promise<StatsSubNodesResponse> {
  return requestJSON(`api/stats/sub-nodes?range=${encodeURIComponent(range)}`, statsSubNodesResponseSchema, {
    signal,
  })
}

export function getStatsTraffic(
  params: StatsTrafficParams = {},
  signal?: AbortSignal,
): Promise<StatsTrafficResponse> {
  return requestJSON(`api/stats/traffic${buildTrafficQuery(params)}`, statsTrafficResponseSchema, {
    signal,
  })
}

export function getStatsTrafficGrouped(
  params: StatsTrafficGroupedParams,
  signal?: AbortSignal,
): Promise<StatsTrafficGroupedResponse> {
  return requestJSON(
    `api/stats/traffic${buildTrafficQuery(params)}`,
    statsTrafficGroupedResponseSchema,
    { signal },
  )
}

// ---------- TanStack Query Hooks ----------

export function useStatsOverview(options?: { refetchInterval?: number | false; enabled?: boolean }) {
  return useQuery({
    queryKey: statsKeys.overview(),
    queryFn: ({ signal }) => getStatsOverview(signal),
    refetchInterval: options?.refetchInterval ?? 15_000,
    enabled: options?.enabled ?? true,
  })
}

export function useStatsSubNodes(
  range: SubNodeStatsRange = 'today',
  options?: { refetchInterval?: number | false; enabled?: boolean },
) {
  return useQuery({
    queryKey: statsKeys.subNodes(range),
    queryFn: ({ signal }) => getStatsSubNodes(range, signal),
    refetchInterval: options?.refetchInterval ?? 30_000,
    enabled: options?.enabled ?? true,
  })
}

export function useStatsTraffic(
  params: StatsTrafficParams = {},
  options?: { refetchInterval?: number | false; enabled?: boolean },
) {
  return useQuery({
    queryKey: statsKeys.traffic(params),
    queryFn: ({ signal }) => getStatsTraffic(params, signal),
    refetchInterval: options?.refetchInterval,
    enabled: options?.enabled ?? true,
  })
}

export function useStatsTrafficGrouped(
  params: StatsTrafficGroupedParams,
  options?: { refetchInterval?: number | false; enabled?: boolean },
) {
  return useQuery({
    queryKey: statsKeys.trafficGrouped(params),
    queryFn: ({ signal }) => getStatsTrafficGrouped(params, signal),
    refetchInterval: options?.refetchInterval,
    enabled: options?.enabled ?? true,
  })
}
