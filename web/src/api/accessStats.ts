import { useQuery } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import {
  accessStatsResponseSchema,
  type AccessStatsQueryParams,
  type AccessStatsResponse,
} from '@/api/types/accessStats'

export * from '@/api/types/accessStats'

export const accessStatsKeys = {
  query: (params: AccessStatsQueryParams) => ['access-stats', params] as const,
}

export function getAccessStats(params: AccessStatsQueryParams): Promise<AccessStatsResponse> {
  const sp = new URLSearchParams()
  if (params.user_id && params.user_id > 0) sp.set('user_id', String(params.user_id))
  if (params.node_id && params.node_id > 0) sp.set('node_id', String(params.node_id))
  if (params.from && params.from > 0) sp.set('from', String(params.from))
  if (params.to && params.to > 0) sp.set('to', String(params.to))
  // JS getTimezoneOffset() 返回 UTC - 本地（分钟），符号相反，东八区为 -480 -> +28800 秒
  const tzOffset =
    params.tz_offset !== undefined ? params.tz_offset : -new Date().getTimezoneOffset() * 60
  sp.set('tz_offset', String(tzOffset))
  const qs = sp.toString()
  return requestJSON(`api/access-stats${qs ? `?${qs}` : ''}`, accessStatsResponseSchema)
}

export function useAccessStats(params: AccessStatsQueryParams, enabled = true) {
  return useQuery({
    queryKey: accessStatsKeys.query(params),
    queryFn: () => getAccessStats(params),
    enabled,
  })
}
