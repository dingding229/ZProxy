import { useQuery } from '@tanstack/react-query'
import { ApiError, request } from './http'

export interface MasterMeta {
  version: string
  protocol_version?: number
  bundled_agent_version?: string
  build_time?: string
  commit?: string
}

export function useMeta() {
  return useQuery<MasterMeta | null>({
    queryKey: ['meta'],
    queryFn: async () => {
      try {
        return await request<MasterMeta>('api/meta')
      } catch (err) {
        // Gracefully degrade if backend /api/meta is not yet deployed
        if (err instanceof ApiError && err.status === 404) {
          return null
        }
        throw err
      }
    },
    staleTime: 5 * 60_000,
    retry: false,
  })
}
