import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'
export {
  useBatchUpgradeNodes as useBatchUpgradeNodesBatch,
  type BatchUpgradeResponse as BatchUpgradeBatchResponse,
  type BatchUpgradeSkippedItem,
} from '@/api/nodes'

export const systemUpdateStatusSchema = z.object({
  current_version: z.string().default(''),
  latest_version: z.string().default(''),
  has_update: z.boolean().default(false),
  ignored: z.boolean().default(false),
  ignored_version: z.string().optional().default(''),
  enabled: z.boolean().default(true),
  summary: z.string().default(''),
  release_url: z.string().default(''),
  published_at: z.number().int().default(0),
  last_checked_at: z.number().int().default(0),
})
export type SystemUpdateStatus = z.infer<typeof systemUpdateStatusSchema>

export const systemUpdateKeys = {
  status: ['system', 'update'] as const,
}

export function useSystemUpdate(enabled = true) {
  return useQuery({
    queryKey: systemUpdateKeys.status,
    queryFn: () => requestJSON('api/system/update', systemUpdateStatusSchema),
    enabled,
    staleTime: 60_000,
    refetchInterval: 5 * 60_000,
  })
}

export function useCheckSystemUpdate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () =>
      requestJSON('api/system/update/check', systemUpdateStatusSchema, {
        method: 'POST',
        body: {},
      }),
    onSuccess: (data) => {
      qc.setQueryData(systemUpdateKeys.status, data)
    },
  })
}

export function useIgnoreSystemUpdate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (version: string) =>
      requestJSON('api/system/update/ignore', systemUpdateStatusSchema, {
        method: 'PUT',
        body: { version },
      }),
    onSuccess: (data) => {
      qc.setQueryData(systemUpdateKeys.status, data)
    },
  })
}
