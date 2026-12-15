import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { request, requestJSON } from '@/api/http'

export const subOrderItemSchema = z.object({
  key: z.string(),
  source: z.enum(['zproxy', 'external']),
  source_name: z.string().default('ZProxy'),
  name: z.string(),
  type: z.string().default(''),
  server_host: z.string().optional().default(''),
})
export type SubOrderItem = z.infer<typeof subOrderItemSchema>

export const subOrderRespSchema = z.object({
  items: z
    .array(subOrderItemSchema)
    .nullish()
    .transform((v) => v ?? []),
  customized: z.boolean().default(false),
})
export type SubOrderResp = z.infer<typeof subOrderRespSchema>

export const subOrderKeys = {
  portal: ['portal', 'sub-order'] as const,
}

export function usePortalSubOrder(enabled = true) {
  return useQuery({
    queryKey: subOrderKeys.portal,
    queryFn: ({ signal }) =>
      requestJSON('api/portal/sub-order', subOrderRespSchema, {
        portal: true,
        signal,
      }),
    enabled,
    staleTime: 0,
    refetchOnMount: 'always',
  })
}

export function useUpdatePortalSubOrder() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (keys: string[]) =>
      requestJSON('api/portal/sub-order', subOrderRespSchema, {
        method: 'PUT',
        body: { keys },
        portal: true,
      }),
    onSuccess: (updated) => {
      qc.setQueryData(subOrderKeys.portal, updated)
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
    },
  })
}

export function useResetPortalSubOrder() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () =>
      request('api/portal/sub-order', {
        method: 'DELETE',
        body: {},
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: subOrderKeys.portal })
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
    },
  })
}
