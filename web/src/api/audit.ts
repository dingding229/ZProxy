import { useQuery } from '@tanstack/react-query'
import { request } from './http'

export interface AuditLogItem {
  id: number
  actor: string
  action: string
  target: string
  detail: Record<string, unknown>
  ip: string
  created_at: number
}

export const auditApi = {
  listAuditLogs(limit = 50, beforeId?: number) {
    const params = new URLSearchParams({ limit: String(limit) })
    if (beforeId && beforeId > 0) {
      params.set('before_id', String(beforeId))
    }
    return request<{ logs: AuditLogItem[] }>(`api/audit-logs?${params.toString()}`)
  },
}

export function useAuditLogs(limit = 50, beforeId?: number) {
  return useQuery({
    queryKey: ['audit-logs', limit, beforeId ?? 0],
    queryFn: async () => (await auditApi.listAuditLogs(limit, beforeId)).logs ?? [],
  })
}
