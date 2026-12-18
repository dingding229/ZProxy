import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiURL, request } from './http'

export interface ErrorLogItem {
  id: number
  source: 'master' | 'agent' | 'web' | string
  node_id: number
  node_name?: string
  level: 'warn' | 'error' | string
  component: string
  message: string
  fingerprint: string
  count: number
  first_at: number
  last_at: number
  last_request_id: string
  detail: string
  resolved_at: number
  master_version?: string
  agent_version?: string
  resolution_reason?: string
  occurred_in_old_version?: string
}

export interface ErrorLogsResponse {
  items: ErrorLogItem[]
  total: number
  unresolved_errors: number
  unresolved_warnings?: number
  filtered_unresolved?: number
  count_error?: boolean
}

export interface ErrorLogsSummaryResponse {
  unresolved_errors: number
  unresolved_warnings?: number
}

export interface MasterLogLine {
  time?: string
  level?: string
  msg?: string
  request_id?: string
  fields?: Record<string, unknown>
}

export interface MasterLogsResponse {
  items: MasterLogLine[]
  total: number
  file_size?: number
  log_level?: 'info' | 'debug' | string
  debug_expires_at?: number
}

export interface WatchdogTaskItem {
  name: string
  label: string
  interval_sec: number
  threshold_sec: number
  running: boolean
  stalled: boolean
  last_start_at: number
  last_finish_at: number
  last_success_at: number
  last_duration_ms: number
  last_error?: string
  run_count: number
  error_count: number
  stall_count: number
}

export interface WatchdogTasksResponse {
  items: WatchdogTaskItem[]
}

export interface LogLevelResponse {
  level: 'info' | 'debug'
  expires_at: number
}

export interface ErrorLogsQuery {
  source?: string
  node_id?: number
  level?: string
  resolved?: string
  q?: string
  limit?: number
  offset?: number
}

export function useErrorLogs(params: ErrorLogsQuery) {
  const qs = new URLSearchParams()
  if (params.source && params.source !== 'all') qs.set('source', params.source)
  if (params.node_id && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.level && params.level !== 'all') qs.set('level', params.level)
  if (params.resolved && params.resolved !== 'all') qs.set('resolved', params.resolved)
  if (params.q?.trim()) qs.set('q', params.q.trim())
  qs.set('limit', String(params.limit ?? 50))
  qs.set('offset', String(params.offset ?? 0))
  const suffix = qs.toString()

  return useQuery({
    queryKey: ['system-error-logs', params],
    queryFn: () => request<ErrorLogsResponse>(`api/system/error-logs?${suffix}`),
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  })
}

export function useErrorLogsSummary(enabled = true) {
  return useQuery({
    queryKey: ['system-error-logs-summary'],
    queryFn: () => request<ErrorLogsSummaryResponse>('api/system/error-logs/summary'),
    enabled,
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
  })
}

export function useResolveErrorLog() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, resolved = true }: { id: number; resolved?: boolean }) =>
      request<{ ok: boolean }>(`api/system/error-logs/${id}/resolve`, {
        method: 'POST',
        body: { resolved },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['system-error-logs'] })
      void qc.invalidateQueries({ queryKey: ['system-error-logs-summary'] })
    },
  })
}

export interface ResolveAllErrorLogsParams {
  source?: string
  node_id?: number
  level?: string
  q?: string
}

export function useResolveAllErrorLogs() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (params?: ResolveAllErrorLogsParams) => {
      const body: Record<string, string | number> = {}
      if (params?.source && params.source !== 'all') body.source = params.source
      if (params?.node_id && params.node_id > 0) body.node_id = params.node_id
      if (params?.level && params.level !== 'all') body.level = params.level
      if (params?.q?.trim()) body.q = params.q.trim()
      return request<{ ok: boolean; resolved_count: number }>('api/system/error-logs/resolve-all', {
        method: 'POST',
        body,
      })
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['system-error-logs'] })
      void qc.invalidateQueries({ queryKey: ['system-error-logs-summary'] })
    },
  })
}

export interface MasterLogsQuery {
  level?: string
  q?: string
  request_id?: string
  limit?: number
}

export function useMasterLogs(params: MasterLogsQuery, autoRefresh: boolean) {
  const qs = new URLSearchParams()
  if (params.level && params.level !== 'all') qs.set('level', params.level)
  if (params.q?.trim()) qs.set('q', params.q.trim())
  if (params.request_id?.trim()) qs.set('request_id', params.request_id.trim())
  qs.set('limit', String(params.limit ?? 500))
  const suffix = qs.toString()

  return useQuery({
    queryKey: ['system-master-logs', params],
    queryFn: () => request<MasterLogsResponse>(`api/system/logs?${suffix}`),
    refetchInterval: autoRefresh ? 5_000 : false,
    refetchIntervalInBackground: false,
  })
}

export function masterLogsDownloadURL(params: MasterLogsQuery): string {
  const qs = new URLSearchParams()
  if (params.level && params.level !== 'all') qs.set('level', params.level)
  if (params.q?.trim()) qs.set('q', params.q.trim())
  if (params.request_id?.trim()) qs.set('request_id', params.request_id.trim())
  qs.set('limit', String(params.limit ?? 1000))
  qs.set('download', '1')
  return apiURL(`api/system/logs?${qs.toString()}`)
}

export type DiagnosticsMode = 'redacted' | 'full'

export function diagnosticsDownloadURL(mode: DiagnosticsMode = 'redacted'): string {
  return apiURL(`api/system/diagnostics.zip?mode=${mode}`)
}

export function useWatchdogTasks() {
  return useQuery({
    queryKey: ['system-watchdog-tasks'],
    queryFn: () => request<WatchdogTasksResponse>('api/system/tasks'),
    refetchInterval: 15_000,
    refetchIntervalInBackground: false,
  })
}

export function useLogLevel() {
  return useQuery({
    queryKey: ['system-log-level'],
    queryFn: () => request<LogLevelResponse>('api/system/log-level'),
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
  })
}

export function useSetLogLevel() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { level: 'info' | 'debug'; duration_minutes?: number }) =>
      request<LogLevelResponse>('api/system/log-level', {
        method: 'PUT',
        body,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['system-log-level'] })
      void qc.invalidateQueries({ queryKey: ['system-master-logs'] })
    },
  })
}
