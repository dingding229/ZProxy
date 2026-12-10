import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, request, requestJSON } from './http'
import {
  nodeMetricsResponseSchema,
  resyncNodeResponseSchema,
  type Forward,
  type NodeMetricsResponse,
  type ResyncNodeResponse,
} from './types'

export interface SysInfo {
  hostname?: string
  os?: string
  kernel?: string
  arch?: string
  cpu_model?: string
  cpu_cores?: number
  mem_total?: number
  disk_total?: number
  boot_time?: number
}

export interface Heartbeat {
  time: number
  revision: number
  cpu_pct: number
  load1: number
  load5: number
  load15: number
  mem_used: number
  mem_total: number
  disk_used: number
  disk_total: number
  net_rx_bps: number
  net_tx_bps: number
  net_rx_total: number
  net_tx_total: number
  uptime: number
  proxy_conns: number
  public_ipv4?: string
  public_ipv6?: string
  access_log_bytes?: number
  access_log_days?: number
}

export interface InboundError {
  tag: string
  error: string
}

export interface ConfigResult {
  revision: number
  ok: boolean
  errors?: InboundError[]
}

export type UpgradeState =
  | 'pending'
  | 'downloading'
  | 'switching'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'

export interface AgentReleaseFile {
  sha256: string
  size: number
}

export interface AgentRelease {
  version: string
  created_at: number
  published_at?: number
  source?: 'downloaded' | 'bundled' | string
  signed: boolean
  protocol_version?: number
  min_master_version?: string
  compatible?: boolean
  incompat_reason?: string
  files?: Record<string, AgentReleaseFile>
}

export interface AgentReleaseCheckRejected {
  version: string
  reason: string
}

export interface AgentReleaseCheckResponse {
  source: string
  checked: number
  downloaded: string[]
  skipped: string[]
  rejected?: AgentReleaseCheckRejected[]
  releases: AgentRelease[]
  latest: string
}

export interface AgentReleasesResponse {
  releases: AgentRelease[]
  latest: string
}

export interface AgentUpgrade {
  id: number
  node_id: number
  target_version: string
  state: UpgradeState
  message: string
  started_at: number
  finished_at: number
}

export interface NodeUpgradeResponse {
  upgrade: AgentUpgrade | null
}

export interface BatchUpgradeSkippedItem {
  node_id: number
  node_name?: string
  reason: string
}

export interface BatchUpgradeResponse {
  ok: boolean
  node_ids: number[]
  skipped?: BatchUpgradeSkippedItem[]
  target_version: string
}

export function isUpgradeInProgress(state?: string | null): boolean {
  return state === 'pending' || state === 'downloading' || state === 'switching'
}

export function isNodeUpgradable(
  node: Pick<NodeItem, 'agent_version' | 'upgrade_available'>,
): boolean {
  return Boolean(node.upgrade_available && node.agent_version && node.agent_version.trim() !== '')
}

export interface NodeWarpStatus {
  outbound_id: number
  outbound_tag: string
  outbound_name?: string
  status: 'pending' | 'ready' | 'failed' | string
  error?: string
}

export function formatUpgradeError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 409 || err.code === 'node_offline') {
      return '节点当前离线，无法执行升级'
    }
    if (err.code === 'invalid_signature') {
      return `发布包签名校验失败，已拒绝升级（${err.message}）`
    }
    if (err.code === 'incompatible_release') {
      return `所选 Agent 版本与当前主控不兼容，拒绝升级（${err.message}）`
    }
    if (err.status === 400) {
      return `升级请求无效：${err.message}`
    }
    if (err.status === 404) {
      return `未找到指定的节点或发布版本（${err.message}）`
    }
    if (err.status === 502 || err.code === 'agent_error') {
      return `向节点下发升级指令失败：${err.message}`
    }
    return err.message || `升级失败（HTTP ${err.status}）`
  }
  return err instanceof Error ? err.message : '触发升级失败，请稍后重试'
}

export type NodeQuotaMode = 'both' | 'max' | 'up' | 'down'
export type NodeQuotaAction = 'none' | 'disable_inbounds'

export interface NodeQuotaConfig {
  quota_bytes: number
  quota_reset_day: number
  quota_mode: NodeQuotaMode | string
  quota_calib_bytes: number
  quota_action: NodeQuotaAction | string
  renew_price: string
  renew_at: number
}

export interface NodeQuotaPatch {
  quota_bytes?: number
  quota_reset_day?: number
  quota_mode?: NodeQuotaMode
  quota_calib_bytes?: number
  quota_action?: NodeQuotaAction
  renew_price?: string
  renew_at?: number
}

export interface NodeQuotaSummary extends NodeQuotaConfig {
  period_start: number
  period_end: number
  rx_bytes: number
  tx_bytes: number
  used_bytes: number
  remaining_bytes: number
  percent: number
  exceeded: boolean
  exceeded_reason?: string
  will_exceed_before_reset: boolean
  estimated_exhausted_at: number
}

export interface NodeQuotaDailyItem {
  day: number
  rx_bytes: number
  tx_bytes: number
  used_bytes: number
}

export interface NodeQuotaForecast {
  avg_daily_bytes: number
  window_days: number
  projected_bytes: number
  will_exceed_before_reset: boolean
  estimated_exhausted_at: number
}

export interface NodeQuotaPeriod {
  id: number
  node_id: number
  period_start: number
  period_end: number
  used_bytes: number
  rx_bytes: number
  tx_bytes: number
  calib_bytes: number
  quota_bytes: number
  quota_mode: string
  created_at: number
}

export interface NodeQuotaReport {
  node_id: number
  config: NodeQuotaConfig
  current: NodeQuotaSummary
  daily: NodeQuotaDailyItem[]
  forecast: NodeQuotaForecast
  periods: NodeQuotaPeriod[]
}

export interface NodeItem {
  id: number
  name: string
  address: string
  relay_address?: string
  country_code?: string
  effective_country_code?: string
  reported_ipv4?: string
  reported_ipv6?: string
  reported_ip_at?: number
  agent_remote_ip?: string
  token?: string
  enabled: boolean
  online: boolean
  agent_version: string
  upgrade_available?: boolean
  upgrade_state?: UpgradeState | ''
  sysinfo: SysInfo
  last_seen_at: number
  revision: number
  applied_rev: number
  sort: number
  route_set_id?: number | null
  capabilities?: string[]
  warp_statuses?: NodeWarpStatus[]
  install_command?: string
  install_command_insecure?: string
  uninstall_command?: string
  master_url_configured?: boolean
  quota_bytes?: number
  quota_reset_day?: number
  quota_mode?: NodeQuotaMode | string
  quota_calib_bytes?: number
  quota_action?: NodeQuotaAction | string
  quota_exceeded?: boolean
  quota_exceeded_reason?: string
  renew_price?: string
  renew_at?: number
  quota?: NodeQuotaSummary
  forward_count?: number
  relays_hosted?: Forward[]
  relays_inbound?: Forward[]
  created_at: number
  updated_at: number
  status: Heartbeat | null
}

export interface CreateNodeResponse {
  node: NodeItem
  token: string
  install_command: string
  install_command_insecure?: string
  uninstall_command?: string
  master_url_configured?: boolean
}

export interface ResetTokenResponse {
  token: string
  install_command: string
  install_command_insecure?: string
  uninstall_command?: string
  master_url_configured?: boolean
}

export interface NodeStatusResponse {
  online: boolean
  heartbeat: Heartbeat | null
  config_result: ConfigResult | null
}

export type DiagStatus = 'ok' | 'warn' | 'fail' | 'skip'

export interface DiagItem {
  id: string
  category: string
  name: string
  status: DiagStatus | string
  detail: string
  hint?: string
  duration_ms: number
}

export interface NodeDiagSummary {
  ok: number
  warn: number
  fail: number
  skip: number
}

export interface NodeDiagResult {
  node_id: number
  checked_at: number
  duration_ms: number
  summary: NodeDiagSummary
  items: DiagItem[]
}

export interface NodeDiagCacheResponse {
  cached: boolean
  result: NodeDiagResult | null
}

export const nodeKeys = {
  all: ['nodes'] as const,
  detail: (id: number) => ['nodes', id] as const,
  status: (id: number) => ['nodes', id, 'status'] as const,
  metrics: (id: number, minutes: number) => ['nodes', id, 'metrics', minutes] as const,
  quota: (id: number) => ['nodes', id, 'quota'] as const,
  upgrade: (id: number) => ['nodes', id, 'upgrade'] as const,
  diag: (id: number) => ['nodes', id, 'diag'] as const,
  releases: ['agent-releases'] as const,
}

export const nodesApi = {
  listNodes() {
    return request<{ nodes: NodeItem[] }>('api/nodes')
  },
  getNode(id: number) {
    return request<NodeItem>(`api/nodes/${id}`)
  },
  createNode(name: string, address: string, extra?: { country_code?: string } & NodeQuotaPatch) {
    return request<CreateNodeResponse>('api/nodes', {
      method: 'POST',
      body: { name, address, ...extra },
    })
  },
  updateNode(
    id: number,
    data: {
      name?: string
      address?: string
      relay_address?: string
      country_code?: string
      enabled?: boolean
      sort?: number
      route_set_id?: number
    } & NodeQuotaPatch,
  ) {
    return request<NodeItem>(`api/nodes/${id}`, {
      method: 'PUT',
      body: data,
    })
  },
  getNodeQuota(id: number) {
    return request<NodeQuotaReport>(`api/nodes/${id}/quota`)
  },
  resetNodeQuota(id: number) {
    return request<NodeQuotaReport>(`api/nodes/${id}/quota/reset`, {
      method: 'POST',
      body: {},
    })
  },
  deleteNode(id: number) {
    return request<{ ok: boolean }>(`api/nodes/${id}`, {
      method: 'DELETE',
      body: {},
    })
  },
  resetNodeToken(id: number) {
    return request<ResetTokenResponse>(`api/nodes/${id}/token`, {
      method: 'POST',
      body: {},
    })
  },
  getNodeStatus(id: number) {
    return request<NodeStatusResponse>(`api/nodes/${id}/status`)
  },
  getNodeMetrics(id: number, minutes = 60, signal?: AbortSignal): Promise<NodeMetricsResponse> {
    return requestJSON(`api/nodes/${id}/metrics?minutes=${minutes}`, nodeMetricsResponseSchema, {
      signal,
    })
  },
  resyncNode(id: number): Promise<ResyncNodeResponse> {
    return requestJSON(`api/nodes/${id}/resync`, resyncNodeResponseSchema, {
      method: 'POST',
      body: {},
    })
  },
  listAgentReleases() {
    return request<AgentReleasesResponse>('api/agent-releases')
  },
  checkAgentReleases() {
    return request<AgentReleaseCheckResponse>('api/agent-releases/check', {
      method: 'POST',
      body: {},
    })
  },
  getNodeUpgrade(id: number) {
    return request<NodeUpgradeResponse>(`api/nodes/${id}/upgrade`)
  },
  triggerNodeUpgrade(id: number, version: string) {
    return request<AgentUpgrade>(`api/nodes/${id}/upgrade`, {
      method: 'POST',
      body: { version },
    })
  },
  batchUpgradeNodes(nodeIDs: number[], version?: string) {
    return request<BatchUpgradeResponse>('api/nodes/upgrade-batch', {
      method: 'POST',
      body: { node_ids: nodeIDs, version: version ?? '' },
    })
  },
  getNodeDiag(id: number) {
    return request<NodeDiagCacheResponse>(`api/nodes/${id}/diag`)
  },
  runNodeDiag(id: number, checks?: string[]) {
    return request<NodeDiagResult>(`api/nodes/${id}/diag`, {
      method: 'POST',
      body: checks && checks.length > 0 ? { checks } : {},
    })
  },
}

export function useNodes() {
  return useQuery({
    queryKey: nodeKeys.all,
    queryFn: async () => (await nodesApi.listNodes()).nodes ?? [],
    refetchInterval: (query) => {
      const list = query.state.data
      if (Array.isArray(list) && list.some((n) => isUpgradeInProgress(n.upgrade_state))) {
        return 3_000
      }
      return 10_000
    },
  })
}

export function useAgentReleases() {
  return useQuery({
    queryKey: nodeKeys.releases,
    queryFn: () => nodesApi.listAgentReleases(),
    staleTime: 30_000,
  })
}

export function useCheckAgentReleases() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.checkAgentReleases(),
    onSuccess: (res) => {
      qc.setQueryData<AgentReleasesResponse>(nodeKeys.releases, {
        releases: res.releases ?? [],
        latest: res.latest ?? '',
      })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNodeUpgrade(id: number) {
  return useQuery({
    queryKey: nodeKeys.upgrade(id),
    queryFn: () => nodesApi.getNodeUpgrade(id),
    enabled: Number.isInteger(id) && id > 0,
    refetchInterval: (query) => {
      const st = query.state.data?.upgrade?.state
      return isUpgradeInProgress(st) ? 2_000 : 60_000
    },
  })
}

export function useTriggerNodeUpgrade(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (version: string) => nodesApi.triggerNodeUpgrade(id, version),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.upgrade(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useBatchUpgradeNodes() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ nodeIDs, version }: { nodeIDs: number[]; version?: string }) =>
      nodesApi.batchUpgradeNodes(nodeIDs, version),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNode(id: number) {
  return useQuery({
    queryKey: nodeKeys.detail(id),
    queryFn: () => nodesApi.getNode(id),
    refetchInterval: 5_000,
  })
}

export function useNodeStatus(id: number) {
  return useQuery({
    queryKey: nodeKeys.status(id),
    queryFn: () => nodesApi.getNodeStatus(id),
    refetchInterval: 5_000,
  })
}

export function useNodeMetrics(
  id: number,
  minutes = 60,
  options?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: nodeKeys.metrics(id, minutes),
    queryFn: ({ signal }) => nodesApi.getNodeMetrics(id, minutes, signal),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    refetchInterval: options?.refetchInterval ?? 15_000,
  })
}

export function useResyncNode(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.resyncNode(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.status(id) })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useCreateNode() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({
      name,
      address,
      ...extra
    }: { name: string; address: string; country_code?: string } & NodeQuotaPatch) =>
      nodesApi.createNode(name, address, extra),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateNode(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (
      data: {
        name?: string
        address?: string
        relay_address?: string
        country_code?: string
        enabled?: boolean
        sort?: number
        route_set_id?: number
      } & NodeQuotaPatch,
    ) => nodesApi.updateNode(id, data),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.quota(id) })
      void qc.invalidateQueries({ queryKey: ['inbounds'] })
      void qc.invalidateQueries({ queryKey: ['forwards'] })
      void qc.invalidateQueries({ queryKey: ['route-sets'] })
      void qc.invalidateQueries({ queryKey: ['outbounds'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNodeQuota(id: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: nodeKeys.quota(id),
    queryFn: () => nodesApi.getNodeQuota(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    refetchInterval: 30_000,
  })
}

export function useResetNodeQuota(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.resetNodeQuota(id),
    onSuccess: (rep) => {
      qc.setQueryData(nodeKeys.quota(id), rep)
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteNode() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => nodesApi.deleteNode(id),
    onSuccess: (_res, id) => {
      qc.removeQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['inbounds'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useResetNodeToken(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.resetNodeToken(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNodeDiag(id: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: nodeKeys.diag(id),
    queryFn: () => nodesApi.getNodeDiag(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    staleTime: 10_000,
  })
}

export function useRunNodeDiag(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (checks?: string[]) => nodesApi.runNodeDiag(id, checks),
    onSuccess: (res) => {
      qc.setQueryData<NodeDiagCacheResponse>(nodeKeys.diag(id), {
        cached: true,
        result: res,
      })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
