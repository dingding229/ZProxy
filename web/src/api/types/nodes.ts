import { z } from 'zod'
import { ApiError } from '../http'
import type { Forward } from './forwards'

// ==================== Node Metrics & Resync（internal/master/server/nodes.go & hub.go） ====================

export const nodeMetricPointSchema = z.object({
  t: z.number().int(),
  cpu_pct: z.number(),
  mem_used: z.number().int(),
  net_rx_bps: z.number().int(),
  net_tx_bps: z.number().int(),
  proxy_conns: z.number().int(),
})
export type NodeMetricPoint = z.infer<typeof nodeMetricPointSchema>

export const nodeMetricsResponseSchema = z.object({
  node_id: z.number().int(),
  minutes: z.number().int(),
  points: z.array(nodeMetricPointSchema).nullable().transform((v) => v ?? []),
})
export type NodeMetricsResponse = z.infer<typeof nodeMetricsResponseSchema>

export const batchNodeMetricsResponseSchema = z.object({
  minutes: z.number().int(),
  metrics: z
    .record(z.string(), nodeMetricsResponseSchema)
    .nullish()
    .transform((v) => v ?? {}),
})
export type BatchNodeMetricsResponse = z.infer<typeof batchNodeMetricsResponseSchema>

export const resyncNodeResponseSchema = z.object({
  ok: z.boolean(),
  revision: z.number().int(),
})
export type ResyncNodeResponse = z.infer<typeof resyncNodeResponseSchema>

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

export interface SnellSniffStatus {
  supported_tcp: boolean
  supported_udp: boolean
  active_tcp: boolean
  active_udp: boolean
  active_udp_v4?: boolean
  active_udp_v6?: boolean
  last_error?: string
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
  snell_sniff_status?: SnellSniffStatus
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
  | 'connected'
  | 'ready'
  | 'installed'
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
  return (
    state === 'pending' ||
    state === 'downloading' ||
    state === 'switching' ||
    state === 'connected' ||
    state === 'ready'
  )
}

export function isUpgradeNonTerminal(state?: string | null): boolean {
  return isUpgradeInProgress(state) || state === 'installed'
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
      return '服务器当前离线，无法执行升级'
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
      return `未找到指定的服务器或发布版本（${err.message}）`
    }
    if (err.status === 502 || err.code === 'agent_error') {
      return `向服务器下发升级指令失败：${err.message}`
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

export interface NodeLocalAddr {
  ip: string
  iface: string
  family: 'ipv4' | 'ipv6' | string
  scope: 'public' | 'private' | string
}

export interface NodeItem {
  id: number
  name: string
  address: string
  relay_address?: string
  egress_ips?: string
  country_code?: string
  effective_country_code?: string
  reported_ipv4?: string
  reported_ipv6?: string
  reported_ip_at?: number
  agent_remote_ip?: string
  local_addrs?: NodeLocalAddr[]
  local_addrs_stale?: boolean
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
  access_control_desired_mode?: 'strict' | 'remote_dns_compat'
  access_control_applied_mode?: 'strict' | 'remote_dns_compat' | 'unknown'
  access_control_applied_rev?: number
  access_control_effective_mode?: 'strict' | 'remote_dns_compat' | 'unknown'
  port_guard_state?: string
  snell_nft_missing?: boolean
  warp_statuses?: NodeWarpStatus[]
  install_command?: string
  install_command_insecure?: string
  uninstall_command?: string
  install_command_openwrt?: string
  install_command_openwrt_insecure?: string
  uninstall_command_openwrt?: string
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
  install_command_openwrt?: string
  install_command_openwrt_insecure?: string
  uninstall_command_openwrt?: string
  master_url_configured?: boolean
}

export interface ResetTokenResponse {
  token: string
  install_command: string
  install_command_insecure?: string
  uninstall_command?: string
  install_command_openwrt?: string
  install_command_openwrt_insecure?: string
  uninstall_command_openwrt?: string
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

export interface RelayAddressDetectReq {
  from_node_ids?: number[]
  extra_addresses?: string[]
}

export interface RelayDetectSourceInfo {
  node_id: number
  node_name: string
  status: 'ok' | 'offline' | 'unsupported' | 'timeout' | 'error' | string
  error?: string
}

export interface RelayDetectSourceResult {
  node_id: number
  node_name: string
  status: 'verified' | 'reachable' | 'unreachable' | 'mismatch' | 'offline' | 'unsupported' | string
  latency_ms?: number
  error?: string
}

export interface RelayDetectCandidate {
  address: string
  label: string
  source_kind: 'address' | 'relay_address' | 'reported_ipv4' | 'reported_ipv6' | 'local_addr' | 'extra' | string
  scope: 'public' | 'private' | string
  is_public_default?: boolean
  status: 'verified' | 'partial' | 'reachable' | 'mismatch' | 'unreachable' | string
  verified_via_business_port?: boolean
  min_latency_ms?: number
  max_latency_ms?: number
  verified_count: number
  total_sources: number
  unreachable_nodes?: string[]
  recommended?: boolean
  results: RelayDetectSourceResult[]
}

export interface RelayDetectRecommendation {
  address: string
  leave_empty: boolean
  reason: string
}

export interface RelayAddressDetectResponse {
  node_id: number
  node_name: string
  default_public_addr?: string
  source_mode: 'relays' | 'online_nodes' | 'custom' | string
  sources: RelayDetectSourceInfo[]
  candidates: RelayDetectCandidate[]
  recommended: RelayDetectRecommendation | null
}
