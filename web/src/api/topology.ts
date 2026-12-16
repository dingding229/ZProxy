import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './http'

// =============================================================================
// TOPOLOGY 主控接口类型（逐字段严格对齐 internal/master/server/topology_types.go）
// =============================================================================

export type TopologyServerRole = 'entry' | 'relay' | 'landing' | 'standalone'
export type TopologyLinkKind = 'relay' | 'forward' | 'chain_outbound' | 'ext_entry'
export type TopologyLinkNetwork = 'tcp' | 'udp' | 'tcp_udp'
export type TopologyLinkStatus = 'ok' | 'degraded' | 'down' | 'unknown' | 'disabled'
export type TopologyMetricSource = 'health' | 'probe' | 'manual' | null

export interface TopologyPartialNode {
  node_id: number
  name: string
  reason: string
}

export interface TopologyServerAlert {
  code: string
  text: string
}

export interface TopologyServer {
  id: number
  name: string
  country_code: string
  address: string
  online: boolean
  last_seen: number // Unix seconds; 0 = never online
  agent_version: string
  cpu_percent: number | null
  mem_percent: number | null
  up_bps: number | null
  down_bps: number | null
  connections: number | null
  role: TopologyServerRole
  depth: number
  alerts: TopologyServerAlert[]
  can_probe: boolean
}

export interface TopologyLinkFrom {
  server_id: number | null
  ext_entry_id: number | null
  port: number | null
  outbound_name: string | null
}

export interface TopologyLinkTo {
  server_id: number | null
  host: string
  port: number | null
  inbound_id: number | null
  forward_id: number | null
}

export interface TopologyLinkTarget {
  addr: string
  ok: boolean | null
  error: string | null
  latency_ms: number | null
  checked_at: number | null // Unix seconds
}

export interface TopologyLink {
  id: string // "fwd:12" | "out:5" | "out:5:3" | "ext:3"
  kind: TopologyLinkKind
  name: string
  enabled: boolean
  from: TopologyLinkFrom
  to: TopologyLinkTo
  network: TopologyLinkNetwork
  balance: string | null // "round_robin" | "weighted" | null
  listen_ip: string | null
  egress_ip: string | null
  status: TopologyLinkStatus
  reason: string | null
  reason_text: string | null
  latency_ms: number | null
  loss_percent: number | null
  jitter_ms: number | null
  metric_source: TopologyMetricSource
  up_bps: number | null
  down_bps: number | null
  connections: number | null
  checked_at: number | null // Unix seconds
  targets: TopologyLinkTarget[]
  sub_node_ids: number[]
  user_count: number
}

export interface TopologyPathHop {
  server_id: number | null
  ext_entry_id: number | null
  link_id: string | null
  port: number | null
}

export interface TopologyPath {
  sub_node_id: number
  name: string
  kind: string
  hops: TopologyPathHop[]
}

export interface TopologyExtEntry {
  id: number
  name: string
  host: string
  port: number
  target_server_id: number
  target_link_id: string | null
  target_port: number
}

export interface TopologySummary {
  servers_online: number
  servers_total: number
  links_ok: number
  links_degraded: number
  links_down: number
  links_unknown: number
  affected_sub_nodes: number
  landing_bps: number | null
  connections: number
}

export interface TopologyResponse {
  collected_at: number // Unix seconds
  stale: boolean
  partial_nodes: TopologyPartialNode[]
  servers: TopologyServer[]
  links: TopologyLink[]
  paths: TopologyPath[]
  ext_entries: TopologyExtEntry[]
  summary: TopologySummary
}

// --- GET /api/topology/sources ---

export type TopologySourceVia = 'direct' | 'relay' | 'ext_entry' | 'mixed'
export type TopologySourceKind = 'live' | 'recent' | 'unknown_relay' | 'hidden_ext'

export interface TopologySourceEntry {
  ip: string | null
  country_code: string
  region: string
  isp: string
  connections: number | null
  bps: number | null
  first_start: number | null // Unix seconds
  last_seen_at: number | null // Unix seconds
  kind: TopologySourceKind
  sub_node_ids: number[]
}

export interface TopologySourceRoute {
  first_server_id: number
  landing_server_id: number
  link_ids: string[]
  ambiguous: boolean
  connections: number
  bps: number | null
}

export interface TopologySourceUser {
  user_id: number
  username: string
  connections: number
  bps: number | null
  via: TopologySourceVia
  sources: TopologySourceEntry[]
  routes: TopologySourceRoute[]
}

export interface TopologySourcesResponse {
  collected_at: number // Unix seconds
  partial_nodes: TopologyPartialNode[]
  total_connections: number
  total_bps: number | null
  users: TopologySourceUser[]
}

// --- GET /api/topology/destinations ---

export interface TopologyDestinationItem {
  host: string
  connections: number
  bps: number | null
  landing_server_ids: number[]
}

export interface TopologyDestinationsResponse {
  collected_at: number // Unix seconds
  partial_nodes: TopologyPartialNode[]
  items: TopologyDestinationItem[]
  other: {
    connections: number
    bps: number | null
  }
}

// --- GET /api/topology/links/{id} ---

export interface TopologyProbeResultRow {
  node_id: number
  target_id: number
  ts: number // Unix seconds
  sent: number
  lost: number
  loss_pct: number
  min_ms: number
  avg_ms: number
  max_ms: number
  jitter_ms: number
  error?: string
}

export interface TopologyLinkConn {
  id: string
  node_id: number
  inbound_tag: string
  user_id: number
  username: string
  network: string
  source: string
  dest: string
  up: number
  down: number
  up_bps: number | null
  down_bps: number | null
  start: number // Unix seconds
}

export interface TopologyLinkSubNode {
  id: number
  name: string
  kind: string
  visible: boolean
}

export interface TopologyLinkUser {
  user_id: number
  username: string
}

export interface TopologyLinkProbeSeries {
  '1h': TopologyProbeResultRow[]
  '24h': TopologyProbeResultRow[]
}

export interface TopologyLinkDetailResponse {
  collected_at: number // Unix seconds
  partial_nodes: TopologyPartialNode[]
  link: TopologyLink
  sibling_links: TopologyLink[] // 不含当前链路自己
  probe_series: TopologyLinkProbeSeries
  connections: TopologyLinkConn[]
  sub_nodes: TopologyLinkSubNode[]
  users: TopologyLinkUser[]
}

// --- POST /api/topology/links/{id}/probe ---

export interface TopologyProbeTargetResult {
  addr: string
  success: number
  failed: number
  ok: boolean
  min_ms: number | null
  avg_ms: number | null
  max_ms: number | null
  error: string | null
  checked_at: number // Unix seconds
}

export interface TopologyProbeResponse {
  link_id: string
  checked_at: number // Unix seconds
  status: TopologyLinkStatus
  reason: string | null
  reason_text: string | null
  latency_ms: number | null
  loss_percent: number | null
  jitter_ms: number | null
  targets: TopologyProbeTargetResult[]
}

// =============================================================================
// Query Keys & Hooks
// =============================================================================

export const topologyKeys = {
  all: ['topology'] as const,
  overview: () => ['topology', 'overview'] as const,
  sources: () => ['topology', 'sources'] as const,
  destinations: () => ['topology', 'destinations'] as const,
  linkDetail: (id: string) => ['topology', 'link-detail', id] as const,
}

export function useTopology(refetchIntervalMs: number | false) {
  return useQuery({
    queryKey: topologyKeys.overview(),
    queryFn: ({ signal }) => request<TopologyResponse>('/api/topology', { signal }),
    placeholderData: keepPreviousData,
    refetchInterval: refetchIntervalMs,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    retry: 1,
  })
}

export function useTopologySources(enabled: boolean, refetchIntervalMs: number | false) {
  return useQuery({
    queryKey: topologyKeys.sources(),
    queryFn: ({ signal }) => request<TopologySourcesResponse>('/api/topology/sources', { signal }),
    enabled,
    placeholderData: keepPreviousData,
    refetchInterval: enabled ? refetchIntervalMs : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    retry: 1,
  })
}

export function useTopologyDestinations(enabled: boolean, refetchIntervalMs: number | false) {
  return useQuery({
    queryKey: topologyKeys.destinations(),
    queryFn: ({ signal }) =>
      request<TopologyDestinationsResponse>('/api/topology/destinations', { signal }),
    enabled,
    placeholderData: keepPreviousData,
    refetchInterval: enabled ? refetchIntervalMs : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    retry: 1,
  })
}

export function useTopologyLinkDetail(linkId: string | null, refetchIntervalMs: number | false) {
  return useQuery({
    queryKey: topologyKeys.linkDetail(linkId ?? ''),
    queryFn: ({ signal }) =>
      request<TopologyLinkDetailResponse>(`/api/topology/links/${encodeURIComponent(linkId!)}`, {
        signal,
      }),
    enabled: Boolean(linkId),
    placeholderData: keepPreviousData,
    refetchInterval: linkId ? refetchIntervalMs : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    retry: 1,
  })
}

export function useProbeTopologyLink() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (linkId: string) =>
      request<TopologyProbeResponse>(
        `/api/topology/links/${encodeURIComponent(linkId)}/probe`,
        { method: 'POST', timeoutMs: 25_000 },
      ),
    onSuccess: (res) => {
      qc.setQueryData<TopologyResponse>(topologyKeys.overview(), (prev) => {
        if (!prev) return prev
        return {
          ...prev,
          links: prev.links.map((l) =>
            l.id === res.link_id
              ? {
                  ...l,
                  status: res.status,
                  reason: res.reason,
                  reason_text: res.reason_text,
                  latency_ms: res.latency_ms,
                  loss_percent: res.loss_percent,
                  jitter_ms: res.jitter_ms,
                  metric_source: 'manual',
                  checked_at: res.checked_at,
                  targets: res.targets.map((t) => ({
                    addr: t.addr,
                    ok: t.ok,
                    error: t.error,
                    latency_ms: t.avg_ms,
                    checked_at: t.checked_at,
                  })),
                }
              : l,
          ),
        }
      })
      void qc.invalidateQueries({ queryKey: topologyKeys.linkDetail(res.link_id) })
    },
  })
}
