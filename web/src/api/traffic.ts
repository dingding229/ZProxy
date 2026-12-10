import { useQuery } from '@tanstack/react-query'
import { request } from './http'

export interface TrafficQueryParams {
  range?: string
  from?: number
  to?: number
  node_id?: number
  user_id?: number
  inbound_id?: number
  ip?: string
  limit?: number
  offset?: number
}

function buildQS(params: TrafficQueryParams): string {
  const sp = new URLSearchParams()
  if (params.from && params.to) {
    sp.set('from', String(params.from))
    sp.set('to', String(params.to))
  } else if (params.range) {
    sp.set('range', params.range)
  }
  if (params.node_id && params.node_id > 0) sp.set('node_id', String(params.node_id))
  if (params.user_id && params.user_id > 0) sp.set('user_id', String(params.user_id))
  if (params.inbound_id && params.inbound_id > 0) sp.set('inbound_id', String(params.inbound_id))
  if (params.ip && params.ip.trim()) sp.set('ip', params.ip.trim())
  if (params.limit && params.limit > 0) sp.set('limit', String(params.limit))
  if (params.offset && params.offset > 0) sp.set('offset', String(params.offset))
  const s = sp.toString()
  return s ? `?${s}` : ''
}

// ---------- 1. /api/traffic/servers ----------

export interface ServerTrafficSummary {
  nic_rx: number
  nic_tx: number
  nic_total: number
  proxy_up: number
  proxy_down: number
  proxy_total: number
  forward_up: number
  forward_down: number
  forward_total: number
  outbound_up: number
  outbound_down: number
  outbound_total: number
  other: number
}

export interface ServerTrafficItem extends ServerTrafficSummary {
  node_id: number
  node_name: string
  outbounds?: Array<{
    outbound_tag: string
    up: number
    down: number
    total: number
  }>
}

export interface ServerTrafficDaily extends ServerTrafficSummary {
  day: number
}

export interface TrafficServersResponse {
  from: number
  to: number
  summary: ServerTrafficSummary
  servers: ServerTrafficItem[]
  daily: ServerTrafficDaily[]
}

// ---------- 2. /api/traffic/users ----------

export interface UserInboundBreakdown {
  inbound_id: number
  inbound_tag: string
  node_id: number
  node_name: string
  protocol: string
  up: number
  down: number
  total: number
}

export interface UserTrafficDetailItem {
  user_id: number
  user_name: string
  up: number
  down: number
  total: number
  inbounds?: UserInboundBreakdown[]
}

export interface DailyUpDown {
  day: number
  up: number
  down: number
  total: number
}

export interface TrafficUsersResponse {
  from: number
  to: number
  users: UserTrafficDetailItem[]
  daily: DailyUpDown[]
}

// ---------- 3. /api/traffic/inbounds ----------

export interface InboundTopUser {
  user_id: number
  user_name: string
  up: number
  down: number
  total: number
}

export interface InboundTrafficDetailItem {
  inbound_id: number
  inbound_tag: string
  node_id: number
  node_name: string
  protocol: string
  port: number
  up: number
  down: number
  total: number
  top_users?: InboundTopUser[]
}

export interface TrafficInboundsResponse {
  from: number
  to: number
  inbounds: InboundTrafficDetailItem[]
  daily: DailyUpDown[]
}

// ---------- 4. /api/traffic/ips ----------

export interface TrafficIPGeo {
  country?: string
  region?: string
  city?: string
  isp?: string
  asn?: number
  as_org?: string
  private?: boolean
}

export interface TrafficIPItem {
  user_id: number
  user_name: string
  day: number
  ip: string
  first_seen: number
  last_seen: number
  max_conns: number
  geo?: TrafficIPGeo
}

export interface TrafficIPsResponse {
  from: number
  to: number
  total: number
  limit: number
  offset: number
  items: TrafficIPItem[]
}

// ---------- 5. /api/traffic/peaks ----------

export interface UserInboundPeakItem {
  user_id: number
  user_name: string
  inbound_id: number
  inbound_tag: string
  node_id: number
  node_name: string
  peak_up: number
  peak_down: number
  peak_up_at: number
  peak_down_at: number
}

export interface NodePeakItem {
  node_id: number
  node_name: string
  peak_rx: number
  peak_tx: number
  peak_rx_at: number
  peak_tx_at: number
}

export interface TrafficPeaksResponse {
  from: number
  to: number
  user_inbounds: UserInboundPeakItem[]
  nodes: NodePeakItem[]
}

// ---------- 6. /api/traffic/forwards ----------

export interface ForwardTrafficItem {
  forward_id: number
  name: string
  node_id: number
  node_name: string
  listen: string
  port: number
  network: string
  up: number
  down: number
  total: number
}

export interface TrafficForwardsResponse {
  from: number
  to: number
  forwards: ForwardTrafficItem[]
  daily: DailyUpDown[]
}

// ---------- 7. /api/traffic/unattributed ----------

export interface UnattributedDailyItem {
  day: number
  nic_total: number
  attributed: number
  other: number
}

export interface UnattributedNodeItem {
  node_id: number
  node_name: string
  nic_total: number
  attributed: number
  other: number
  daily?: UnattributedDailyItem[]
}

export interface TrafficUnattributedResponse {
  from: number
  to: number
  nodes: UnattributedNodeItem[]
  daily: UnattributedDailyItem[]
}

// ---------- Hooks ----------

export const trafficKeys = {
  servers: (p: TrafficQueryParams) => ['traffic', 'servers', p] as const,
  users: (p: TrafficQueryParams) => ['traffic', 'users', p] as const,
  inbounds: (p: TrafficQueryParams) => ['traffic', 'inbounds', p] as const,
  ips: (p: TrafficQueryParams) => ['traffic', 'ips', p] as const,
  peaks: (p: TrafficQueryParams) => ['traffic', 'peaks', p] as const,
  forwards: (p: TrafficQueryParams) => ['traffic', 'forwards', p] as const,
  unattributed: (p: TrafficQueryParams) => ['traffic', 'unattributed', p] as const,
}

export function useTrafficServers(params: TrafficQueryParams, enabled = true) {
  return useQuery({
    queryKey: trafficKeys.servers(params),
    queryFn: async ({ signal }) => {
      const res = await request<TrafficServersResponse>(`api/traffic/servers${buildQS(params)}`, {
        signal,
      })
      return {
        ...res,
        servers: res.servers ?? [],
        daily: res.daily ?? [],
      }
    },
    enabled,
  })
}

export function useTrafficUsers(params: TrafficQueryParams, enabled = true) {
  return useQuery({
    queryKey: trafficKeys.users(params),
    queryFn: async ({ signal }) => {
      const res = await request<TrafficUsersResponse>(`api/traffic/users${buildQS(params)}`, {
        signal,
      })
      return {
        ...res,
        users: res.users ?? [],
        daily: res.daily ?? [],
      }
    },
    enabled,
  })
}

export function useTrafficInbounds(params: TrafficQueryParams, enabled = true) {
  return useQuery({
    queryKey: trafficKeys.inbounds(params),
    queryFn: async ({ signal }) => {
      const res = await request<TrafficInboundsResponse>(`api/traffic/inbounds${buildQS(params)}`, {
        signal,
      })
      return {
        ...res,
        inbounds: res.inbounds ?? [],
        daily: res.daily ?? [],
      }
    },
    enabled,
  })
}

export function useTrafficIPs(params: TrafficQueryParams, enabled = true) {
  return useQuery({
    queryKey: trafficKeys.ips(params),
    queryFn: async ({ signal }) => {
      const res = await request<TrafficIPsResponse>(`api/traffic/ips${buildQS(params)}`, {
        signal,
      })
      return {
        ...res,
        items: res.items ?? [],
      }
    },
    enabled,
  })
}

export function useTrafficPeaks(params: TrafficQueryParams, enabled = true) {
  return useQuery({
    queryKey: trafficKeys.peaks(params),
    queryFn: async ({ signal }) => {
      const res = await request<TrafficPeaksResponse>(`api/traffic/peaks${buildQS(params)}`, {
        signal,
      })
      return {
        ...res,
        user_inbounds: res.user_inbounds ?? [],
        nodes: res.nodes ?? [],
      }
    },
    enabled,
  })
}

export function useTrafficForwards(params: TrafficQueryParams, enabled = true) {
  return useQuery({
    queryKey: trafficKeys.forwards(params),
    queryFn: async ({ signal }) => {
      const res = await request<TrafficForwardsResponse>(`api/traffic/forwards${buildQS(params)}`, {
        signal,
      })
      return {
        ...res,
        forwards: res.forwards ?? [],
        daily: res.daily ?? [],
      }
    },
    enabled,
  })
}

export function useTrafficUnattributed(params: TrafficQueryParams, enabled = true) {
  return useQuery({
    queryKey: trafficKeys.unattributed(params),
    queryFn: async ({ signal }) => {
      const res = await request<TrafficUnattributedResponse>(
        `api/traffic/unattributed${buildQS(params)}`,
        { signal },
      )
      return {
        ...res,
        nodes: res.nodes ?? [],
        daily: res.daily ?? [],
      }
    },
    enabled,
  })
}
