import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, apiURL, request } from './http'
import { nodeKeys } from './nodes'

// ---------- Outbounds ----------

export type OutboundType = 'direct' | 'socks5' | 'http' | 'node' | 'wireguard'

export interface OutboundSettings {
  // direct
  send_through?: string
  domain_strategy?: string
  // socks5 / http
  server?: string
  port?: number
  username?: string
  password?: string
  has_password?: boolean
  tls?: boolean
  // wireguard / warp
  mode?: string // 'warp_auto'
  secret_key?: string
  has_secret_key?: boolean
  pre_shared_key?: string
  has_pre_shared_key?: boolean
  peer_public_key?: string
  endpoint?: string
  address?: string[]
  reserved?: number[]
  mtu?: number
  keepalive_sec?: number
}

export interface OutboundItem {
  id: number
  tag: string
  name: string
  type: OutboundType
  node_id: number | null
  target_inbound_id?: number | null
  via_user_id?: number | null
  settings: OutboundSettings
  needs_reentry: boolean
  created_at: number
  updated_at: number
}

export interface OutboundNodeStatus {
  node_id: number
  node_name: string
  online: boolean
  bound: boolean
  available: boolean
  warp_status?: 'pending' | 'ready' | 'failed' | string
  warp_error?: string
  health_ok?: boolean | null
  latency_ms?: number
  health_error?: string
  checked_at?: number
}

export interface OutboundNodesResponse {
  outbound_id: number
  tag: string
  type: OutboundType
  node_id: number | null
  nodes: OutboundNodeStatus[]
}

export interface OutboundTestResult {
  tag: string
  ok: boolean
  status?: number
  latency_ms?: number
  exit_ip?: string
  exit_loc?: string
  error?: string
}

export interface OutboundRef {
  route_set_id: number
  route_set_name: string
  rule_id?: number
  remark?: string
}

export class OutboundInUseError extends ApiError {
  references: OutboundRef[]

  constructor(message: string, references: OutboundRef[]) {
    super(409, 'outbound_in_use', message)
    this.name = 'OutboundInUseError'
    this.references = references
  }
}

export class RouteSetInUseError extends ApiError {
  nodeIDs: number[]

  constructor(message: string, nodeIDs: number[]) {
    super(409, 'route_set_in_use', message)
    this.name = 'RouteSetInUseError'
    this.nodeIDs = nodeIDs
  }
}

// ---------- Route Sets ----------

export interface SniffingSpec {
  enabled: boolean
  override?: boolean
  timeout_ms?: number
}

export interface RuleConditions {
  inbound_tags?: string[]
  user_ids?: number[]
  network?: string
  ports?: string
  protocols?: string[]
  domain_full?: string[]
  domain_suffix?: string[]
  domain_keyword?: string[]
  domain_regexp?: string[]
  geosite?: string[]
  ip_cidr?: string[]
  geoip?: string[]
}

export interface RouteRuleItem {
  id: number
  position: number
  enabled: boolean
  outbound: string
  conditions: RuleConditions
  remark: string
  hit_count: number
  last_hit_at: number
}

export interface RouteSetWarning {
  node_id: number
  rule_id: number
  reason: string
}

export interface RouteSetItem {
  id: number
  name: string
  default_outbound: string
  domain_strategy: string
  sniffing: SniffingSpec
  rules: RouteRuleItem[]
  warnings?: RouteSetWarning[]
  created_at: number
  updated_at: number
}

export interface RouteRuleDraft {
  id?: number
  enabled: boolean
  outbound: string
  conditions: RuleConditions
  remark: string
}

export type RouteTemplateName = 'block_private' | 'block_bt' | 'block_cn' | 'streaming_warp'

// ---------- GeoData ----------

export interface GeoDataRecord {
  kind: 'geosite' | 'geoip' | string
  sha256: string
  size: number
  source_url: string
  fetched_at: number
}

export interface GeoDataSettings {
  geosite_source: string
  geoip_source: string
  auto_update: boolean
  warp_api_version: string
}

export interface GeoDataResponse {
  files: GeoDataRecord[]
  settings: GeoDataSettings
}

// ---------- Error Formatter ----------

export function formatRoutingError(err: unknown): string {
  if (err instanceof OutboundInUseError) {
    return `该出站正被 ${err.references.length} 处路由规则引用，无法删除`
  }
  if (err instanceof RouteSetInUseError) {
    return `该路由方案正被 ${err.nodeIDs.length} 个节点使用，请先解绑后再删除`
  }
  if (err instanceof ApiError) {
    switch (err.code) {
      case 'outbound_in_use':
        return '该出站正被路由规则引用，无法删除'
      case 'route_set_in_use':
        return '该路由方案正被节点使用，请先在节点详情解绑'
      case 'agent_upgrade_required':
        return '该节点 Agent 版本过旧，不支持出站与分流（routing.v1），请先升级 Agent'
      case 'outbound_loop':
        return `检测到出站链路成环：${err.message}`
      case 'node_offline':
        return '目标节点当前离线，无法执行操作'
      case 'warp_register_failed':
        return `WARP 自动注册失败：${err.message}`
      case 'geodata_update_failed':
        return `GeoData 更新失败：${err.message}`
      case 'timeout':
        return '出站测试超时，请检查出站配置或目标网络'
      case 'conflict':
        return `名称冲突：${err.message}`
      default:
        return err.message || `请求失败（HTTP ${err.status}）`
    }
  }
  return err instanceof Error ? err.message : '操作失败，请稍后重试'
}

export function isAutoWarpOutbound(o: Pick<OutboundItem, 'type' | 'node_id' | 'settings'>): boolean {
  return o.type === 'wireguard' && o.node_id == null
}

// ---------- Query Keys ----------

export const routingKeys = {
  outbounds: ['outbounds'] as const,
  outboundNodes: (id: number) => ['outbounds', id, 'nodes'] as const,
  routeSets: ['route-sets'] as const,
  routeSet: (id: number) => ['route-sets', id] as const,
  geodata: ['geodata'] as const,
  geoCategories: (kind: 'geosite' | 'geoip') => ['geodata', 'categories', kind] as const,
}

// ---------- Raw API Calls ----------

async function deleteWithConflict(path: string): Promise<void> {
  const res = await fetch(apiURL(path), {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
    credentials: 'include',
  })
  const text = await res.text()
  let parsed: Record<string, unknown> | null = null
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>
    } catch {
      parsed = null
    }
  }
  if (!res.ok) {
    const errObj = parsed?.error as { code?: string; message?: string } | undefined
    const code = errObj?.code ?? 'http_error'
    const msg = errObj?.message ?? (res.statusText || `HTTP ${res.status}`)
    if (res.status === 409 && code === 'outbound_in_use') {
      const refs = (parsed?.references ?? parsed?.refs ?? []) as OutboundRef[]
      throw new OutboundInUseError(msg, Array.isArray(refs) ? refs : [])
    }
    if (res.status === 409 && code === 'route_set_in_use') {
      const ids = (parsed?.node_ids ?? []) as number[]
      throw new RouteSetInUseError(msg, Array.isArray(ids) ? ids : [])
    }
    throw new ApiError(res.status, code, msg)
  }
}

export interface CreateOutboundInput {
  name: string
  type: OutboundType
  node_id: number | null
  target_inbound_id?: number | null
  via_user_id?: number | null
  settings: OutboundSettings
}

export interface UpdateOutboundInput {
  name?: string
  node_id?: number // 0 表示解绑为全局
  target_inbound_id?: number
  via_user_id?: number
  settings?: OutboundSettings
}

export interface WarpRegisterInput {
  name: string
  node_id?: number | null
  mtu?: number
  domain_strategy?: string
}

export interface WarpImportInput {
  node_id: number
  name: string
  secret_key: string
  peer_public_key: string
  pre_shared_key?: string
  endpoint: string
  address: string[]
  reserved?: number[]
  mtu?: number
  keepalive_sec?: number
  domain_strategy?: string
}

export interface CreateRouteSetInput {
  name: string
  default_outbound: string
  domain_strategy: string
  sniffing: SniffingSpec
  rules: RouteRuleDraft[]
}

export interface UpdateRouteSetInput {
  name?: string
  default_outbound?: string
  domain_strategy?: string
  sniffing?: SniffingSpec
  rules?: RouteRuleDraft[]
}

export const routingApi = {
  listOutbounds() {
    return request<{ outbounds: OutboundItem[] }>('api/outbounds')
  },
  createOutbound(body: CreateOutboundInput) {
    return request<OutboundItem>('api/outbounds', { method: 'POST', body })
  },
  updateOutbound(id: number, body: UpdateOutboundInput) {
    return request<OutboundItem>(`api/outbounds/${id}`, { method: 'PUT', body })
  },
  deleteOutbound(id: number) {
    return deleteWithConflict(`api/outbounds/${id}`)
  },
  listOutboundNodes(id: number) {
    return request<OutboundNodesResponse>(`api/outbounds/${id}/nodes`)
  },
  testOutbound(id: number, body: { node_id: number; url?: string; timeout_sec?: number }) {
    return request<OutboundTestResult>(`api/outbounds/${id}/test`, { method: 'POST', body })
  },
  warpRegister(body: WarpRegisterInput) {
    return request<OutboundItem>('api/outbounds/warp/register', { method: 'POST', body })
  },
  warpImport(body: WarpImportInput) {
    return request<OutboundItem>('api/outbounds/warp/import', { method: 'POST', body })
  },

  listRouteSets() {
    return request<{ route_sets: RouteSetItem[] }>('api/route-sets')
  },
  getRouteSet(id: number) {
    return request<RouteSetItem>(`api/route-sets/${id}`)
  },
  createRouteSet(body: CreateRouteSetInput) {
    return request<RouteSetItem>('api/route-sets', { method: 'POST', body })
  },
  updateRouteSet(id: number, body: UpdateRouteSetInput) {
    return request<RouteSetItem>(`api/route-sets/${id}`, { method: 'PUT', body })
  },
  deleteRouteSet(id: number) {
    return deleteWithConflict(`api/route-sets/${id}`)
  },
  applyRouteTemplate(id: number, name: RouteTemplateName, body?: { outbound_id?: number }) {
    return request<RouteSetItem>(`api/route-sets/${id}/templates/${name}`, {
      method: 'POST',
      body: body ?? {},
    })
  },

  getGeoData() {
    return request<GeoDataResponse>('api/geodata')
  },
  updateGeoDataSettings(body: Partial<GeoDataSettings>) {
    return request<GeoDataResponse>('api/geodata/settings', { method: 'PUT', body })
  },
  triggerGeoDataUpdate(kind?: 'geosite' | 'geoip' | '') {
    return request<{ updated: GeoDataRecord[] }>('api/geodata/update', {
      method: 'POST',
      body: kind ? { kind } : {},
    })
  },
  listGeoDataCategories(kind: 'geosite' | 'geoip') {
    return request<{ kind: string; categories: string[] }>(`api/geodata/categories?kind=${kind}`)
  },
}

// ---------- React Query Hooks ----------

export function useOutbounds() {
  return useQuery({
    queryKey: routingKeys.outbounds,
    queryFn: async () => (await routingApi.listOutbounds()).outbounds ?? [],
    refetchInterval: 15_000,
  })
}

export function useOutboundNodes(id: number | null, enabled = true) {
  return useQuery({
    queryKey: routingKeys.outboundNodes(id ?? 0),
    queryFn: () => routingApi.listOutboundNodes(id!),
    enabled: enabled && Boolean(id && id > 0),
    refetchInterval: 10_000,
  })
}

export function useCreateOutbound() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: CreateOutboundInput) => routingApi.createOutbound(body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: routingKeys.outbounds })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateOutbound() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, body }: { id: number; body: UpdateOutboundInput }) =>
      routingApi.updateOutbound(id, body),
    onSuccess: (_res, { id }) => {
      void qc.invalidateQueries({ queryKey: routingKeys.outbounds })
      void qc.invalidateQueries({ queryKey: routingKeys.outboundNodes(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteOutbound() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => routingApi.deleteOutbound(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: routingKeys.outbounds })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useTestOutbound() {
  return useMutation({
    mutationFn: ({
      id,
      node_id,
      url,
      timeout_sec,
    }: {
      id: number
      node_id: number
      url?: string
      timeout_sec?: number
    }) => routingApi.testOutbound(id, { node_id, url, timeout_sec }),
  })
}

export function useWarpRegister() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: WarpRegisterInput) => routingApi.warpRegister(body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: routingKeys.outbounds })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useWarpImport() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: WarpImportInput) => routingApi.warpImport(body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: routingKeys.outbounds })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useRouteSets() {
  return useQuery({
    queryKey: routingKeys.routeSets,
    queryFn: async () => (await routingApi.listRouteSets()).route_sets ?? [],
    refetchInterval: 15_000,
  })
}

export function useRouteSet(id: number | null) {
  return useQuery({
    queryKey: routingKeys.routeSet(id ?? 0),
    queryFn: () => routingApi.getRouteSet(id!),
    enabled: Boolean(id && id > 0),
  })
}

export function useCreateRouteSet() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: CreateRouteSetInput) => routingApi.createRouteSet(body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: routingKeys.routeSets })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateRouteSet() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, body }: { id: number; body: UpdateRouteSetInput }) =>
      routingApi.updateRouteSet(id, body),
    onSuccess: (res, { id }) => {
      qc.setQueryData(routingKeys.routeSet(id), res)
      void qc.invalidateQueries({ queryKey: routingKeys.routeSets })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteRouteSet() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => routingApi.deleteRouteSet(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: routingKeys.routeSets })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useApplyRouteTemplate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({
      id,
      name,
      outbound_id,
    }: {
      id: number
      name: RouteTemplateName
      outbound_id?: number
    }) => routingApi.applyRouteTemplate(id, name, outbound_id ? { outbound_id } : undefined),
    onSuccess: (res, { id }) => {
      qc.setQueryData(routingKeys.routeSet(id), res)
      void qc.invalidateQueries({ queryKey: routingKeys.routeSets })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useGeoData() {
  return useQuery({
    queryKey: routingKeys.geodata,
    queryFn: () => routingApi.getGeoData(),
    staleTime: 30_000,
  })
}

export function useUpdateGeoDataSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: Partial<GeoDataSettings>) => routingApi.updateGeoDataSettings(body),
    onSuccess: (res) => {
      qc.setQueryData(routingKeys.geodata, res)
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useTriggerGeoDataUpdate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (kind?: 'geosite' | 'geoip' | '') => routingApi.triggerGeoDataUpdate(kind),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: routingKeys.geodata })
      void qc.invalidateQueries({ queryKey: ['geodata', 'categories'] })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useGeoDataCategories(kind: 'geosite' | 'geoip', enabled = true) {
  return useQuery({
    queryKey: routingKeys.geoCategories(kind),
    queryFn: async () => (await routingApi.listGeoDataCategories(kind)).categories ?? [],
    enabled,
    staleTime: 60_000,
  })
}
