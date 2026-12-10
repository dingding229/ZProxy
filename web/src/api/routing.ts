import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, request } from './http'
import { nodeKeys } from './nodes'
import {
  OutboundInUseError,
  RouteSetInUseError,
  type GeoDataRecord,
  type GeoDataResponse,
  type GeoDataSettings,
  type OutboundItem,
  type OutboundNodesResponse,
  type OutboundRef,
  type OutboundSettings,
  type OutboundTestResult,
  type OutboundType,
  type RouteRuleDraft,
  type RouteSetItem,
  type RouteTemplateName,
  type SniffingSpec,
} from './types/routing'

export * from './types/routing'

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
  try {
    await request<void>(path, {
      method: 'DELETE',
      body: {},
    })
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      const parsed =
        err.data && typeof err.data === 'object' ? (err.data as Record<string, unknown>) : null
      if (err.code === 'outbound_in_use') {
        const refs = (parsed?.references ?? parsed?.refs ?? []) as OutboundRef[]
        throw new OutboundInUseError(err.message, Array.isArray(refs) ? refs : [])
      }
      if (err.code === 'route_set_in_use') {
        const ids = (parsed?.node_ids ?? []) as number[]
        throw new RouteSetInUseError(err.message, Array.isArray(ids) ? ids : [])
      }
    }
    throw err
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
    refetchInterval: 60_000,
  })
}

export function useOutboundNodes(id: number | null, enabled = true) {
  return useQuery({
    queryKey: routingKeys.outboundNodes(id ?? 0),
    queryFn: () => routingApi.listOutboundNodes(id!),
    enabled: enabled && Boolean(id && id > 0),
    refetchInterval: 30_000,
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
    refetchInterval: 60_000,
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
