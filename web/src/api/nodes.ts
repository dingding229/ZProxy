import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request, requestJSON } from './http'
import {
  nodeMetricsResponseSchema,
  resyncNodeResponseSchema,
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

export interface NodeItem {
  id: number
  name: string
  address: string
  enabled: boolean
  online: boolean
  agent_version: string
  sysinfo: SysInfo
  last_seen_at: number
  revision: number
  applied_rev: number
  sort: number
  created_at: number
  updated_at: number
  status: Heartbeat | null
}

export interface CreateNodeResponse {
  node: NodeItem
  token: string
  install_command: string
}

export interface ResetTokenResponse {
  token: string
  install_command: string
}

export interface NodeStatusResponse {
  online: boolean
  heartbeat: Heartbeat | null
  config_result: ConfigResult | null
}

export const nodeKeys = {
  all: ['nodes'] as const,
  detail: (id: number) => ['nodes', id] as const,
  status: (id: number) => ['nodes', id, 'status'] as const,
  metrics: (id: number, minutes: number) => ['nodes', id, 'metrics', minutes] as const,
}

export const nodesApi = {
  listNodes() {
    return request<{ nodes: NodeItem[] }>('api/nodes')
  },
  getNode(id: number) {
    return request<NodeItem>(`api/nodes/${id}`)
  },
  createNode(name: string, address: string) {
    return request<CreateNodeResponse>('api/nodes', {
      method: 'POST',
      body: { name, address },
    })
  },
  updateNode(id: number, data: { name?: string; address?: string; enabled?: boolean; sort?: number }) {
    return request<NodeItem>(`api/nodes/${id}`, {
      method: 'PUT',
      body: data,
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
  getNodeMetrics(id: number, minutes = 60): Promise<NodeMetricsResponse> {
    return requestJSON(`api/nodes/${id}/metrics?minutes=${minutes}`, nodeMetricsResponseSchema)
  },
  resyncNode(id: number): Promise<ResyncNodeResponse> {
    return requestJSON(`api/nodes/${id}/resync`, resyncNodeResponseSchema, {
      method: 'POST',
      body: {},
    })
  },
}

export function useNodes() {
  return useQuery({
    queryKey: nodeKeys.all,
    queryFn: async () => (await nodesApi.listNodes()).nodes ?? [],
    refetchInterval: 10_000,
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
    queryFn: () => nodesApi.getNodeMetrics(id, minutes),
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
    mutationFn: ({ name, address }: { name: string; address: string }) =>
      nodesApi.createNode(name, address),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateNode(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (data: { name?: string; address?: string; enabled?: boolean; sort?: number }) =>
      nodesApi.updateNode(id, data),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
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
