import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { ApiError, requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'

export const COMMON_PROBE_PRESETS = [
  { name: 'Cloudflare', addr: '1.1.1.1:443', label: 'Cloudflare 1.1.1.1:443' },
  { name: 'Google', addr: '8.8.8.8:443', label: 'Google 8.8.8.8:443' },
  { name: '阿里 DNS', addr: '223.5.5.5:443', label: '阿里 DNS 223.5.5.5:443' },
] as const

// ==================== E5: REALITY 伪装目标检测 ====================

export const realityCandidateSchema = z.object({
  target: z.string(),
  domain: z.string(),
  category: z.string(),
})
export type RealityCandidate = z.infer<typeof realityCandidateSchema>

export const realityCandidatesResponseSchema = z.object({
  source: z.string().optional().default(''),
  updated_at: z.string().optional().default(''),
  candidates: z
    .array(realityCandidateSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type RealityCandidatesResponse = z.infer<typeof realityCandidatesResponseSchema>

export const realityCheckSchema = z.object({
  target: z.string(),
  suitable: z.boolean(),
  tls13: z.boolean(),
  h2: z.boolean(),
  x25519: z.boolean(),
  cert_match: z.boolean(),
  cert_names: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  issuer: z.string().optional().default(''),
  redirect: z.string().optional().default(''),
  latency_ms: z.number().int().default(0),
  ip: z.string().optional().default(''),
  error: z.string().optional().default(''),
})
export type RealityCheck = z.infer<typeof realityCheckSchema>

export const realityProbeResponseSchema = z.object({
  kind: z.string().optional().default('reality_dest'),
  reality: z
    .array(realityCheckSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type RealityProbeResponse = z.infer<typeof realityProbeResponseSchema>

export const PROBE_ERROR_ZH: Record<string, string> = {
  timeout: '连接或握手超时',
  refused: '连接被拒绝',
  dns: 'DNS 解析失败',
  unreachable: '网络不可达',
  tls: 'TLS 握手失败',
  connect: 'TCP 建连失败',
}

export function formatRealityProbeApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    if (err.status === 409 || err.code === 'node_offline') {
      return '所选检测服务器当前离线，请切换在线服务器后再试'
    }
    if (err.status === 429 || err.code === 'probe_in_progress') {
      return '该服务器正在执行其他探测任务，请稍后再试'
    }
    if (err.status === 504 || err.code === 'timeout') {
      return '探测超时（超过 30 秒），可减少单次检测目标数量后重试'
    }
    return err.message || fallback
  }
  return err instanceof Error ? err.message : fallback
}

// ==================== E6: 节点周期延迟探测 ====================

export const probeKindSchema = z.enum(['node', 'custom'])
export type ProbeKind = z.infer<typeof probeKindSchema>

export const probeTargetSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  kind: probeKindSchema,
  node_id: z.number().int().nullish(),
  node_name: z.string().optional().default(''),
  addr: z.string(),
  port: z.number().int().default(0),
  enabled: z.boolean(),
  created_at: z.number().int().default(0),
  self_node_ids: z
    .array(z.number().int())
    .nullish()
    .transform((v) => v ?? []),
})
export type ProbeTarget = z.infer<typeof probeTargetSchema>

export const probeTargetsListResponseSchema = z.object({
  targets: z
    .array(probeTargetSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type ProbeTargetsListResponse = z.infer<typeof probeTargetsListResponseSchema>

export const probeSettingsSchema = z.object({
  interval_sec: z.number().int(),
  count: z.number().int(),
})
export type ProbeSettings = z.infer<typeof probeSettingsSchema>

export const probeResultPointSchema = z.object({
  node_id: z.number().int(),
  target_id: z.number().int(),
  ts: z.number().int(),
  sent: z.number().int(),
  lost: z.number().int(),
  loss_pct: z.number(),
  min_ms: z.number(),
  avg_ms: z.number(),
  max_ms: z.number(),
  jitter_ms: z.number(),
  error: z.string().optional().default(''),
})
export type ProbeResultPoint = z.infer<typeof probeResultPointSchema>

export const nodeProbesResponseSchema = z.object({
  node_id: z.number().int(),
  target_id: z.number().int(),
  from: z.number().int(),
  to: z.number().int(),
  granularity: z.string(), // "raw" | "hour"
  points: z
    .array(probeResultPointSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type NodeProbesResponse = z.infer<typeof nodeProbesResponseSchema>

export const probeMatrixNodeSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  online: z.boolean(),
})
export type ProbeMatrixNode = z.infer<typeof probeMatrixNodeSchema>

export const probeMatrixCellSchema = z.object({
  node_id: z.number().int(),
  target_id: z.number().int(),
  sent: z.number().int(),
  lost: z.number().int(),
  loss_pct: z.number(),
  min_ms: z.number(),
  avg_ms: z.number(),
  max_ms: z.number(),
  jitter_ms: z.number(),
  last_ts: z.number().int(),
  error: z.string().optional().default(''),
})
export type ProbeMatrixCell = z.infer<typeof probeMatrixCellSchema>

export const probeMatrixResponseSchema = z.object({
  window_sec: z.number().int().default(900),
  nodes: z
    .array(probeMatrixNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
  targets: z
    .array(probeTargetSchema)
    .nullish()
    .transform((v) => v ?? []),
  cells: z
    .array(probeMatrixCellSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type ProbeMatrixResponse = z.infer<typeof probeMatrixResponseSchema>

export interface CreateProbeTargetRequest {
  name: string
  kind: ProbeKind
  node_id?: number | null
  addr?: string
  port?: number
  enabled?: boolean
}

export interface BatchCreateProbeTargetsRequest {
  targets: Array<{
    name: string
    addr: string
  }>
  enabled?: boolean
}

export type UpdateProbeTargetRequest = Partial<CreateProbeTargetRequest>

export const probeKeys = {
  all: ['probes'] as const,
  realityCandidates: ['probes', 'reality-candidates'] as const,
  targets: ['probes', 'targets'] as const,
  settings: ['probes', 'settings'] as const,
  nodeSeries: (nodeId: number, targetId: number, from: number, to: number) =>
    ['probes', 'node', nodeId, targetId, from, to] as const,
  matrix: ['probes', 'matrix'] as const,
}

// ---------- API Functions ----------

export function getRealityCandidates(): Promise<RealityCandidatesResponse> {
  return requestJSON('api/probe/reality-candidates', realityCandidatesResponseSchema)
}

export function runRealityProbe(
  nodeId: number,
  targets: string[],
  timeoutSec = 20,
): Promise<RealityProbeResponse> {
  return requestJSON(`api/nodes/${nodeId}/probe/reality`, realityProbeResponseSchema, {
    method: 'POST',
    body: { targets, timeout_sec: timeoutSec },
  })
}

export function listProbeTargets(): Promise<ProbeTargetsListResponse> {
  return requestJSON('api/probe-targets', probeTargetsListResponseSchema)
}

export function createProbeTarget(req: CreateProbeTargetRequest): Promise<ProbeTarget> {
  return requestJSON('api/probe-targets', probeTargetSchema, {
    method: 'POST',
    body: req,
  })
}

export function batchCreateProbeTargets(
  req: BatchCreateProbeTargetsRequest,
): Promise<ProbeTargetsListResponse> {
  return requestJSON('api/probe-targets/batch', probeTargetsListResponseSchema, {
    method: 'POST',
    body: req,
  })
}

export function updateProbeTarget(
  id: number,
  req: UpdateProbeTargetRequest,
): Promise<ProbeTarget> {
  return requestJSON(`api/probe-targets/${id}`, probeTargetSchema, {
    method: 'PUT',
    body: req,
  })
}

export function deleteProbeTarget(id: number): Promise<OkResponse> {
  return requestJSON(`api/probe-targets/${id}`, okResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function getProbeSettings(): Promise<ProbeSettings> {
  return requestJSON('api/probe-settings', probeSettingsSchema)
}

export function updateProbeSettings(req: Partial<ProbeSettings>): Promise<ProbeSettings> {
  return requestJSON('api/probe-settings', probeSettingsSchema, {
    method: 'PUT',
    body: req,
  })
}

export function getNodeProbes(
  nodeId: number,
  params: { target_id?: number; from?: number; to?: number } = {},
): Promise<NodeProbesResponse> {
  const qs = new URLSearchParams()
  if (params.target_id && params.target_id > 0) qs.set('target_id', String(params.target_id))
  if (params.from !== undefined) qs.set('from', String(params.from))
  if (params.to !== undefined) qs.set('to', String(params.to))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/nodes/${nodeId}/probes${suffix}`, nodeProbesResponseSchema)
}

export function getProbeMatrix(): Promise<ProbeMatrixResponse> {
  return requestJSON('api/probe-matrix', probeMatrixResponseSchema)
}

// ---------- TanStack Query Hooks ----------

export function useRealityCandidates(options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: probeKeys.realityCandidates,
    queryFn: getRealityCandidates,
    enabled: options?.enabled ?? true,
    staleTime: 10 * 60_000,
  })
}

export function useRunRealityProbe() {
  return useMutation({
    mutationFn: ({ nodeId, targets }: { nodeId: number; targets: string[] }) =>
      runRealityProbe(nodeId, targets),
  })
}

export function useProbeTargets() {
  return useQuery({
    queryKey: probeKeys.targets,
    queryFn: listProbeTargets,
  })
}

export function useCreateProbeTarget() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: CreateProbeTargetRequest) => createProbeTarget(req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: probeKeys.targets })
      void qc.invalidateQueries({ queryKey: probeKeys.matrix })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useBatchCreateProbeTargets() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: BatchCreateProbeTargetsRequest) => batchCreateProbeTargets(req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: probeKeys.targets })
      void qc.invalidateQueries({ queryKey: probeKeys.matrix })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateProbeTarget() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, req }: { id: number; req: UpdateProbeTargetRequest }) =>
      updateProbeTarget(id, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: probeKeys.targets })
      void qc.invalidateQueries({ queryKey: probeKeys.matrix })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteProbeTarget() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => deleteProbeTarget(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: probeKeys.targets })
      void qc.invalidateQueries({ queryKey: probeKeys.matrix })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useProbeSettings() {
  return useQuery({
    queryKey: probeKeys.settings,
    queryFn: getProbeSettings,
  })
}

export function useUpdateProbeSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: Partial<ProbeSettings>) => updateProbeSettings(req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: probeKeys.settings })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNodeProbes(
  nodeId: number,
  params: { target_id: number; from: number; to: number },
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: probeKeys.nodeSeries(nodeId, params.target_id, params.from, params.to),
    queryFn: () => getNodeProbes(nodeId, params),
    enabled:
      (options?.enabled ?? true) &&
      Number.isInteger(nodeId) &&
      nodeId > 0 &&
      params.target_id > 0,
    refetchInterval: 30_000,
  })
}

export function useProbeMatrix() {
  return useQuery({
    queryKey: probeKeys.matrix,
    queryFn: getProbeMatrix,
    refetchInterval: 30_000,
  })
}
