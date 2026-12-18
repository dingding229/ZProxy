import { useRef } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { request, requestJSON } from '@/api/http'

export const extSourceKindSchema = z.enum(['url', 'manual'])
export type ExtSourceKind = z.infer<typeof extSourceKindSchema>

export const extMergePositionSchema = z.enum(['before', 'after'])
export type ExtMergePosition = z.infer<typeof extMergePositionSchema>

export const extAllowedModeSchema = z.enum(['inherit', 'allow', 'deny'])
export type ExtAllowedMode = z.infer<typeof extAllowedModeSchema>

export const extUAModeSchema = z.enum(['default', 'clash'])
export type ExtUAMode = z.infer<typeof extUAModeSchema>

export const extRenameRuleSchema = z.object({
  pattern: z.string(),
  replace: z.string().default(''),
})
export type ExtRenameRule = z.infer<typeof extRenameRuleSchema>

export const extSourceOptionsSchema = z
  .object({
    prefix: z.string().optional().default(''),
    suffix: z.string().optional().default(''),
    include_regex: z.string().optional().default(''),
    exclude_regex: z.string().optional().default(''),
    rename_rules: z
      .array(extRenameRuleSchema)
      .nullish()
      .transform((v) => v ?? []),
    dedupe: z.boolean().optional().default(false),
    udp_override: z.boolean().nullable().optional().default(null),
  })
  .default({
    prefix: '',
    suffix: '',
    include_regex: '',
    exclude_regex: '',
    rename_rules: [],
    dedupe: false,
    udp_override: null,
  })
export type ExtSourceOptions = z.infer<typeof extSourceOptionsSchema>

export const DEFAULT_EXT_SOURCE_OPTIONS: ExtSourceOptions = {
  prefix: '',
  suffix: '',
  include_regex: '',
  exclude_regex: '',
  rename_rules: [],
  dedupe: false,
  udp_override: null,
}

export const portalExtLimitsSchema = z.object({
  max_sources: z.number().int().default(10),
  max_nodes: z.number().int().default(500),
  max_bytes: z.number().int().default(2 * 1024 * 1024),
  min_refresh_min: z.number().int().default(30),
  default_refresh_min: z.number().int().optional().default(360),
})
export type PortalExtLimits = z.infer<typeof portalExtLimitsSchema>

export const portalExtSettingsSchema = z.object({
  feature_enabled: z.boolean().default(false),
  allowed: z.boolean().default(false),
  merge_enabled: z.boolean().default(false),
  merge_position: extMergePositionSchema.default('after'),
  limits: portalExtLimitsSchema.default({
    max_sources: 10,
    max_nodes: 500,
    max_bytes: 2 * 1024 * 1024,
    min_refresh_min: 30,
    default_refresh_min: 360,
  }),
})
export type PortalExtSettings = z.infer<typeof portalExtSettingsSchema>

export const extSourceStatusSchema = z.enum(['ok', 'error', 'never']).catch('never')
export type ExtSourceStatus = z.infer<typeof extSourceStatusSchema>

export const extSourceItemSchema = z.object({
  id: z.number().int(),
  kind: extSourceKindSchema,
  name: z.string(),
  url_host: z.string().optional().default(''),
  enabled: z.boolean().default(true),
  sort: z.number().int().default(0),
  options: extSourceOptionsSchema.nullish().transform((v) => v ?? DEFAULT_EXT_SOURCE_OPTIONS),
  refresh_interval_min: z.number().int().default(360),
  ua_mode: extUAModeSchema.optional().default('default'),
  last_fetch_at: z.number().int().default(0),
  last_status: extSourceStatusSchema.default('never'),
  last_error: z.string().optional().default(''),
  syncing: z.boolean().optional().default(false),
  removed_count: z.number().int().default(0),
  node_count: z.number().int().default(0),
  skipped_count: z.number().int().default(0),
  created_at: z.number().int().optional().default(0),
  updated_at: z.number().int().optional().default(0),
})
export type ExtSourceItem = z.infer<typeof extSourceItemSchema>

export const extSourceDetailSchema = extSourceItemSchema.extend({
  url: z.string().optional().default(''),
  content: z.string().optional().default(''),
})
export type ExtSourceDetail = z.infer<typeof extSourceDetailSchema>

export const extNodePreviewItemSchema = z.object({
  key: z.string().default(''),
  removed: z.boolean().default(false),
  line: z.number().int().optional().default(0),
  name: z.string(),
  type: z.string(),
  server: z.string().optional().default(''),
  port: z.number().int().optional().default(0),
  supported_targets: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  skipped_reason: z.string().optional().default(''),
})
export type ExtNodePreviewItem = z.infer<typeof extNodePreviewItemSchema>

// 兼容后端返回裸数组或包裹对象 { sources / items / nodes }
const extSourceListSchema = z
  .union([
    z.array(extSourceItemSchema),
    z.object({
      sources: z
        .array(extSourceItemSchema)
        .nullish()
        .transform((v) => v ?? []),
    }),
    z.object({
      items: z
        .array(extSourceItemSchema)
        .nullish()
        .transform((v) => v ?? []),
    }),
  ])
  .transform((v) => (Array.isArray(v) ? v : 'sources' in v ? v.sources : v.items))

const extNodePreviewListSchema = z
  .union([
    z.array(extNodePreviewItemSchema),
    z.object({
      nodes: z
        .array(extNodePreviewItemSchema)
        .nullish()
        .transform((v) => v ?? []),
    }),
  ])
  .transform((v) => (Array.isArray(v) ? v : v.nodes))

export interface UpsertExtSourceRequest {
  kind: ExtSourceKind
  name: string
  url?: string
  content?: string
  enabled: boolean
  options: ExtSourceOptions
  refresh_interval_min: number
  ua_mode: ExtUAMode
}

export interface UpdatePortalExtSettingsRequest {
  merge_enabled?: boolean
  merge_position?: ExtMergePosition
}

export const extSourceKeys = {
  portalSettings: ['portal', 'ext-settings'] as const,
  portalList: ['portal', 'ext-sources'] as const,
  portalDetail: (id: number) => ['portal', 'ext-sources', 'detail', id] as const,
  portalNodes: (id: number) => ['portal', 'ext-sources', 'nodes', id] as const,
  adminUserList: (userId: number) => ['users', 'ext-sources', userId] as const,
}

// ==================== Portal Hooks ====================

export function usePortalExtSettings(enabled = true) {
  return useQuery({
    queryKey: extSourceKeys.portalSettings,
    queryFn: ({ signal }) =>
      requestJSON('api/portal/ext-settings', portalExtSettingsSchema, {
        portal: true,
        signal,
      }),
    enabled,
    retry: false,
  })
}

export function useUpdatePortalExtSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: UpdatePortalExtSettingsRequest) =>
      requestJSON('api/portal/ext-settings', portalExtSettingsSchema, {
        method: 'PUT',
        body,
        portal: true,
      }),
    onSuccess: (updated) => {
      qc.setQueryData(extSourceKeys.portalSettings, updated)
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['portal', 'sub-order'] })
    },
  })
}

const MAX_SYNC_POLL_MS = 60_000

export function usePortalExtSources(enabled = true) {
  const pollStartRef = useRef<number | null>(null)
  return useQuery({
    queryKey: extSourceKeys.portalList,
    queryFn: ({ signal }) =>
      requestJSON('api/portal/ext-sources', extSourceListSchema, {
        portal: true,
        signal,
      }),
    enabled,
    // C19/D08: 有启用中的 URL 来源处于同步中或刚创建的待拉取状态时短轮询，收敛或超过 60s 后停止
    refetchInterval: (query) => {
      const list = query.state.data
      if (!list) return false
      const hasPending = list.some(
        (s) => s.enabled && s.kind === 'url' && (s.syncing || s.last_status === 'never'),
      )
      if (!hasPending) {
        pollStartRef.current = null
        return false
      }
      const now = Date.now()
      if (pollStartRef.current === null) {
        pollStartRef.current = now
      }
      if (now - pollStartRef.current > MAX_SYNC_POLL_MS) {
        return false
      }
      return 2000
    },
  })
}

export function usePortalExtSourceDetail(id: number | null, enabled = true) {
  return useQuery({
    queryKey: extSourceKeys.portalDetail(id ?? 0),
    queryFn: ({ signal }) =>
      requestJSON(`api/portal/ext-sources/${id}`, extSourceDetailSchema, {
        portal: true,
        signal,
      }),
    enabled: enabled && id !== null && id > 0,
  })
}

export function useCreatePortalExtSource() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: UpsertExtSourceRequest) =>
      requestJSON('api/portal/ext-sources', extSourceItemSchema, {
        method: 'POST',
        body,
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalList })
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['portal', 'sub-order'] })
    },
  })
}

export function useUpdatePortalExtSource() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, body }: { id: number; body: Partial<UpsertExtSourceRequest> }) =>
      requestJSON(`api/portal/ext-sources/${id}`, extSourceItemSchema, {
        method: 'PUT',
        body,
        portal: true,
      }),
    onSuccess: (_, vars) => {
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalList })
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalDetail(vars.id) })
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalNodes(vars.id) })
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['portal', 'sub-order'] })
    },
  })
}

export function useDeletePortalExtSource() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      request(`api/portal/ext-sources/${id}`, {
        method: 'DELETE',
        body: {},
        portal: true,
      }),
    onSuccess: (_, id) => {
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalList })
      qc.removeQueries({ queryKey: extSourceKeys.portalDetail(id) })
      qc.removeQueries({ queryKey: extSourceKeys.portalNodes(id) })
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['portal', 'sub-order'] })
    },
  })
}

export function useReorderPortalExtSources() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (ids: number[]) =>
      request('api/portal/ext-sources/reorder', {
        method: 'POST',
        body: { ids },
        portal: true,
      }),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalList })
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['portal', 'sub-order'] })
    },
  })
}

export function useRefreshPortalExtSource() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      requestJSON(`api/portal/ext-sources/${id}/refresh`, extSourceItemSchema, {
        method: 'POST',
        body: {},
        portal: true,
      }),
    onSuccess: (_, id) => {
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalList })
      void qc.invalidateQueries({ queryKey: extSourceKeys.portalNodes(id) })
      void qc.invalidateQueries({ queryKey: ['portal', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['portal', 'sub-order'] })
    },
  })
}

export function usePortalExtSourceNodes(id: number | null, enabled = true) {
  return useQuery({
    queryKey: extSourceKeys.portalNodes(id ?? 0),
    queryFn: ({ signal }) =>
      requestJSON(`api/portal/ext-sources/${id}/nodes?manage=1`, extNodePreviewListSchema, {
        portal: true,
        signal,
      }),
    enabled: enabled && id !== null && id > 0,
  })
}

export function usePreviewPortalExtSource() {
  return useMutation({
    mutationFn: (body: UpsertExtSourceRequest) =>
      requestJSON('api/portal/ext-sources/preview', extNodePreviewListSchema, {
        method: 'POST',
        body,
        portal: true,
      }),
  })
}

// ==================== Admin Hooks ====================

export function useAdminUserExtSources(userId: number, enabled = true) {
  return useQuery({
    queryKey: extSourceKeys.adminUserList(userId),
    queryFn: ({ signal }) =>
      requestJSON(`api/users/${userId}/ext-sources`, extSourceListSchema, {
        signal,
      }),
    enabled: enabled && Number.isInteger(userId) && userId > 0,
  })
}

export function useEditExtNodes() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, action, keys }: { id: number; action: 'remove' | 'restore'; keys: string[] }) =>
      request(`api/portal/ext-sources/${id}/nodes/${action}`, {
        method: 'POST', body: { keys }, portal: true,
      }),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: extSourceKeys.portalList }),
        qc.invalidateQueries({ queryKey: ['portal', 'subscription'] }),
        qc.invalidateQueries({ queryKey: ['portal', 'sub-order'] }),
        qc.invalidateQueries({ queryKey: ['users', 'ext-sources'] }),
      ])
    },
  })
}
