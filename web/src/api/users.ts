import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiURL, request, requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'
import {
  userAccessResponseSchema,
  userDetailSchema,
  userListResponseSchema,
  type CreateUserRequest,
  type UpdateUserRequest,
  type UpdateUserSocksCredentialsRequest,
  type UserAccessQueryParams,
  type UserAccessResponse,
  type UserDetail,
  type UserListResponse,
} from '@/api/types/users'

export * from '@/api/types/users'

export const userKeys = {
  all: ['users'] as const,
  list: () => ['users', 'list'] as const,
  detail: (id: number) => ['users', 'detail', id] as const,
  access: (id: number, params: UserAccessQueryParams) => ['users', 'access', id, params] as const,
}

// ==================== API Functions ====================

export function listUsers(): Promise<UserListResponse> {
  return requestJSON('api/users', userListResponseSchema)
}

export function getUser(id: number): Promise<UserDetail> {
  return requestJSON(`api/users/${id}`, userDetailSchema)
}

export function createUser(req: CreateUserRequest): Promise<UserDetail> {
  return requestJSON('api/users', userDetailSchema, {
    method: 'POST',
    body: req,
  })
}

export function updateUser(id: number, req: UpdateUserRequest): Promise<UserDetail> {
  return requestJSON(`api/users/${id}`, userDetailSchema, {
    method: 'PUT',
    body: req,
  })
}

export function deleteUser(id: number): Promise<OkResponse> {
  return requestJSON(`api/users/${id}`, okResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function resetUserCredentials(id: number): Promise<UserDetail> {
  return requestJSON(`api/users/${id}/reset-credentials`, userDetailSchema, {
    method: 'POST',
    body: {},
  })
}

export function updateUserSocksCredentials(
  id: number,
  req: UpdateUserSocksCredentialsRequest,
): Promise<UserDetail> {
  return requestJSON(`api/users/${id}/socks-credentials`, userDetailSchema, {
    method: 'PUT',
    body: req,
  })
}

export function resetUserSubToken(id: number): Promise<UserDetail> {
  return requestJSON(`api/users/${id}/reset-sub-token`, userDetailSchema, {
    method: 'POST',
    body: {},
  })
}

export interface UpdateUserPortalRequest {
  login_enabled?: boolean
  password?: string
  reset_totp?: boolean
}

export function updateUserPortal(id: number, req: UpdateUserPortalRequest): Promise<UserDetail> {
  return requestJSON(`api/users/${id}/portal`, userDetailSchema, {
    method: 'PUT',
    body: req,
  })
}

function buildUserAccessSearchParams(params: Partial<UserAccessQueryParams>): URLSearchParams {
  const qs = new URLSearchParams()
  if (params.from !== undefined && params.from > 0) qs.set('from', String(params.from))
  if (params.to !== undefined && params.to > 0) qs.set('to', String(params.to))
  if (params.node_id !== undefined && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.keyword && params.keyword.trim()) qs.set('keyword', params.keyword.trim())
  if (params.group_by) qs.set('group_by', params.group_by)
  if (params.limit !== undefined && params.limit > 0) qs.set('limit', String(params.limit))
  if (params.cursor) qs.set('cursor', params.cursor)
  return qs
}

export function listUserAccess(
  id: number,
  params: UserAccessQueryParams,
): Promise<UserAccessResponse> {
  const qs = buildUserAccessSearchParams(params)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/users/${id}/access${suffix}`, userAccessResponseSchema)
}

export function getUserAccessExportURL(
  id: number,
  params: Omit<UserAccessQueryParams, 'group_by' | 'cursor' | 'limit'>,
): string {
  const qs = buildUserAccessSearchParams({ ...params, group_by: 'none' })
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return apiURL(`api/users/${id}/access/export.csv${suffix}`)
}

// ==================== TanStack Query Hooks ====================

export function useUsers(options?: { enabled?: boolean; refetchInterval?: number | false }) {
  return useQuery({
    queryKey: userKeys.list(),
    queryFn: listUsers,
    enabled: options?.enabled ?? true,
    refetchInterval: options?.refetchInterval,
  })
}

export function useUser(id: number, options?: { enabled?: boolean; refetchInterval?: number | false }) {
  return useQuery({
    queryKey: userKeys.detail(id),
    queryFn: () => getUser(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    refetchInterval: options?.refetchInterval ?? 10_000,
  })
}

export function useCreateUser() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: CreateUserRequest) => createUser(req),
    onSuccess: (created) => {
      qc.setQueryData(userKeys.detail(created.id), created)
      void qc.invalidateQueries({ queryKey: userKeys.all })
      void qc.invalidateQueries({ queryKey: ['stats', 'overview'] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateUser(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: UpdateUserRequest) => updateUser(id, req),
    onSuccess: (updated) => {
      qc.setQueryData(userKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: userKeys.list() })
      void qc.invalidateQueries({ queryKey: ['users', 'subscription', id] })
      void qc.invalidateQueries({ queryKey: ['stats', 'overview'] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteUser() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => deleteUser(id),
    onSuccess: (_res, id) => {
      qc.removeQueries({ queryKey: userKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: userKeys.all })
      void qc.invalidateQueries({ queryKey: ['stats', 'overview'] })
      void qc.invalidateQueries({ queryKey: ['inbounds'] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useResetUserCredentials(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => resetUserCredentials(id),
    onSuccess: (updated) => {
      qc.setQueryData(userKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: userKeys.list() })
      void qc.invalidateQueries({ queryKey: ['users', 'subscription', id] })
      void qc.invalidateQueries({ queryKey: ['inbounds', 'socks-accounts'] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateUserSocksCredentials(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: UpdateUserSocksCredentialsRequest) => updateUserSocksCredentials(id, req),
    onSuccess: (updated) => {
      qc.setQueryData(userKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: userKeys.list() })
      void qc.invalidateQueries({ queryKey: ['users', 'subscription', id] })
      void qc.invalidateQueries({ queryKey: ['inbounds', 'socks-accounts'] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useResetUserSubToken(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => resetUserSubToken(id),
    onSuccess: (updated) => {
      qc.setQueryData(userKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: userKeys.list() })
      void qc.invalidateQueries({ queryKey: ['users', 'subscription', id] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateUserPortal(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: UpdateUserPortalRequest) => updateUserPortal(id, req),
    onSuccess: (updated) => {
      qc.setQueryData(userKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: userKeys.list() })
    },
  })
}

export type BatchUserAction =
  | 'enable'
  | 'disable'
  | 'renew'
  | 'add_traffic'
  | 'reset_usage'
  | 'assign_plan'
  | 'change_plan'
  | 'delete'

export interface BatchPlanSnapshot {
  id?: number
  plan_id: number
  plan_name: string
  status: string
  expires_at: number
  quota_bytes: number
  extra_bytes: number
  used_bytes: number
}

export interface BatchItemSnapshot {
  enabled?: boolean
  status?: string
  plans?: BatchPlanSnapshot[]
  note?: string
}

export interface BatchUserResult {
  user_id: number
  name: string
  status: 'ok' | 'skipped' | 'failed'
  code?: string
  message: string
  before?: BatchItemSnapshot
  after?: BatchItemSnapshot
}

export interface BatchUsersRequest {
  request_id?: string
  dry_run: boolean
  lookup_only?: boolean
  user_ids: number[]
  action: BatchUserAction
  params?: Record<string, unknown>
}

export interface BatchUsersResponse {
  batch_id: string
  summary: {
    ok: number
    skipped: number
    failed: number
  }
  results: BatchUserResult[]
}

export function batchUsers(req: BatchUsersRequest): Promise<BatchUsersResponse> {
  return request<BatchUsersResponse>('api/users/batch', {
    method: 'POST',
    body: req,
  })
}

export function useBatchUsers() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: BatchUsersRequest) => batchUsers(req),
    onSuccess: (_data, vars) => {
      if (!vars.dry_run) {
        void qc.invalidateQueries({ queryKey: userKeys.all })
        void qc.invalidateQueries({ queryKey: ['plans'] })
        void qc.invalidateQueries({ queryKey: ['user-plans'] })
        void qc.invalidateQueries({ queryKey: ['audit-logs'] })
      }
    },
  })
}

export function useUserAccess(
  id: number,
  params: UserAccessQueryParams,
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: userKeys.access(id, params),
    queryFn: () => listUserAccess(id, params),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    retry: false,
  })
}
