import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'
import {
  userDetailSchema,
  userListResponseSchema,
  type CreateUserRequest,
  type UpdateUserRequest,
  type UserDetail,
  type UserListResponse,
} from '@/api/types/users'

export * from '@/api/types/users'

export const userKeys = {
  all: ['users'] as const,
  list: () => ['users', 'list'] as const,
  detail: (id: number) => ['users', 'detail', id] as const,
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

export function resetUserSubToken(id: number): Promise<UserDetail> {
  return requestJSON(`api/users/${id}/reset-sub-token`, userDetailSchema, {
    method: 'POST',
    body: {},
  })
}

// ==================== TanStack Query Hooks ====================

export function useUsers(options?: { refetchInterval?: number | false }) {
  return useQuery({
    queryKey: userKeys.list(),
    queryFn: listUsers,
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
