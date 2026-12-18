import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'
import {
  planSchema,
  plansListResponseSchema,
  syncPlanResponseSchema,
  systemEventsResponseSchema,
  userPlanPeriodsResponseSchema,
  userPlanSchema,
  userPlansListResponseSchema,
  type CreateUserPlanInput,
  type ListEventsParams,
  type Plan,
  type PlanInput,
  type SyncPlanResponse,
  type SystemEventsResponse,
  type UpdateUserPlanInput,
  type UserPlan,
  type UserPlanPeriod,
} from '@/api/types/plans'

export * from '@/api/types/plans'

export const planKeys = {
  all: ['plans'] as const,
  list: () => ['plans', 'list'] as const,
  userPlans: (userId: number) => ['users', 'plans', userId] as const,
  userPlanPeriods: (userPlanId: number) => ['user-plans', 'periods', userPlanId] as const,
  events: (params: ListEventsParams) => ['events', params] as const,
}

// ==================== API Functions ====================

export function listPlans(): Promise<Plan[]> {
  return requestJSON('api/plans', plansListResponseSchema).then((r) => r.plans)
}

export function createPlan(req: PlanInput): Promise<Plan> {
  return requestJSON('api/plans', planSchema, { method: 'POST', body: req })
}

export function updatePlan(id: number, req: Partial<PlanInput>): Promise<Plan> {
  return requestJSON(`api/plans/${id}`, planSchema, { method: 'PUT', body: req })
}

export function deletePlan(id: number, migrateTo?: number): Promise<OkResponse> {
  const qs = migrateTo && migrateTo > 0 ? `?migrate_to=${migrateTo}` : ''
  return requestJSON(`api/plans/${id}${qs}`, okResponseSchema, { method: 'DELETE', body: {} })
}

export function syncPlan(id: number): Promise<SyncPlanResponse> {
  return requestJSON(`api/plans/${id}/sync`, syncPlanResponseSchema, { method: 'POST', body: {} })
}

export function listUserPlans(userId: number): Promise<UserPlan[]> {
  return requestJSON(`api/users/${userId}/plans`, userPlansListResponseSchema).then((r) => r.user_plans)
}

export function createUserPlan(userId: number, req: CreateUserPlanInput): Promise<UserPlan> {
  return requestJSON(`api/users/${userId}/plans`, userPlanSchema, { method: 'POST', body: req })
}

export function updateUserPlan(id: number, req: UpdateUserPlanInput): Promise<UserPlan> {
  return requestJSON(`api/user-plans/${id}`, userPlanSchema, { method: 'PUT', body: req })
}

export function deleteUserPlan(id: number): Promise<OkResponse> {
  return requestJSON(`api/user-plans/${id}`, okResponseSchema, { method: 'DELETE', body: {} })
}

export function renewUserPlan(id: number, expires_at: number): Promise<UserPlan> {
  return requestJSON(`api/user-plans/${id}/renew`, userPlanSchema, {
    method: 'POST',
    body: { expires_at },
  })
}

export function addUserPlanTraffic(id: number, bytes: number): Promise<UserPlan> {
  return requestJSON(`api/user-plans/${id}/add-traffic`, userPlanSchema, {
    method: 'POST',
    body: { bytes },
  })
}

export function resetUserPlanUsage(id: number): Promise<UserPlan> {
  return requestJSON(`api/user-plans/${id}/reset-usage`, userPlanSchema, {
    method: 'POST',
    body: {},
  })
}

export function enableUserPlan(id: number): Promise<UserPlan> {
  return requestJSON(`api/user-plans/${id}/enable`, userPlanSchema, { method: 'POST', body: {} })
}

export function disableUserPlan(id: number): Promise<UserPlan> {
  return requestJSON(`api/user-plans/${id}/disable`, userPlanSchema, { method: 'POST', body: {} })
}

export function listUserPlanPeriods(userPlanId: number): Promise<UserPlanPeriod[]> {
  return requestJSON(`api/user-plans/${userPlanId}/periods`, userPlanPeriodsResponseSchema).then(
    (r) => r.periods,
  )
}

export function listEvents(params: ListEventsParams = {}): Promise<SystemEventsResponse> {
  const qs = new URLSearchParams()
  if (params.type) qs.set('type', params.type)
  if (params.user_id && params.user_id > 0) qs.set('user_id', String(params.user_id))
  if (params.node_id && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.limit) qs.set('limit', String(params.limit))
  if (params.offset) qs.set('offset', String(params.offset))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/events${suffix}`, systemEventsResponseSchema)
}

// ==================== Hooks ====================

export function usePlans() {
  return useQuery({
    queryKey: planKeys.list(),
    queryFn: listPlans,
  })
}

export function useCreatePlan() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: PlanInput) => createPlan(req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: planKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdatePlan(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: Partial<PlanInput>) => updatePlan(id, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: planKeys.all })
      void qc.invalidateQueries({ queryKey: ['users'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeletePlan() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, migrateTo }: { id: number; migrateTo?: number }) => deletePlan(id, migrateTo),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: planKeys.all })
      void qc.invalidateQueries({ queryKey: ['users'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useSyncPlan() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => syncPlan(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: planKeys.all })
      void qc.invalidateQueries({ queryKey: ['users'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUserPlans(userId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: planKeys.userPlans(userId),
    queryFn: () => listUserPlans(userId),
    enabled: (options?.enabled ?? true) && Number.isInteger(userId) && userId > 0,
  })
}

export function useUserPlanPeriods(userPlanId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: planKeys.userPlanPeriods(userPlanId),
    queryFn: () => listUserPlanPeriods(userPlanId),
    enabled: (options?.enabled ?? true) && Number.isInteger(userPlanId) && userPlanId > 0,
  })
}

function invalidateUserPlanQueries(qc: ReturnType<typeof useQueryClient>, userId: number) {
  void qc.invalidateQueries({ queryKey: planKeys.userPlans(userId) })
  void qc.invalidateQueries({ queryKey: planKeys.all })
  void qc.invalidateQueries({ queryKey: ['users'] })
  void qc.invalidateQueries({ queryKey: ['users', 'detail', userId] })
  void qc.invalidateQueries({ queryKey: ['users', 'subscription', userId] })
  void qc.invalidateQueries({ queryKey: ['audit-logs'] })
}

export function useCreateUserPlan(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: CreateUserPlanInput) => createUserPlan(userId, req),
    onSuccess: () => invalidateUserPlanQueries(qc, userId),
  })
}

export function useUpdateUserPlan(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, req }: { id: number; req: UpdateUserPlanInput }) => updateUserPlan(id, req),
    onSuccess: () => invalidateUserPlanQueries(qc, userId),
  })
}

export function useDeleteUserPlan(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => deleteUserPlan(id),
    onSuccess: () => invalidateUserPlanQueries(qc, userId),
  })
}

export function useRenewUserPlan(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, expires_at }: { id: number; expires_at: number }) => renewUserPlan(id, expires_at),
    onSuccess: () => invalidateUserPlanQueries(qc, userId),
  })
}

export function useAddUserPlanTraffic(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, bytes }: { id: number; bytes: number }) => addUserPlanTraffic(id, bytes),
    onSuccess: () => invalidateUserPlanQueries(qc, userId),
  })
}

export function useResetUserPlanUsage(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => resetUserPlanUsage(id),
    onSuccess: () => invalidateUserPlanQueries(qc, userId),
  })
}

export function useToggleUserPlanStatus(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, enable }: { id: number; enable: boolean }) =>
      enable ? enableUserPlan(id) : disableUserPlan(id),
    onSuccess: () => invalidateUserPlanQueries(qc, userId),
  })
}

export function useEvents(params: ListEventsParams = {}, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: planKeys.events(params),
    queryFn: () => listEvents(params),
    enabled: options?.enabled ?? true,
  })
}
