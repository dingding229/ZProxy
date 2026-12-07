import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'

export const planPeriodKindSchema = z.enum(['monthly', 'days', 'none'])
export type PlanPeriodKind = z.infer<typeof planPeriodKindSchema>

export const planCountModeSchema = z.enum(['both', 'down', 'up', 'max'])
export type PlanCountMode = z.infer<typeof planCountModeSchema>

export const userPlanStatusSchema = z.enum(['active', 'exhausted', 'expired', 'disabled'])
export type UserPlanStatus = z.infer<typeof userPlanStatusSchema>

export const planSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  quota_bytes: z.number().int().default(0),
  period_kind: planPeriodKindSchema.default('monthly'),
  period_days: z.number().int().default(30),
  reset_day: z.number().int().default(0),
  count_mode: planCountModeSchema.default('both'),
  multiplier: z.number().default(1),
  rate_mbps: z.number().int().default(0),
  max_conns: z.number().int().default(0),
  duration_days: z.number().int().default(0),
  sort: z.number().int().default(0),
  note: z.string().default(''),
  inbound_ids: z
    .array(z.number().int())
    .nullish()
    .transform((v) => v ?? []),
  user_count: z.number().int().default(0),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type Plan = z.infer<typeof planSchema>

export const plansListResponseSchema = z.object({
  plans: z
    .array(planSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export const syncPlanResponseSchema = z.object({
  ok: z.boolean().default(true),
  synced_count: z.number().int().default(0),
})
export type SyncPlanResponse = z.infer<typeof syncPlanResponseSchema>

export const userPlanSchema = z.object({
  id: z.number().int(),
  user_id: z.number().int(),
  plan_id: z.number().int(),
  plan_name: z.string().default(''),
  quota_bytes: z.number().int().default(0),
  period_kind: planPeriodKindSchema.default('monthly'),
  period_days: z.number().int().default(30),
  reset_day: z.number().int().default(0),
  count_mode: planCountModeSchema.default('both'),
  multiplier: z.number().default(1),
  rate_mbps: z.number().int().default(0),
  max_conns: z.number().int().default(0),
  starts_at: z.number().int().default(0),
  expires_at: z.number().int().default(0),
  priority: z.number().int().default(0),
  status: userPlanStatusSchema.default('active'),
  warned_80: z.boolean().optional().default(false),
  warned_100: z.boolean().optional().default(false),
  warned_expiring: z.boolean().optional().default(false),
  note: z.string().default(''),
  period_start: z.number().int().default(0),
  period_end: z.number().int().default(0),
  used_bytes: z.number().int().default(0),
  extra_bytes: z.number().int().default(0),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type UserPlan = z.infer<typeof userPlanSchema>

export const userPlansListResponseSchema = z.object({
  user_plans: z
    .array(userPlanSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export const userPlanPeriodSchema = z.object({
  user_plan_id: z.number().int(),
  period_start: z.number().int(),
  period_end: z.number().int(),
  used_bytes: z.number().int().default(0),
  extra_bytes: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type UserPlanPeriod = z.infer<typeof userPlanPeriodSchema>

export const userPlanPeriodsResponseSchema = z.object({
  periods: z
    .array(userPlanPeriodSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export const systemEventSchema = z.object({
  id: z.number().int(),
  type: z.string(),
  user_id: z.number().int().default(0),
  user_plan_id: z.number().int().default(0),
  node_id: z.number().int().default(0),
  payload: z
    .record(z.string(), z.unknown())
    .nullish()
    .transform((v) => v ?? {}),
  created_at: z.number().int(),
})
export type SystemEvent = z.infer<typeof systemEventSchema>

export const systemEventsResponseSchema = z.object({
  events: z
    .array(systemEventSchema)
    .nullish()
    .transform((v) => v ?? []),
  total: z.number().int().default(0),
})
export type SystemEventsResponse = z.infer<typeof systemEventsResponseSchema>

export interface PlanInput {
  name: string
  quota_bytes: number
  period_kind: PlanPeriodKind
  period_days?: number
  reset_day?: number
  count_mode: PlanCountMode
  multiplier: number
  rate_mbps: number
  max_conns: number
  duration_days: number
  sort?: number
  note?: string
  inbound_ids: number[]
}

export interface CreateUserPlanInput {
  plan_id: number
  duration_days?: number
  starts_at?: number
  expires_at?: number
  priority?: number
  note?: string
}

export interface UpdateUserPlanInput {
  quota_bytes?: number
  rate_mbps?: number
  max_conns?: number
  expires_at?: number
  priority?: number
  note?: string
}

export const planKeys = {
  all: ['plans'] as const,
  list: () => ['plans', 'list'] as const,
  userPlans: (userId: number) => ['users', 'plans', userId] as const,
  userPlanPeriods: (userPlanId: number) => ['user-plans', 'periods', userPlanId] as const,
  events: (params: ListEventsParams) => ['events', params] as const,
}

export interface ListEventsParams {
  type?: string
  user_id?: number
  node_id?: number
  limit?: number
  offset?: number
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

export function renewUserPlan(id: number, days: number): Promise<UserPlan> {
  return requestJSON(`api/user-plans/${id}/renew`, userPlanSchema, {
    method: 'POST',
    body: { days },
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
    mutationFn: ({ id, days }: { id: number; days: number }) => renewUserPlan(id, days),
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
