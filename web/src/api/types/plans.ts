import { z } from 'zod'

// ==================== Plans & User Plans（internal/master/server/plans.go） ====================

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
  max_online_ips: z.number().int().optional().default(0),
  online_ip_action: z.enum(['alert', 'reject']).optional().default('alert'),
  duration_days: z.number().int().default(0),
  sort: z.number().int().default(0),
  note: z.string().default(''),
  sub_node_ids: z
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
  max_online_ips?: number
  online_ip_action?: 'alert' | 'reject'
  duration_days: number
  sort?: number
  note?: string
  sub_node_ids: number[]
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

export interface ListEventsParams {
  type?: string
  user_id?: number
  node_id?: number
  limit?: number
  offset?: number
}
