import { z } from 'zod'

// ==================== Users（internal/master/server/users.go） ====================

export const userOnlineNodeSchema = z.object({
  node_id: z.number().int(),
  conns: z.number().int(),
  ips: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
})
export type UserOnlineNode = z.infer<typeof userOnlineNodeSchema>

export const userPlanSummarySchema = z.object({
  id: z.number().int(),
  plan_id: z.number().int(),
  plan_name: z.string().default(''),
  used_bytes: z.number().int().default(0),
  quota_bytes: z.number().int().default(0),
  extra_bytes: z.number().int().default(0),
  expires_at: z.number().int().default(0),
  status: z.enum(['active', 'exhausted', 'expired', 'disabled']).default('active'),
  priority: z.number().int().default(0),
  period_start: z.number().int().default(0),
  period_end: z.number().int().default(0),
})
export type UserPlanSummary = z.infer<typeof userPlanSummarySchema>

export const userListItemSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  enabled: z.boolean(),
  note: z.string(),
  created_at: z.number().int(),
  updated_at: z.number().int(),
  last_active_at: z.number().int().default(0),
  online: z.boolean().default(false),
  online_conns: z.number().int().default(0),
  today_up: z.number().int(),
  today_down: z.number().int(),
  month_up: z.number().int(),
  month_down: z.number().int(),
  plans: z
    .array(userPlanSummarySchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type UserListItem = z.infer<typeof userListItemSchema>

export const userListResponseSchema = z.object({
  users: z.array(userListItemSchema),
})
export type UserListResponse = z.infer<typeof userListResponseSchema>

export const userDetailSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  enabled: z.boolean(),
  sub_token: z.string(),
  sub_short_code: z.string().optional().default(''),
  sub_entries: z.enum(['direct', 'relay', 'both']).optional().default('both'),
  uuid: z.string(),
  ss_key: z.string(),
  anytls_pass: z.string(),
  socks_user: z.string(),
  socks_pass: z.string(),
  snell_psk: z.string(),
  note: z.string(),
  created_at: z.number().int(),
  updated_at: z.number().int(),
  last_active_at: z.number().int().default(0),
  online: z.boolean().default(false),
  online_conns: z.number().int().default(0),
  online_nodes: z
    .array(userOnlineNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
  plans: z
    .array(userPlanSummarySchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type UserDetail = z.infer<typeof userDetailSchema>

export const createUserRequestSchema = z.object({
  name: z.string().trim().min(1, '请输入用户名'),
  note: z.string().trim().optional(),
})
export type CreateUserRequest = z.infer<typeof createUserRequestSchema>

export const updateUserRequestSchema = z.object({
  name: z.string().trim().min(1, '用户名不能为空').optional(),
  note: z.string().trim().optional(),
  enabled: z.boolean().optional(),
  sub_entries: z.enum(['direct', 'relay', 'both']).optional(),
})
export type UpdateUserRequest = z.infer<typeof updateUserRequestSchema>
