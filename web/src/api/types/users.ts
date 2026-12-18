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
  max_online_ips: z.number().int().nullable().optional(),
  online_ip_action: z.string().optional().default(''),
  created_at: z.number().int(),
  updated_at: z.number().int(),
  last_active_at: z.number().int().default(0),
  online: z.boolean().default(false),
  online_conns: z.number().int().default(0),
  today_up: z.number().int(),
  today_down: z.number().int(),
  month_up: z.number().int(),
  month_down: z.number().int(),
  sub_risk: z.enum(['none', 'warn']).optional().default('none'),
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
  sub_entries: z.enum(['direct', 'relay', 'both']).optional().default('both'),
  uuid: z.string(),
  ss_key: z.string(),
  anytls_pass: z.string(),
  socks_user: z.string(),
  socks_pass: z.string(),
  snell_psk: z.string(),
  shadowtls_pass: z.string().optional().default(''),
  note: z.string(),
  max_online_ips: z.number().int().nullable().optional(),
  online_ip_action: z.string().optional().default(''),
  login_enabled: z.boolean().optional().default(false),
  has_password: z.boolean().optional().default(false),
  totp_enabled: z.boolean().optional().default(false),
  ext_sources_allowed: z.enum(['inherit', 'allow', 'deny']).optional().default('inherit'),
  ext_merge_enabled: z.boolean().optional().default(false),
  ext_merge_position: z.enum(['before', 'after']).optional().default('after'),
  sub_order_customized: z.boolean().optional().default(false),
  created_at: z.number().int(),
  updated_at: z.number().int(),
  last_active_at: z.number().int().default(0),
  online: z.boolean().default(false),
  online_conns: z.number().int().default(0),
  online_nodes: z
    .array(userOnlineNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
  today_up: z.number().default(0),
  today_down: z.number().default(0),
  month_up: z.number().default(0),
  month_down: z.number().default(0),
  sub_risk: z.enum(['none', 'warn']).optional().default('none'),
  plans: z
    .array(userPlanSummarySchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type UserDetail = z.infer<typeof userDetailSchema>

export const createUserRequestSchema = z.object({
  portal_password: z.string().optional(),
  name: z.string().trim().min(1, '请输入用户名'),
  note: z.string().trim().optional(),
  max_online_ips: z.number().int().min(0).max(1000).nullable().optional(),
  online_ip_action: z.enum(['', 'alert', 'reject']).optional(),
  socks_user: z.string().optional(),
  socks_pass: z.string().optional(),
})
export type CreateUserRequest = z.infer<typeof createUserRequestSchema>

export interface UpdateUserSocksCredentialsRequest {
  username?: string
  password?: string
}

export const updateUserRequestSchema = z.object({
  portal_password: z.string().optional(),
  name: z.string().trim().min(1, '用户名不能为空').optional(),
  note: z.string().trim().optional(),
  enabled: z.boolean().optional(),
  max_online_ips: z.number().int().min(0).max(1000).optional(),
  clear_max_online_ips: z.boolean().optional(),
  online_ip_action: z.enum(['', 'alert', 'reject']).optional(),
  sub_entries: z.enum(['direct', 'relay', 'both']).optional(),
  ext_sources_allowed: z.enum(['inherit', 'allow', 'deny']).optional(),
})
export type UpdateUserRequest = z.infer<typeof updateUserRequestSchema>

// ==================== User Access Audit（NF3: GET /api/users/{id}/access） ====================

const accessTimestampSchema = z
  .union([z.number(), z.string()])
  .nullish()
  .transform((v): number => {
    if (typeof v === 'number' && Number.isFinite(v)) {
      return v > 1e12 ? Math.floor(v / 1000) : Math.floor(v)
    }
    if (typeof v === 'string' && v.trim()) {
      const asNum = Number(v)
      if (Number.isFinite(asNum)) {
        return asNum > 1e12 ? Math.floor(asNum / 1000) : Math.floor(asNum)
      }
      const ms = Date.parse(v)
      if (Number.isFinite(ms)) return Math.floor(ms / 1000)
    }
    return 0
  })

export type UserAccessGroupBy = 'domain' | 'none'

export interface UserAccessQueryParams {
  from?: number
  to?: number
  node_id?: number
  keyword?: string
  group_by: UserAccessGroupBy
  limit?: number
  cursor?: string
}

export const userAccessDomainItemSchema = z.object({
  domain: z.string(),
  count: z.number().int().default(0),
  up: z.number().int().default(0),
  down: z.number().int().default(0),
  first: accessTimestampSchema,
  last: accessTimestampSchema,
})
export type UserAccessDomainItem = z.infer<typeof userAccessDomainItemSchema>

export const userAccessEntrySchema = z.object({
  time: accessTimestampSchema,
  node_id: z.number().int().optional().default(0),
  node_name: z.string().optional().default(''),
  inbound: z.string().optional().default(''),
  inbound_name: z.string().optional().default(''),
  user_id: z.number().int().optional().default(0),
  source_kind: z.enum(['visitor', 'relay_server', 'ext_entry', 'unknown']).optional(),
  source_node_id: z.number().int().optional(),
  source_name: z.string().optional(),
  source: z.string().optional().default(''),
  destination: z.string().optional().default(''),
  dest_ip: z.string().optional().default(''),
  network: z.string().optional().default('tcp'),
  protocol: z.string().optional().default(''),
  up: z.number().int().optional().default(0),
  down: z.number().int().optional().default(0),
  duration_ms: z.number().int().optional().default(0),
  rule_id: z.number().int().optional().default(0),
  action: z.string().optional().default(''),
})
export type UserAccessEntry = z.infer<typeof userAccessEntrySchema>

export const userAccessResponseSchema = z.object({
  domains: z
    .array(userAccessDomainItemSchema)
    .nullish()
    .transform((v) => v ?? []),
  entries: z
    .array(userAccessEntrySchema)
    .nullish()
    .transform((v) => v ?? []),
  partial_nodes: z
    .array(z.number().int())
    .nullish()
    .transform((v) => v ?? []),
  truncated: z.boolean().optional().default(false),
  next_cursor: z.string().optional().default(''),
})
export type UserAccessResponse = z.infer<typeof userAccessResponseSchema>
