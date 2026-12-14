import { z } from 'zod'

// ==================== V9B 在线 IP / 设备数限制 ====================

export const onlineIPActionSchema = z.enum(['alert', 'reject'])
export type OnlineIPAction = z.infer<typeof onlineIPActionSchema>

export const onlineIPNodeRefSchema = z.object({
  id: z.number().int(),
  name: z.string().default(''),
})

export const userOnlineIPSchema = z.object({
  ip: z.string(),
  country: z.string().optional().default(''),
  country_code: z.string().optional().default(''),
  region: z.string().optional().default(''),
  city: z.string().optional().default(''),
  isp: z.string().optional().default(''),
  nodes: z
    .array(onlineIPNodeRefSchema)
    .nullish()
    .transform((v) => v ?? []),
  first_seen: z.number().int().optional().default(0),
  last_seen: z.number().int().optional().default(0),
  kicked_until: z.number().int().optional().default(0),
})
export type UserOnlineIP = z.infer<typeof userOnlineIPSchema>

export const userOnlineIPsResponseSchema = z.object({
  ips: z
    .array(userOnlineIPSchema)
    .nullish()
    .transform((v) => v ?? []),
  max_online_ips: z.number().int().nullable().optional(),
  effective_max_online_ips: z.number().int().optional().default(0),
  online_ip_action: z.string().optional().default(''),
  effective_online_ip_action: z.string().optional().default('alert'),
  online_window_sec: z.number().int().optional().default(300),
})
export type UserOnlineIPsResponse = z.infer<typeof userOnlineIPsResponseSchema>

export const kickUserOnlineIPResponseSchema = z.object({
  ok: z.boolean().default(true),
  ip: z.string(),
  duration_sec: z.number().int(),
})

// ==================== V9C 访问控制规则 ====================

export const accessRuleMatchTypeSchema = z.enum([
  'domain',
  'domain_suffix',
  'domain_keyword',
  'domain_regex',
  'ip_cidr',
  'port',
  'protocol',
])
export type AccessRuleMatchType = z.infer<typeof accessRuleMatchTypeSchema>

export const accessRuleActionSchema = z.enum(['block', 'log'])
export type AccessRuleAction = z.infer<typeof accessRuleActionSchema>

export const accessRuleScopeTypeSchema = z.enum(['global', 'plan', 'user'])
export type AccessRuleScopeType = z.infer<typeof accessRuleScopeTypeSchema>

export const accessRuleSchema = z.object({
  id: z.number().int(),
  name: z.string().default(''),
  match_type: accessRuleMatchTypeSchema,
  pattern: z.string(),
  action: accessRuleActionSchema,
  scope_type: accessRuleScopeTypeSchema,
  scope_id: z.number().int().default(0),
  priority: z.number().int().default(100),
  enabled: z.boolean().default(true),
  remark: z.string().default(''),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type AccessRule = z.infer<typeof accessRuleSchema>

export const unsupportedRegexNodeSchema = z.object({
  id: z.number().int(),
  name: z.string().default(''),
  agent_version: z.string().default(''),
  online: z.boolean().default(false),
})
export type UnsupportedRegexNode = z.infer<typeof unsupportedRegexNodeSchema>

export const accessRulesListResponseSchema = z.object({
  rules: z
    .array(accessRuleSchema)
    .nullish()
    .transform((v) => v ?? []),
  unsupported_regex_nodes: z
    .array(unsupportedRegexNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export const accessRuleTestResponseSchema = z.object({
  matched: z.boolean(),
  rule: accessRuleSchema.nullable().optional(),
})
export type AccessRuleTestResponse = z.infer<typeof accessRuleTestResponseSchema>

export interface SaveAccessRuleRequest {
  name?: string
  match_type: AccessRuleMatchType
  pattern: string
  action: AccessRuleAction
  scope_type: AccessRuleScopeType
  scope_id: number
  priority?: number
  enabled?: boolean
  remark?: string
}
