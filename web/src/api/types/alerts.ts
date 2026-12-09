import { z } from 'zod'

export const alertChannelTypeSchema = z.enum(['telegram', 'webhook'])
export type AlertChannelType = z.infer<typeof alertChannelTypeSchema>

export const alertChannelSchema = z.object({
  id: z.number(),
  name: z.string(),
  type: alertChannelTypeSchema,
  enabled: z.boolean(),
  config: z.record(z.string(), z.unknown()),
  has_secret: z.boolean(),
  secret_masked: z.string(),
  needs_reentry: z.boolean(),
  created_at: z.number(),
  updated_at: z.number(),
})
export type AlertChannel = z.infer<typeof alertChannelSchema>

export const alertChannelsListResponseSchema = z.object({
  channels: z.array(alertChannelSchema),
})

export const alertChannelInputSchema = z.object({
  name: z.string(),
  type: alertChannelTypeSchema,
  enabled: z.boolean().optional(),
  config: z.record(z.string(), z.unknown()),
  secret: z.string().optional(),
  clear_secret: z.boolean().optional(),
})
export type AlertChannelInput = z.infer<typeof alertChannelInputSchema>

export const alertTestResultSchema = z.object({
  ok: z.boolean(),
  status: z.string(),
  attempts: z.number(),
  error: z.string().optional(),
})
export type AlertTestResult = z.infer<typeof alertTestResultSchema>

export const alertRuleSchema = z.object({
  event_type: z.string(),
  category: z.string(),
  label: z.string(),
  description: z.string(),
  is_recovery: z.boolean(),
  threshold_kind: z.string(),
  enabled: z.boolean(),
  channel_ids: z.array(z.number()),
  threshold: z.record(z.string(), z.unknown()),
  cooldown_minutes: z.number(),
  updated_at: z.number(),
})
export type AlertRule = z.infer<typeof alertRuleSchema>

export const alertRulesListResponseSchema = z.object({
  rules: z.array(alertRuleSchema),
})

export interface AlertRuleUpdateInput {
  enabled?: boolean
  channel_ids?: number[]
  threshold?: Record<string, unknown>
  cooldown_minutes?: number
}

export const alertDeliverySchema = z.object({
  id: z.number(),
  event_type: z.string(),
  severity: z.string(),
  subject_kind: z.string(),
  subject_id: z.string(),
  subject_name: z.string(),
  message: z.string(),
  payload_json: z.unknown().optional(),
  dedup_key: z.string(),
  channel_id: z.number(),
  channel_name: z.string(),
  channel_type: z.string(),
  status: z.string(),
  attempts: z.number(),
  error: z.string(),
  created_at: z.number(),
})
export type AlertDelivery = z.infer<typeof alertDeliverySchema>

export const alertDeliveriesListResponseSchema = z.object({
  deliveries: z.array(alertDeliverySchema),
  total: z.number(),
})
export type AlertDeliveriesListResponse = z.infer<typeof alertDeliveriesListResponseSchema>
