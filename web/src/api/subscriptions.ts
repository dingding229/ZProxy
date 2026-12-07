import { useQuery } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'

export const subTargetInfoSchema = z.object({
  name: z.string(),
  display_name: z.string(),
  implemented: z.boolean(),
})
export type SubTargetInfo = z.infer<typeof subTargetInfoSchema>

export const userSubTargetSchema = subTargetInfoSchema.extend({
  url: z.string(),
})
export type UserSubTarget = z.infer<typeof userSubTargetSchema>

export const subFetchSchema = z.object({
  id: z.number().int(),
  user_id: z.number().int(),
  fetched_at: z.number().int(),
  ip: z.string(),
  user_agent: z.string(),
  target: z.string(),
})
export type SubFetch = z.infer<typeof subFetchSchema>

export const subPreviewNodeSchema = z.object({
  name: z.string(),
  entry: z.string(),
  relay_node: z.string().default(''),
  protocol: z.string(),
  included: z.boolean(),
  reason: z.string().default(''),
})
export type SubPreviewNode = z.infer<typeof subPreviewNodeSchema>

export const userSubscriptionSchema = z.object({
  url: z.string(),
  short_code: z.string().optional().default(''),
  short_url: z.string().optional().default(''),
  disable_long_link: z.boolean().optional().default(false),
  sub_entries: z.enum(['direct', 'relay', 'both']).optional().default('both'),
  targets: z
    .array(userSubTargetSchema)
    .nullish()
    .transform((v) => v ?? []),
  fetches: z
    .array(subFetchSchema)
    .nullish()
    .transform((v) => v ?? []),
  target: z.string().optional(),
  fallback: z.string().optional(),
  nodes: z
    .array(subPreviewNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
  content: z.string().optional(),
})
export type UserSubscription = z.infer<typeof userSubscriptionSchema>

export const subscriptionTargetsResponseSchema = z.object({
  targets: z
    .array(subTargetInfoSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type SubscriptionTargetsResponse = z.infer<typeof subscriptionTargetsResponseSchema>

export const subscriptionKeys = {
  targets: ['subscription', 'targets'] as const,
  user: (userId: number) => ['users', 'subscription', userId] as const,
  userPreview: (userId: number, target: string) =>
    ['users', 'subscription', userId, 'preview', target] as const,
}

export function listSubscriptionTargets(): Promise<SubscriptionTargetsResponse> {
  return requestJSON('api/subscription/targets', subscriptionTargetsResponseSchema)
}

export function getUserSubscription(
  userId: number,
  options?: { preview?: boolean; target?: string },
): Promise<UserSubscription> {
  const qs = new URLSearchParams()
  if (options?.preview) {
    qs.set('preview', '1')
    if (options.target) qs.set('target', options.target)
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/users/${userId}/subscription${suffix}`, userSubscriptionSchema)
}

export function useSubscriptionTargets() {
  return useQuery({
    queryKey: subscriptionKeys.targets,
    queryFn: listSubscriptionTargets,
    staleTime: 5 * 60_000,
  })
}

export function useUserSubscription(
  userId: number,
  options?: { preview?: boolean; target?: string; enabled?: boolean },
) {
  const preview = Boolean(options?.preview)
  const target = options?.target ?? ''
  return useQuery({
    queryKey: preview
      ? subscriptionKeys.userPreview(userId, target || 'uri')
      : subscriptionKeys.user(userId),
    queryFn: () => getUserSubscription(userId, { preview, target: preview ? target : undefined }),
    enabled: (options?.enabled ?? true) && Number.isInteger(userId) && userId > 0,
  })
}
