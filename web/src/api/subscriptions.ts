import { useQuery } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import {
  subscriptionTargetsResponseSchema,
  userSubscriptionSchema,
  type SubscriptionTargetsResponse,
  type UserSubscription,
} from '@/api/types/subscriptions'

export * from '@/api/types/subscriptions'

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
