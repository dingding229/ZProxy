import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'
import {
  alertChannelSchema,
  alertChannelsListResponseSchema,
  alertDeliveriesListResponseSchema,
  alertRuleSchema,
  alertRulesListResponseSchema,
  alertTestResultSchema,
  type AlertChannel,
  type AlertChannelInput,
  type AlertDeliveriesListResponse,
  type AlertRule,
  type AlertRuleUpdateInput,
  type AlertTestResult,
} from '@/api/types/alerts'

export * from '@/api/types/alerts'

export const alertsKeys = {
  channels: ['alerts', 'channels'] as const,
  rules: ['alerts', 'rules'] as const,
  deliveries: (params: { event_type?: string; status?: string; limit?: number; offset?: number }) =>
    ['alerts', 'deliveries', params] as const,
}

export function listAlertChannels(): Promise<AlertChannel[]> {
  return requestJSON('api/alerts/channels', alertChannelsListResponseSchema).then((r) => r.channels)
}

export function createAlertChannel(req: AlertChannelInput): Promise<AlertChannel> {
  return requestJSON('api/alerts/channels', alertChannelSchema, {
    method: 'POST',
    body: req,
  })
}

export function updateAlertChannel(id: number, req: AlertChannelInput): Promise<AlertChannel> {
  return requestJSON(`api/alerts/channels/${id}`, alertChannelSchema, {
    method: 'PUT',
    body: req,
  })
}

export function deleteAlertChannel(id: number): Promise<OkResponse> {
  return requestJSON(`api/alerts/channels/${id}`, okResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function testAlertChannel(id: number): Promise<AlertTestResult> {
  return requestJSON(`api/alerts/channels/${id}/test`, alertTestResultSchema, {
    method: 'POST',
    body: {},
  })
}

export function listAlertRules(): Promise<AlertRule[]> {
  return requestJSON('api/alerts/rules', alertRulesListResponseSchema).then((r) => r.rules)
}

export function updateAlertRule(eventType: string, req: AlertRuleUpdateInput): Promise<AlertRule> {
  return requestJSON(`api/alerts/rules/${encodeURIComponent(eventType)}`, alertRuleSchema, {
    method: 'PUT',
    body: req,
  })
}

export function listAlertDeliveries(params: {
  event_type?: string
  status?: string
  limit?: number
  offset?: number
}): Promise<AlertDeliveriesListResponse> {
  const sp = new URLSearchParams()
  if (params.event_type) sp.set('event_type', params.event_type)
  if (params.status) sp.set('status', params.status)
  if (params.limit) sp.set('limit', String(params.limit))
  if (params.offset) sp.set('offset', String(params.offset))
  const qs = sp.toString()
  return requestJSON(
    `api/alerts/deliveries${qs ? `?${qs}` : ''}`,
    alertDeliveriesListResponseSchema,
  )
}

export function useAlertChannels() {
  return useQuery({
    queryKey: alertsKeys.channels,
    queryFn: listAlertChannels,
  })
}

export function useCreateAlertChannel() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: createAlertChannel,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: alertsKeys.channels })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateAlertChannel() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, req }: { id: number; req: AlertChannelInput }) =>
      updateAlertChannel(id, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: alertsKeys.channels })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteAlertChannel() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: deleteAlertChannel,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: alertsKeys.channels })
      void qc.invalidateQueries({ queryKey: alertsKeys.rules })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useTestAlertChannel() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: testAlertChannel,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['alerts', 'deliveries'] })
    },
  })
}

export function useAlertRules() {
  return useQuery({
    queryKey: alertsKeys.rules,
    queryFn: listAlertRules,
  })
}

export function useUpdateAlertRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ eventType, req }: { eventType: string; req: AlertRuleUpdateInput }) =>
      updateAlertRule(eventType, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: alertsKeys.rules })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useAlertDeliveries(params: {
  event_type?: string
  status?: string
  limit?: number
  offset?: number
}) {
  return useQuery({
    queryKey: alertsKeys.deliveries(params),
    queryFn: () => listAlertDeliveries(params),
  })
}
