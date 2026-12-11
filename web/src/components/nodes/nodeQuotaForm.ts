import type { NodeQuotaAction, NodeQuotaMode, NodeQuotaPatch } from '@/api/nodes'

const GIB = 1024 ** 3
const MAX_QUOTA_GIB = 1048576 // 1 PiB（JS 安全整数内）

export interface NodeQuotaFormState {
  quotaGiB: string
  resetDay: string
  mode: NodeQuotaMode
  calibGiB: string
  action: NodeQuotaAction
  renewPrice: string
  renewDate: string
}

export function defaultQuotaFormState(init?: {
  quota_bytes?: number
  quota_reset_day?: number
  quota_mode?: string
  quota_calib_bytes?: number
  quota_action?: string
  renew_price?: string
  renew_at?: number
}): NodeQuotaFormState {
  const bytes = init?.quota_bytes ?? 0
  const calib = init?.quota_calib_bytes ?? 0
  const renewAt = init?.renew_at ?? 0
  let renewDate = ''
  if (renewAt > 0) {
    const d = new Date(renewAt * 1000)
    const pad = (n: number) => String(n).padStart(2, '0')
    renewDate = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
  }
  const modeRaw = (init?.quota_mode ?? 'both') as NodeQuotaMode
  const mode: NodeQuotaMode =
    modeRaw === 'max' || modeRaw === 'up' || modeRaw === 'down' ? modeRaw : 'both'
  const actRaw = (init?.quota_action ?? 'none') as NodeQuotaAction
  const action: NodeQuotaAction = actRaw === 'disable_inbounds' ? 'disable_inbounds' : 'none'

  return {
    quotaGiB: bytes > 0 ? String(Number((bytes / GIB).toFixed(2))) : '',
    resetDay: String(init?.quota_reset_day && init.quota_reset_day >= 1 ? init.quota_reset_day : 1),
    mode,
    calibGiB: calib !== 0 ? String(Number((calib / GIB).toFixed(2))) : '',
    action,
    renewPrice: init?.renew_price ?? '',
    renewDate,
  }
}

export function quotaFormToPatch(st: NodeQuotaFormState): NodeQuotaPatch {
  const qNum = Number(st.quotaGiB.trim() || '0')
  const cNum = Number(st.calibGiB.trim() || '0')
  const rDay = Math.min(31, Math.max(1, Math.floor(Number(st.resetDay) || 1)))
  const renewAt = st.renewDate
    ? Math.floor(new Date(`${st.renewDate}T00:00:00`).getTime() / 1000)
    : 0
  const clampedQ = Number.isFinite(qNum) && qNum > 0 ? Math.min(qNum, MAX_QUOTA_GIB) : 0
  const clampedC = Number.isFinite(cNum) ? Math.max(-MAX_QUOTA_GIB, Math.min(cNum, MAX_QUOTA_GIB)) : 0
  return {
    quota_bytes: Math.round(clampedQ * GIB),
    quota_reset_day: rDay,
    quota_mode: st.mode,
    quota_calib_bytes: Math.round(clampedC * GIB),
    quota_action: st.action,
    renew_price: st.renewPrice.trim(),
    renew_at: Number.isFinite(renewAt) && renewAt > 0 ? renewAt : 0,
  }
}
