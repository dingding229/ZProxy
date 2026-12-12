import { apiURL, portalApiURL } from '@/api/http'

export interface ClientErrorPayload {
  level?: 'warn' | 'error'
  component?: string
  message: string
  stack?: string
  url?: string
  request_id?: string
  portal?: boolean
}

const recentSent = new Map<string, number>()
const DEDUP_WINDOW_MS = 60_000
let globalInstalled = false

export function generateClientErrorId(): string {
  const bytes = new Uint8Array(6)
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256)
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

export function isChunkLoadError(err: unknown): boolean {
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err ?? '')
  return (
    /ChunkLoadError/i.test(msg) ||
    /Failed to fetch dynamically imported module/i.test(msg) ||
    /Importing a module script failed/i.test(msg) ||
    /error loading dynamically imported module/i.test(msg) ||
    /Loading CSS chunk/i.test(msg)
  )
}

export function reportClientError(payload: ClientErrorPayload): void {
  if (typeof window === 'undefined') return
  const message = (payload.message ?? '').trim().slice(0, 500)
  if (!message) return
  const component = (payload.component ?? (payload.portal ? 'portal' : 'web')).trim().slice(0, 120)

  const key = `${component}|${message}`
  const now = Date.now()
  const prev = recentSent.get(key)
  if (prev && now - prev < DEDUP_WINDOW_MS) {
    return
  }
  recentSent.set(key, now)
  if (recentSent.size > 100) {
    for (const [k, ts] of recentSent) {
      if (now - ts >= DEDUP_WINDOW_MS) recentSent.delete(k)
    }
  }

  const body = JSON.stringify({
    level: payload.level ?? 'error',
    component,
    message,
    stack: (payload.stack ?? '').slice(0, 4000),
    url: (payload.url ?? window.location.pathname).slice(0, 500),
    request_id: payload.request_id ?? '',
  })

  const endpoint = payload.portal
    ? portalApiURL('api/portal/client-errors')
    : apiURL('api/client-errors')

  try {
    void fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      credentials: 'include',
      keepalive: true,
    }).catch(() => {
      // 上报失败静默忽略，避免递归
    })
  } catch {
    // ignore
  }
}

export function installGlobalErrorHandlers(portal = false): void {
  if (typeof window === 'undefined' || globalInstalled) return
  globalInstalled = true

  window.addEventListener('error', (event: ErrorEvent) => {
    const err = event.error
    const msg = err instanceof Error ? err.message : event.message || 'Uncaught window error'
    const stack = err instanceof Error ? err.stack ?? '' : `${event.filename ?? ''}:${event.lineno ?? 0}:${event.colno ?? 0}`
    reportClientError({
      level: 'error',
      component: portal ? 'portal.window' : 'web.window',
      message: msg,
      stack,
      portal,
    })
  })

  window.addEventListener('unhandledrejection', (event: PromiseRejectionEvent) => {
    const reason = event.reason
    let requestId: string | undefined
    // 普通 401/4xx 接口错误不需要重复当作前端崩溃上报
    if (reason && typeof reason === 'object' && 'name' in reason && (reason as { name: string }).name === 'ApiError') {
      const apiErr = reason as { status?: number; requestId?: unknown }
      const status = apiErr.status ?? 0
      if (status < 500) return
      if (typeof apiErr.requestId === 'string' && apiErr.requestId) {
        requestId = apiErr.requestId
      }
    }
    const msg = reason instanceof Error ? reason.message : String(reason ?? 'Unhandled promise rejection')
    const stack = reason instanceof Error ? reason.stack ?? '' : ''
    reportClientError({
      level: 'error',
      component: portal ? 'portal.promise' : 'web.promise',
      message: msg,
      stack,
      request_id: requestId,
      portal,
    })
  })
}
