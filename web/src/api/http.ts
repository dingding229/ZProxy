import type { z } from 'zod'
import { reportClientError } from '@/lib/errorReporter'

const KNOWN_SPA_SEGMENTS = new Set([
  'login',
  'nodes',
  'logs',
  'audit',
  'users',
  'inbounds',
  'forwards',
  'traffic',
  'connections',
  'probes',
  'certificates',
  'routing',
  'access-rules',
  'history',
  'plans',
  'sub-nodes',
  'settings',
  'portal',
])

const CUSTOM_ADMIN_SEG_RE = /^[A-Za-z0-9_-]{4,64}$/

export interface InjectedAppMeta {
  app: 'portal' | 'admin'
  prefix: string
}

/**
 * 读取主控在 SPA 首页 `<head>` 注入的应用标识（IPLIST1 §1.1）：
 * `<meta name="zproxy-app" content="portal|admin" data-prefix="/...">`
 * 有标记时以此为准，不再通过路径猜；无标记（如 Vite 开发环境）返回 null。
 */
export function getInjectedAppMeta(): InjectedAppMeta | null {
  if (typeof document === 'undefined') return null
  const el = document.querySelector('meta[name="zproxy-app"]')
  if (!el) return null
  const content = (el.getAttribute('content') ?? '').trim().toLowerCase()
  if (content !== 'portal' && content !== 'admin') return null
  const rawPrefix = (el.getAttribute('data-prefix') ?? '').trim()
  const norm = rawPrefix.replace(/\/+$/, '')
  if (!norm || norm === '/') return null
  const prefix = norm.startsWith('/') ? norm : `/${norm}`
  return { app: content, prefix }
}

export function getBasePath(): string {
  const pathname = new URL(document.baseURI).pathname
  if (!pathname || pathname === '/') return '/'
  return pathname.replace(/\/+$/, '')
}

export function joinPaths(base: string, suffix: string): string {
  const b = base.replace(/^\/+|\/+$/g, '')
  const s = suffix.replace(/^\/+|\/+$/g, '')
  if (!b && !s) return '/'
  if (!b) return `/${s}`
  if (!s) return `/${b}`
  return `/${b}/${s}`
}

/**
 * 从当前浏览器路径探测自定义后台路径段（V9H）。
 * 例如 base_path="/zproxy"、pathname="/zproxy/my-admin/nodes" 时返回 "/my-admin"；
 * 处于根路径或已知路由下时返回 ""。
 */
export function detectCustomAdminSegment(): string {
  const meta = getInjectedAppMeta()
  if (meta) {
    return meta.prefix
  }
  const base = getBasePath()
  let rel = window.location.pathname
  if (base !== '/') {
    if (rel === base) {
      rel = '/'
    } else if (rel.startsWith(`${base}/`)) {
      rel = rel.slice(base.length)
    }
  }
  const seg = rel.replace(/^\/+/, '').split('/')[0] ?? ''
  if (!seg || KNOWN_SPA_SEGMENTS.has(seg.toLowerCase())) {
    return ''
  }
  if (!CUSTOM_ADMIN_SEG_RE.test(seg)) {
    return ''
  }
  return `/${seg}`
}

let cachedAdminBasePath: string | null = null

export function getAdminBasePath(): string {
  if (cachedAdminBasePath === null) {
    const base = getBasePath()
    const customSeg = detectCustomAdminSegment()
    cachedAdminBasePath = customSeg ? joinPaths(base, customSeg) : base
  }
  return cachedAdminBasePath
}

export function apiURL(path: string): string {
  const clean = path.replace(/^\/+/, '')
  const prefix = getAdminBasePath()
  const baseHref =
    prefix === '/' ? `${window.location.origin}/` : `${window.location.origin}${prefix}/`
  return new URL(clean, baseHref).toString()
}

export function portalApiURL(path: string): string {
  const clean = path.replace(/^\/+/, '')
  const meta = getInjectedAppMeta()
  if (meta?.app === 'portal') {
    const prefix = joinPaths(getBasePath(), meta.prefix)
    const baseHref =
      prefix === '/' ? `${window.location.origin}/` : `${window.location.origin}${prefix}/`
    return new URL(clean, baseHref).toString()
  }
  return new URL(clean, document.baseURI).toString()
}

export class ApiError extends Error {
  status: number
  code: string
  requestId?: string
  data?: unknown

  constructor(status: number, code: string, message: string, data?: unknown, requestId?: string) {
    const finalMsg =
      status >= 500 && requestId && !message.includes(requestId)
        ? `${message}（错误编号 ${requestId}）`
        : message
    super(finalMsg)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.requestId = requestId
    this.data = data
  }
}

type UnauthorizedHandler = () => void
let onUnauthorized: UnauthorizedHandler | null = null
let onPortalUnauthorized: UnauthorizedHandler | null = null

export function setUnauthorizedHandler(fn: UnauthorizedHandler | null) {
  onUnauthorized = fn
}

export function setPortalUnauthorizedHandler(fn: UnauthorizedHandler | null) {
  onPortalUnauthorized = fn
}

export function notifyUnauthorized() {
  onUnauthorized?.()
}

export interface RequestOptions extends Omit<RequestInit, 'body'> {
  body?: unknown
  skipAuthRedirect?: boolean
  portal?: boolean
}

export type RequestJSONOptions = RequestOptions

/** 业务校验类 401（旧密码错误、验证码错误等），不代表会话过期，不应触发退出登录跳转。 */
const NON_SESSION_401_CODES = new Set([
  'invalid_credentials',
  'invalid_password',
  'invalid_totp',
  'invalid_pending_token',
])

async function fetchParsed(path: string, options: RequestOptions = {}): Promise<unknown> {
  const { body, skipAuthRedirect, portal, headers: initHeaders, ...rest } = options
  const headers = new Headers(initHeaders)
  const method = (rest.method ?? 'GET').toUpperCase()

  let serializedBody: string | undefined
  if (body !== undefined) {
    serializedBody = typeof body === 'string' ? body : JSON.stringify(body)
    if (!headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
  } else if ((method === 'POST' || method === 'PUT' || method === 'DELETE') && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const url = portal ? portalApiURL(path) : apiURL(path)
  const res = await fetch(url, {
    ...rest,
    method,
    headers,
    body: serializedBody,
    credentials: 'include',
  })

  const text = await res.text()
  let parsed: unknown = null
  if (text) {
    try {
      parsed = JSON.parse(text)
    } catch {
      parsed = null
    }
  }

  if (!res.ok) {
    const errObj =
      parsed && typeof parsed === 'object' && 'error' in parsed
        ? (parsed as { error?: { code?: string; message?: string; request_id?: string } }).error
        : undefined
    const errCode = errObj?.code ?? 'http_error'
    if (res.status === 401 && !skipAuthRedirect && !NON_SESSION_401_CODES.has(errCode)) {
      if (portal) {
        onPortalUnauthorized?.()
      } else {
        onUnauthorized?.()
      }
    }
    const reqId = errObj?.request_id || res.headers.get('X-Request-Id') || undefined
    let fallbackMsg = errObj?.message
    if (!fallbackMsg) {
      if (res.status === 429) {
        const retryAfter = Number(res.headers.get('Retry-After'))
        fallbackMsg =
          Number.isFinite(retryAfter) && retryAfter > 0
            ? `请求过于频繁，请 ${Math.ceil(retryAfter)} 秒后再试`
            : '请求过于频繁，请稍后再试'
      } else if (res.status === 403) {
        fallbackMsg = '没有权限执行此操作或请求被安全策略拦截'
      } else {
        fallbackMsg = res.statusText || `HTTP ${res.status}`
      }
    }
    throw new ApiError(res.status, errCode, fallbackMsg, parsed, reqId)
  }

  return parsed
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  return (await fetchParsed(path, options)) as T
}

export async function requestJSON<S extends z.ZodType>(
  path: string,
  schema: S,
  options: RequestJSONOptions = {},
): Promise<z.output<S>> {
  const parsed = await fetchParsed(path, options)
  try {
    return schema.parse(parsed) as z.output<S>
  } catch (err) {
    const cleanPath = path.split('?')[0]
    reportClientError({
      level: 'warn',
      component: 'zod.validate',
      message: `API 响应结构校验失败: ${cleanPath}`,
      stack: err instanceof Error ? err.message : '',
      portal: options.portal,
    })
    throw err
  }
}
