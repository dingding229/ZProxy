import type { z } from 'zod'

export function getBasePath(): string {
  const pathname = new URL(document.baseURI).pathname
  if (!pathname || pathname === '/') return '/'
  return pathname.replace(/\/+$/, '')
}

export function apiURL(path: string): string {
  const clean = path.replace(/^\/+/, '')
  return new URL(clean, document.baseURI).toString()
}

export class ApiError extends Error {
  status: number
  code: string
  data?: unknown

  constructor(status: number, code: string, message: string, data?: unknown) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.data = data
  }
}

type UnauthorizedHandler = () => void
let onUnauthorized: UnauthorizedHandler | null = null

export function setUnauthorizedHandler(fn: UnauthorizedHandler | null) {
  onUnauthorized = fn
}

export interface RequestOptions extends Omit<RequestInit, 'body'> {
  body?: unknown
  skipAuthRedirect?: boolean
}

export type RequestJSONOptions = RequestOptions

async function fetchParsed(path: string, options: RequestOptions = {}): Promise<unknown> {
  const { body, skipAuthRedirect, headers: initHeaders, ...rest } = options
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

  const res = await fetch(apiURL(path), {
    ...rest,
    method,
    headers,
    body: serializedBody,
    credentials: 'include',
  })

  if (res.status === 401 && !skipAuthRedirect) {
    onUnauthorized?.()
  }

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
        ? (parsed as { error?: { code?: string; message?: string } }).error
        : undefined
    throw new ApiError(
      res.status,
      errObj?.code ?? 'http_error',
      errObj?.message ?? (res.statusText || `HTTP ${res.status}`),
      parsed,
    )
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
  return schema.parse(parsed) as z.output<S>
}
