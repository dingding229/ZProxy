export const CREATE_NODE_TIMEOUT_MS = 20_000
export const DEFAULT_GET_TIMEOUT_MS = 10_000
export const DEFAULT_GET_MAX_RETRIES = 2
export const DEFAULT_GET_RETRY_DELAYS_MS = [500, 1500] as const
export const DEFAULT_GET_RETRY_JITTER_MS = 300
export const SLOW_LOAD_HINT_DELAY_MS = 5_000

export interface RetryScheduler<T = ReturnType<typeof setTimeout>> {
  setTimeout: (fn: () => void, ms: number) => T
  clearTimeout: (id: T) => void
}

const defaultScheduler: RetryScheduler = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id),
}

export interface GetTimeoutPolicy {
  /** 单次请求超时（毫秒）；0 表示不设超时。 */
  timeoutMs: number
  /** 失败后最多自动重试次数；0 表示不重试。 */
  maxRetries: number
}

/**
 * 按接口路径决定 GET 请求的超时与重试策略：
 * - 下载/导出/流式接口排除（不设超时、不重试）；
 * - 跨节点 RPC 扇出与远端存储列举使用更长上限；
 * - 其余普通 GET 统一 10s 超时 + 最多重试 2 次。
 */
export function resolveGetTimeoutPolicy(rawPath: string): GetTimeoutPolicy {
  const clean = rawPath.split('?')[0].replace(/^\/+/, '')

  if (
    clean.endsWith('/download') ||
    clean.endsWith('/diagnostics.zip') ||
    clean.endsWith('/export.csv') ||
    clean.endsWith('/logs/stream')
  ) {
    return { timeoutMs: 0, maxRetries: 0 }
  }

  if (clean === 'api/backups/remote/files') {
    return { timeoutMs: 30_000, maxRetries: 1 }
  }

  if (
    clean === 'api/access-stats' ||
    /^api\/users\/\d+\/access$/.test(clean) ||
    /^api\/nodes\/\d+\/logs$/.test(clean)
  ) {
    return { timeoutMs: 20_000, maxRetries: DEFAULT_GET_MAX_RETRIES }
  }

  if (clean === 'api/conns' || /^api\/nodes\/\d+\/conns$/.test(clean)) {
    return { timeoutMs: 15_000, maxRetries: DEFAULT_GET_MAX_RETRIES }
  }

  return { timeoutMs: DEFAULT_GET_TIMEOUT_MS, maxRetries: DEFAULT_GET_MAX_RETRIES }
}

export function isRetryableHttpStatus(status: number): boolean {
  return status === 502 || status === 503 || status === 504 || (status >= 520 && status <= 524)
}

/**
 * 为网关/CDN 网络类 HTTP 状态码生成友好的中文提示，避免把 CDN 返回的 HTML 或英文 statusText 展示给用户。
 */
export function formatNetworkOrGatewayError(status: number): string | null {
  if (status >= 520 && status <= 524) {
    return `主控暂时无法连接（CDN 或反向代理连接源站失败，错误 ${status}），请稍后重试`
  }
  if (status === 502) {
    return '主控暂时无法连接（反向代理或网关错误，错误 502），请稍后重试'
  }
  if (status === 503) {
    return '主控服务暂时不可用（错误 503），请稍后重试'
  }
  if (status === 504) {
    return '主控响应超时（网关超时，错误 504），请稍后重试'
  }
  return null
}

export function computeRetryDelayMs(attemptIndex: number, randomFn: () => number = Math.random): number {
  const base = DEFAULT_GET_RETRY_DELAYS_MS[attemptIndex] ?? DEFAULT_GET_RETRY_DELAYS_MS[DEFAULT_GET_RETRY_DELAYS_MS.length - 1]
  const r = Math.max(0, Math.min(0.999999, randomFn()))
  return base + Math.floor(r * DEFAULT_GET_RETRY_JITTER_MS)
}

export interface CombinedAbortHandle {
  signal: AbortSignal | undefined
  isTimedOut: () => boolean
  isExternalAborted: () => boolean
  cleanup: () => void
}

/**
 * Combines an optional caller AbortSignal with an optional timeout (ms).
 * When timeoutMs is unset or <= 0, leaves default fetch behavior untouched.
 */
export function createCombinedAbortHandle<T = ReturnType<typeof setTimeout>>(
  externalSignal?: AbortSignal | null,
  timeoutMs?: number,
  scheduler: RetryScheduler<T> = defaultScheduler as unknown as RetryScheduler<T>,
): CombinedAbortHandle {
  const hasTimeout = typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
  if (!hasTimeout) {
    return {
      signal: externalSignal ?? undefined,
      isTimedOut: () => false,
      isExternalAborted: () => Boolean(externalSignal?.aborted),
      cleanup: () => {},
    }
  }

  const controller = new AbortController()
  let timedOut = false

  const onExternalAbort = () => {
    controller.abort(externalSignal?.reason)
  }

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason)
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true })
    }
  }

  let timer: T | null = null
  if (!controller.signal.aborted) {
    timer = scheduler.setTimeout(() => {
      timer = null
      timedOut = true
      controller.abort()
    }, timeoutMs)
  }

  return {
    signal: controller.signal,
    isTimedOut: () => timedOut,
    isExternalAborted: () => Boolean(externalSignal?.aborted),
    cleanup: () => {
      if (timer !== null) {
        scheduler.clearTimeout(timer)
        timer = null
      }
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort)
      }
    },
  }
}

export function waitRetryDelay<T = ReturnType<typeof setTimeout>>(
  delayMs: number,
  signal?: AbortSignal | null,
  scheduler: RetryScheduler<T> = defaultScheduler as unknown as RetryScheduler<T>,
): Promise<boolean> {
  if (signal?.aborted) {
    return Promise.resolve(false)
  }
  return new Promise((resolve) => {
    let done = false
    let timer: T | null = null
    const finish = (ok: boolean) => {
      if (done) return
      done = true
      if (timer !== null) {
        scheduler.clearTimeout(timer)
        timer = null
      }
      if (signal) {
        signal.removeEventListener('abort', onAbort)
      }
      resolve(ok)
    }
    const onAbort = () => finish(false)
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true })
    }
    timer = scheduler.setTimeout(() => finish(true), Math.max(0, delayMs))
  })
}

export interface RetryExecutionOptions<R, TTimer = ReturnType<typeof setTimeout>> {
  method: string
  timeoutMs?: number
  maxRetries?: number
  externalSignal?: AbortSignal | null
  runAttempt: (signal: AbortSignal | undefined, attempt: number) => Promise<R>
  isRetryableError: (err: unknown) => boolean
  createAbortError: () => Error
  createTimeoutError: () => Error
  random?: () => number
  scheduler?: RetryScheduler<TTimer>
}

/**
 * 执行带可选超时与 GET 退避重试的请求：
 * - 仅 GET 允许重试，POST/PUT/DELETE/PATCH 永不自动重试；
 * - 页面离开（externalSignal 中止）时立即中止且不再重试。
 */
export async function executeRequestWithRetry<R, TTimer = ReturnType<typeof setTimeout>>(
  opts: RetryExecutionOptions<R, TTimer>,
): Promise<R> {
  const method = opts.method.toUpperCase()
  const maxRetries = method === 'GET' ? Math.max(0, opts.maxRetries ?? 0) : 0
  const scheduler = (opts.scheduler ?? defaultScheduler) as unknown as RetryScheduler<TTimer>
  const randomFn = opts.random ?? Math.random

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    if (opts.externalSignal?.aborted) {
      throw opts.createAbortError()
    }
    const abortHandle = createCombinedAbortHandle(opts.externalSignal, opts.timeoutMs, scheduler)
    try {
      return await opts.runAttempt(abortHandle.signal, attempt)
    } catch (err) {
      let normalized: unknown = err
      if (abortHandle.isTimedOut()) {
        normalized = opts.createTimeoutError()
      } else if (abortHandle.isExternalAborted() || (err instanceof DOMException && err.name === 'AbortError')) {
        throw opts.createAbortError()
      }

      const canRetry =
        method === 'GET' &&
        attempt < maxRetries &&
        !opts.externalSignal?.aborted &&
        opts.isRetryableError(normalized)

      if (!canRetry) {
        throw normalized
      }

      const delayMs = computeRetryDelayMs(attempt, randomFn)
      const waited = await waitRetryDelay(delayMs, opts.externalSignal, scheduler)
      if (!waited) {
        throw opts.createAbortError()
      }
    } finally {
      abortHandle.cleanup()
    }
  }

  throw opts.createAbortError()
}

export type CreateNodeErrorKind = 'aborted' | 'timeout' | 'network' | 'api'

export function classifyCreateNodeError(err: unknown): CreateNodeErrorKind {
  if (err && typeof err === 'object' && 'name' in err && (err as { name?: string }).name === 'ApiError') {
    const code = 'code' in err ? String((err as { code?: unknown }).code ?? '') : ''
    const status = 'status' in err ? Number((err as { status?: unknown }).status ?? 0) : 0
    if (code === 'aborted') return 'aborted'
    if (code === 'timeout' || status === 504) return 'timeout'
    if (code === 'network_error' || status === 502 || status === 503 || (status >= 520 && status <= 524)) {
      return 'network'
    }
    return 'api'
  }
  if (err && typeof err === 'object' && 'name' in err && (err as { name?: string }).name === 'AbortError') {
    return 'aborted'
  }
  return 'network'
}
