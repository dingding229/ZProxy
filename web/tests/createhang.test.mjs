import assert from 'node:assert/strict'
import test from 'node:test'
import {
  CREATE_NODE_TIMEOUT_MS,
  DEFAULT_GET_MAX_RETRIES,
  DEFAULT_GET_TIMEOUT_MS,
  classifyCreateNodeError,
  createCombinedAbortHandle,
  executeRequestWithRetry,
  formatNetworkOrGatewayError,
  isRetryableHttpStatus,
  resolveGetTimeoutPolicy,
} from '../src/lib/requestTimeout.ts'

function createFakeScheduler() {
  let nextId = 1
  const timers = new Map()
  const scheduledDelays = []
  return {
    scheduler: {
      setTimeout(fn, ms) {
        const id = nextId++
        timers.set(id, { fn, ms })
        scheduledDelays.push(ms)
        return id
      },
      clearTimeout(id) {
        timers.delete(id)
      },
    },
    scheduledDelays,
    pendingCount() {
      return timers.size
    },
    flushNext() {
      const first = timers.entries().next()
      if (first.done) return false
      const [id, entry] = first.value
      timers.delete(id)
      entry.fn()
      return true
    },
    async flushUntilDone(maxSteps = 50) {
      for (let i = 0; i < maxSteps; i++) {
        await Promise.resolve()
        await Promise.resolve()
        if (!this.flushNext()) break
      }
      await Promise.resolve()
    },
  }
}

class FakeApiError extends Error {
  constructor(status, code, message) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

test('CREATEHANG: GET timeout aborts and retries up to 2 times with 500ms/1500ms + jitter backoff', async () => {
  assert.equal(DEFAULT_GET_TIMEOUT_MS, 10_000)
  assert.equal(DEFAULT_GET_MAX_RETRIES, 2)

  const fake = createFakeScheduler()
  let attempts = 0

  const promise = executeRequestWithRetry({
    method: 'GET',
    timeoutMs: DEFAULT_GET_TIMEOUT_MS,
    maxRetries: DEFAULT_GET_MAX_RETRIES,
    scheduler: fake.scheduler,
    random: () => 0.5, // jitter = +150ms -> delays 650ms, 1650ms
    createAbortError: () => new FakeApiError(0, 'aborted', '请求已取消'),
    createTimeoutError: () => new FakeApiError(0, 'timeout', '请求超时'),
    isRetryableError: (err) => err instanceof FakeApiError && (err.code === 'timeout' || isRetryableHttpStatus(err.status)),
    runAttempt: (signal) => {
      attempts += 1
      if (attempts < 3) {
        // Hang until aborted by timeout timer
        return new Promise((_, reject) => {
          signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')), { once: true })
        })
      }
      return Promise.resolve({ ok: true, attempt: attempts })
    },
  })

  await fake.flushUntilDone()
  const res = await promise
  assert.deepEqual(res, { ok: true, attempt: 3 })
  assert.equal(attempts, 3)
  // Timers scheduled: 10000 (att 1), 650 (backoff 1), 10000 (att 2), 1650 (backoff 2), 10000 (att 3)
  assert.deepEqual(fake.scheduledDelays, [10_000, 650, 10_000, 1650, 10_000])
  assert.equal(fake.pendingCount(), 0)
})

test('CREATEHANG: GET 522 retries and succeeds on next attempt', async () => {
  const fake = createFakeScheduler()
  let attempts = 0

  const promise = executeRequestWithRetry({
    method: 'GET',
    timeoutMs: 10_000,
    maxRetries: 2,
    scheduler: fake.scheduler,
    random: () => 0,
    createAbortError: () => new FakeApiError(0, 'aborted', '请求已取消'),
    createTimeoutError: () => new FakeApiError(0, 'timeout', '请求超时'),
    isRetryableError: (err) => err instanceof FakeApiError && isRetryableHttpStatus(err.status),
    runAttempt: async () => {
      attempts += 1
      if (attempts === 1) {
        throw new FakeApiError(522, 'http_error', formatNetworkOrGatewayError(522))
      }
      return { nodes: ['ok'] }
    },
  })

  await fake.flushUntilDone()
  const res = await promise
  assert.deepEqual(res, { nodes: ['ok'] })
  assert.equal(attempts, 2)
})

test('CREATEHANG: GET 522 retry exhaustion throws Chinese gateway message', async () => {
  const fake = createFakeScheduler()
  let attempts = 0

  const promise = executeRequestWithRetry({
    method: 'GET',
    timeoutMs: 10_000,
    maxRetries: 2,
    scheduler: fake.scheduler,
    random: () => 0,
    createAbortError: () => new FakeApiError(0, 'aborted', '请求已取消'),
    createTimeoutError: () => new FakeApiError(0, 'timeout', '请求超时'),
    isRetryableError: (err) => err instanceof FakeApiError && isRetryableHttpStatus(err.status),
    runAttempt: async () => {
      attempts += 1
      throw new FakeApiError(522, 'http_error', formatNetworkOrGatewayError(522))
    },
  })

  // Attach catch handler before flushing to avoid unhandled rejection warning
  let caught = null
  const done = promise.catch((e) => {
    caught = e
  })
  await fake.flushUntilDone()
  await done

  assert.equal(attempts, 3)
  assert.ok(caught instanceof FakeApiError)
  assert.equal(caught.status, 522)
  assert.equal(
    caught.message,
    '主控暂时无法连接（CDN 或反向代理连接源站失败，错误 522），请稍后重试',
  )
})

test('CREATEHANG: POST/PUT/DELETE never auto-retry and 4xx/500 GET never retry', async () => {
  for (const method of ['POST', 'PUT', 'DELETE']) {
    const fake = createFakeScheduler()
    let attempts = 0
    await assert.rejects(
      executeRequestWithRetry({
        method,
        timeoutMs: CREATE_NODE_TIMEOUT_MS,
        maxRetries: 2,
        scheduler: fake.scheduler,
        createAbortError: () => new FakeApiError(0, 'aborted', '请求已取消'),
        createTimeoutError: () => new FakeApiError(0, 'timeout', '请求超时'),
        isRetryableError: () => true,
        runAttempt: async () => {
          attempts += 1
          throw new FakeApiError(522, 'http_error', formatNetworkOrGatewayError(522))
        },
      }),
      /522/,
    )
    assert.equal(attempts, 1, `${method} must never auto-retry`)
  }

  for (const status of [400, 401, 403, 404, 409, 500]) {
    assert.equal(isRetryableHttpStatus(status), false, `HTTP ${status} must not be retryable`)
  }
  for (const status of [502, 503, 504, 520, 521, 522, 523, 524]) {
    assert.equal(isRetryableHttpStatus(status), true, `HTTP ${status} must be retryable`)
    assert.ok(formatNetworkOrGatewayError(status)?.includes(String(status)))
  }
})

test('CREATEHANG: external abort (page leave or manual cancel) stops immediately without retrying', async () => {
  const fake = createFakeScheduler()
  const external = new AbortController()
  let attempts = 0

  const promise = executeRequestWithRetry({
    method: 'GET',
    timeoutMs: 10_000,
    maxRetries: 2,
    externalSignal: external.signal,
    scheduler: fake.scheduler,
    createAbortError: () => new FakeApiError(0, 'aborted', '请求已取消'),
    createTimeoutError: () => new FakeApiError(0, 'timeout', '请求超时'),
    isRetryableError: () => true,
    runAttempt: (signal) => {
      attempts += 1
      return new Promise((_, reject) => {
        signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')), { once: true })
      })
    },
  })

  await Promise.resolve()
  external.abort()

  await assert.rejects(promise, (err) => err instanceof FakeApiError && err.code === 'aborted')
  assert.equal(attempts, 1)
  assert.equal(fake.pendingCount(), 0)
})

test('CREATEHANG: resolveGetTimeoutPolicy classifies normal, RPC fanout, remote backup, and streaming paths', () => {
  assert.deepEqual(resolveGetTimeoutPolicy('api/nodes'), { timeoutMs: 10_000, maxRetries: 2 })
  assert.deepEqual(resolveGetTimeoutPolicy('/api/users?page=1'), { timeoutMs: 10_000, maxRetries: 2 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/conns'), { timeoutMs: 15_000, maxRetries: 2 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/nodes/3/conns'), { timeoutMs: 15_000, maxRetries: 2 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/access-stats'), { timeoutMs: 20_000, maxRetries: 2 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/users/5/access'), { timeoutMs: 20_000, maxRetries: 2 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/nodes/3/logs'), { timeoutMs: 20_000, maxRetries: 2 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/backups/remote/files'), { timeoutMs: 30_000, maxRetries: 1 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/backups/a.db/download'), { timeoutMs: 0, maxRetries: 0 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/system/diagnostics.zip'), { timeoutMs: 0, maxRetries: 0 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/users/5/access/export.csv'), { timeoutMs: 0, maxRetries: 0 })
  assert.deepEqual(resolveGetTimeoutPolicy('api/nodes/3/logs/stream'), { timeoutMs: 0, maxRetries: 0 })
})

test('CREATEHANG: combined abort handle and error classification', () => {
  const noTimeout = createCombinedAbortHandle(undefined, undefined)
  assert.equal(noTimeout.signal, undefined)
  noTimeout.cleanup()

  assert.equal(classifyCreateNodeError({ name: 'ApiError', code: 'aborted', status: 0 }), 'aborted')
  assert.equal(classifyCreateNodeError({ name: 'ApiError', code: 'timeout', status: 0 }), 'timeout')
  assert.equal(classifyCreateNodeError({ name: 'ApiError', code: 'http_error', status: 522 }), 'network')
  assert.equal(classifyCreateNodeError({ name: 'ApiError', code: 'conflict', status: 409 }), 'api')
})
