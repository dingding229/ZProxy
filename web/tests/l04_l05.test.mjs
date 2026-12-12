import assert from 'node:assert/strict'
import test from 'node:test'
import { StatusPoller } from '../src/status/poller.ts'
import { pruneExpandedIds } from '../src/components/nodes/nodeLogsUtils.ts'

test('L04: hung fetch aborts after timeout, releases inflight, and recovers on next poll', async () => {
  let call = 0
  let successes = 0
  let errors = 0
  let abortedFirst = false

  const poller = new StatusPoller({
    timeoutMs: 60,
    isHidden: () => false,
    getNextDelayMs: () => 40,
    fetchOnce: (signal) => {
      call++
      if (call === 1) {
        return new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => {
            abortedFirst = true
            reject(new Error('aborted'))
          })
        })
      }
      return Promise.resolve({ ok: true })
    },
    onSuccess: () => {
      successes++
    },
    onError: () => {
      errors++
    },
  })

  await poller.pollOnce()
  assert.equal(abortedFirst, true, 'first hung fetch should be aborted by timeout')
  assert.equal(errors, 1, 'timeout should invoke onError')
  assert.equal(poller.isInflight, false, 'inflight must be released after timeout')

  // 等待调度下一轮并恢复成功
  await new Promise((r) => setTimeout(r, 120))
  poller.stop(true)
  assert.ok(successes >= 1, `expected recovery on subsequent poll, got successes=${successes}`)
})

test('L04: manualRetry and visibilitychange recover while a request is hanging', async () => {
  let call = 0
  let successes = 0
  let hidden = false
  const abortedCalls = []

  const poller = new StatusPoller({
    timeoutMs: 5000,
    isHidden: () => hidden,
    getNextDelayMs: () => 5000,
    fetchOnce: (signal) => {
      const id = ++call
      if (id === 1 || id === 3) {
        return new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => {
            abortedCalls.push(id)
            reject(new Error('aborted'))
          })
        })
      }
      return Promise.resolve({ ok: id })
    },
    onSuccess: () => {
      successes++
    },
    onError: () => {},
  })

  // 启动挂起请求 #1
  const p1 = poller.pollOnce()
  assert.equal(poller.isInflight, true)

  // 手动重试应立即中止 #1 并恢复为 #2
  poller.manualRetry()
  await p1
  await new Promise((r) => setTimeout(r, 30))
  assert.ok(abortedCalls.includes(1), 'manualRetry must abort hung request #1')
  assert.equal(successes, 1, 'manualRetry must recover with request #2')
  assert.equal(poller.isInflight, false)

  // 启动挂起请求 #3，然后隐藏再重新显示标签页，应中止 #3 并恢复为 #4
  const p3 = poller.pollOnce()
  assert.equal(poller.isInflight, true)
  hidden = true
  poller.handleVisibilityChange()
  assert.equal(poller.isInflight, false, 'hiding tab must release inflight')
  hidden = false
  poller.handleVisibilityChange()
  await p3
  await new Promise((r) => setTimeout(r, 30))
  poller.stop(true)
  assert.ok(abortedCalls.includes(3), 'visibilitychange must abort hung request #3')
  assert.equal(successes, 2, 'visibilitychange re-show must recover with request #4')
})

test('L05: pruneExpandedIds evicts dropped line IDs and keeps retained ones', () => {
  const expanded = new Set([1, 2, 5, 10])
  const kept = [{ id: 5 }, { id: 6 }, { id: 7 }, { id: 10 }]
  const next = pruneExpandedIds(expanded, kept)

  assert.deepEqual([...next].sort((a, b) => a - b), [5, 10])

  // 无淘汰时返回原引用，避免无谓重渲染
  const unchanged = pruneExpandedIds(next, kept)
  assert.equal(unchanged, next)

  // 清空日志时同步清空展开集合
  const emptied = pruneExpandedIds(next, [])
  assert.equal(emptied.size, 0)
})
