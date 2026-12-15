import assert from 'node:assert/strict'
import test from 'node:test'
import {
  NODE_ONLINE_AUTO_CLOSE_DELAY_MS,
  createNodeOnlineWaitController,
} from '../src/lib/nodeOnlineWait.ts'

function createFakeScheduler() {
  let nextId = 1
  const timers = new Map()
  return {
    scheduler: {
      setTimeout(fn, ms) {
        const id = nextId++
        timers.set(id, { fn, ms })
        return id
      },
      clearTimeout(id) {
        timers.delete(id)
      },
    },
    pendingCount() {
      return timers.size
    },
    pendingDelays() {
      return [...timers.values()].map((t) => t.ms)
    },
    flushAll() {
      const entries = [...timers.entries()]
      timers.clear()
      for (const [, entry] of entries) {
        entry.fn()
      }
    },
  }
}

test('NODEWAIT: stays open while offline or uncreated', () => {
  const fake = createFakeScheduler()
  const detected = []
  const closed = []
  const ctrl = createNodeOnlineWaitController(
    {
      onOnlineDetected: (node) => detected.push(node),
      onAutoClose: (node) => closed.push(node),
    },
    { scheduler: fake.scheduler },
  )

  // Dialog open before node creation
  ctrl.sync({ open: true, node: null, online: false })
  assert.equal(fake.pendingCount(), 0)
  assert.equal(ctrl.hasPendingTimer(), false)

  // Created node still offline (including repeated polls / query errors)
  ctrl.sync({ open: true, node: { id: 10, name: '东京-1' }, online: false })
  ctrl.sync({ open: true, node: { id: 10, name: '东京-1' }, online: false })
  assert.equal(fake.pendingCount(), 0)
  assert.equal(detected.length, 0)
  assert.equal(closed.length, 0)
})

test('NODEWAIT: triggers auto-close exactly once after delay when node comes online', () => {
  const fake = createFakeScheduler()
  const detected = []
  const closed = []
  const ctrl = createNodeOnlineWaitController(
    {
      onOnlineDetected: (node) => detected.push(node),
      onAutoClose: (node) => closed.push(node),
    },
    { scheduler: fake.scheduler },
  )

  ctrl.sync({ open: true, node: { id: 11, name: '香港-1' }, online: false })
  ctrl.sync({ open: true, node: { id: 11, name: '香港-1' }, online: true })

  // Duplicate syncs while online must not schedule another timer or re-notify
  ctrl.sync({ open: true, node: { id: 11, name: '香港-1' }, online: true })
  ctrl.sync({ open: true, node: { id: 11, name: '香港-1' }, online: true })

  assert.equal(detected.length, 1)
  assert.deepEqual(detected[0], { id: 11, name: '香港-1' })
  assert.equal(fake.pendingCount(), 1)
  assert.deepEqual(fake.pendingDelays(), [NODE_ONLINE_AUTO_CLOSE_DELAY_MS])
  assert.equal(closed.length, 0)

  fake.flushAll()
  assert.equal(closed.length, 1)
  assert.deepEqual(closed[0], { id: 11, name: '香港-1' })
  assert.equal(ctrl.hasPendingTimer(), false)

  // Even after closing timer fired, further syncs for same node must not re-trigger
  ctrl.sync({ open: true, node: { id: 11, name: '香港-1' }, online: true })
  assert.equal(fake.pendingCount(), 0)
  assert.equal(closed.length, 1)
})

test('NODEWAIT: does not trigger auto-close after manual close or unmount', () => {
  const fake = createFakeScheduler()
  const closed = []
  const ctrl = createNodeOnlineWaitController(
    {
      onAutoClose: (node) => closed.push(node),
    },
    { scheduler: fake.scheduler },
  )

  ctrl.sync({ open: true, node: { id: 12, name: '新加坡-1' }, online: true })
  assert.equal(fake.pendingCount(), 1)

  // Manual close resets controller and clears pending timer
  ctrl.reset()
  assert.equal(fake.pendingCount(), 0)
  assert.equal(ctrl.hasPendingTimer(), false)
  fake.flushAll()
  assert.equal(closed.length, 0)

  // Unmount (cancel) also prevents timer from firing and prevents re-arming before reset
  ctrl.sync({ open: true, node: { id: 13, name: '首尔-1' }, online: true })
  assert.equal(fake.pendingCount(), 1)
  ctrl.cancel()
  assert.equal(fake.pendingCount(), 0)
  ctrl.sync({ open: true, node: { id: 13, name: '首尔-1' }, online: true })
  assert.equal(fake.pendingCount(), 0)
  fake.flushAll()
  assert.equal(closed.length, 0)
})

test('NODEWAIT: closing and immediately creating another node is isolated from previous node', () => {
  const fake = createFakeScheduler()
  const closed = []
  const ctrl = createNodeOnlineWaitController(
    {
      onAutoClose: (node) => closed.push(node),
    },
    { scheduler: fake.scheduler },
  )

  // Node A comes online, timer armed
  ctrl.sync({ open: true, node: { id: 20, name: '节点A' }, online: true })
  assert.equal(fake.pendingCount(), 1)

  // User closes dialog and immediately creates Node B (offline)
  ctrl.sync({ open: false, node: null, online: false })
  assert.equal(fake.pendingCount(), 0)
  ctrl.sync({ open: true, node: { id: 21, name: '节点B' }, online: false })
  assert.equal(fake.pendingCount(), 0)

  // Flush does nothing for Node A or offline Node B
  fake.flushAll()
  assert.equal(closed.length, 0)

  // Node B comes online and auto-closes cleanly
  ctrl.sync({ open: true, node: { id: 21, name: '节点B' }, online: true })
  assert.equal(fake.pendingCount(), 1)
  fake.flushAll()
  assert.deepEqual(closed, [{ id: 21, name: '节点B' }])
})
