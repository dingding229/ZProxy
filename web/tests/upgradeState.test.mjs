import test from 'node:test'
import assert from 'node:assert/strict'
import { upgradeDisplay, selectableUpgrade } from '../src/lib/upgradeState.ts'

const node = {
  agent_version: '1.0.7', upgrade_id: 17, upgrade_target_version: '1.0.7', upgrade_state: 'succeeded',
}
const target = '1.0.8'

test('UPGSTATE: previous success to 1.0.7 is not success to 1.0.8', () => {
  assert.equal(upgradeDisplay(node, target), 'available')
  for (const upgrade_state of ['succeeded', 'failed', 'rolled_back']) {
    const task = { ...node, upgrade_state }
    assert.equal(upgradeDisplay(task, target), 'available')
    assert.equal(upgradeDisplay({ ...task, upgrade_target_version: undefined }, target), 'available')
    assert.equal(upgradeDisplay({ ...task, upgrade_target_version: target }, target), upgrade_state)
  }
})

test('UPGSTATE: matching installed version is not selectable; active tasks still take precedence', () => {
  assert.equal(upgradeDisplay(node, '1.0.7'), 'latest')
  assert.equal(selectableUpgrade('latest'), false)
  for (const upgrade_state of ['pending', 'downloading', 'switching', 'connected', 'ready', 'installed']) {
    const active = { ...node, upgrade_state }
    assert.equal(upgradeDisplay(active, target), upgrade_state)
    assert.equal(upgradeDisplay(active, '1.0.7'), upgrade_state)
    assert.equal(selectableUpgrade(upgrade_state), false)
  }
})

test('UPGSTATE: queue masks previous results including same-version retries until a new job appears', () => {
  assert.equal(upgradeDisplay({}, target, 0), 'queued')
  assert.equal(upgradeDisplay(node, target, 17), 'queued')
  assert.equal(selectableUpgrade('queued'), false)
  assert.equal(upgradeDisplay(node, target, 17, false), 'available')
  for (const upgrade_state of ['succeeded', 'failed', 'rolled_back']) {
    const task = { ...node, upgrade_target_version: target, upgrade_state }
    assert.equal(upgradeDisplay(task, target, 17), 'queued')
    assert.equal(upgradeDisplay({ ...task, upgrade_id: 18 }, target, 17), upgrade_state)
  }
})
