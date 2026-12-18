import test from 'node:test'
import assert from 'node:assert/strict'
import { generatePortalPassword, portalPasswordError } from '../src/lib/portalPassword.ts'
import { localDay, planExpiryDate, planExpirySeconds } from '../src/lib/planExpiry.ts'

test('USERPWD: generated passwords use 16 unambiguous characters and pass portal validation', () => {
  const values = new Set()
  for (let i = 0; i < 128; i++) {
    const password = generatePortalPassword()
    assert.ok(/^[A-HJ-NP-Za-km-np-z2-9!@#$%_+\-]{16}$/.test(password))
    assert.equal(portalPasswordError(password), '')
    values.add(password)
  }
  assert.equal(values.size, 128)
  assert.ok(portalPasswordError('🚀'.repeat(7)))
  assert.equal(portalPasswordError('界'.repeat(24)), '')
  assert.ok(portalPasswordError('界'.repeat(25)))
})

test('USERPWD: expiry presets use the later of today and current expiry, including leap years', () => {
  const today = new Date(2028, 1, 29, 14)
  assert.equal(planExpiryDate(0, 0, today), 'permanent')
  assert.equal(planExpiryDate('year', 0, today), '2029-02-28')
  assert.equal(planExpiryDate(7, 0, today), '2028-03-07')
  assert.equal(planExpiryDate(30, new Date(2027, 1, 1).getTime() / 1000, today), '2028-03-30')
  const current = new Date(2028, 11, 30, 23, 59, 59).getTime() / 1000
  assert.equal(planExpiryDate(90, current, today), '2029-03-30')
  assert.equal(planExpiryDate('year', current, today), '2029-12-30')
})

test('USERPWD: local end of day, permanent, invalid and past dates', () => {
  const now = new Date(2028, 2, 12, 0, 30)
  const day = localDay(now)
  const end = new Date(2028, 2, 12, 23, 59, 59)
  assert.equal(planExpirySeconds(day, now.getTime()), end.getTime() / 1000)
  assert.equal(planExpirySeconds(day, end.getTime()), null)
  assert.equal(planExpirySeconds('permanent'), 0)
  for (const invalid of ['', '2028-02-30', '2028-03-11']) {
    assert.equal(planExpirySeconds(invalid, now.getTime()), null)
  }
})
