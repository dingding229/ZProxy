import assert from 'node:assert/strict'
import test from 'node:test'
import { isValidDisplayName } from '../src/lib/displayName.ts'

test('套餐、证书和 DNS 凭据显示名：去除首尾空白后按码点计数', () => {
  assert.equal(isValidDisplayName('   '), false)
  for (const char of ['测', '𠮷']) {
    assert.equal(isValidDisplayName(` ${char.repeat(64)} `), true)
    assert.equal(isValidDisplayName(char.repeat(65)), false)
  }
})
