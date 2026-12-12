import assert from 'node:assert/strict'
import test from 'node:test'
import { isIPLiteral } from '../src/lib/net.ts'
import { computeNextPollMs } from '../src/status/poller.ts'

test('W-06: isIPLiteral does not misclassify hex-only domains as IP addresses', () => {
  // 纯十六进制域名不能被误判为 IP
  for (const domain of [
    'abc.de',
    'cafe.be',
    'dead.beef',
    'a.b.c.d',
    '123.456.789.0',
    '256.1.1.1',
    '01.2.3.4',
    '1.2.3',
    'example.com',
    '',
  ]) {
    assert.equal(isIPLiteral(domain), false, `expected ${JSON.stringify(domain)} to NOT be an IP`)
  }

  // 合法 IPv4 / IPv6 应准确识别
  for (const ip of [
    '127.0.0.1',
    '0.0.0.0',
    '255.255.255.255',
    '192.168.1.10',
    '::1',
    '2001:db8::1',
    'fe80::1',
    '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
    '::ffff:192.0.2.1',
    '[2001:db8::1]',
  ]) {
    assert.equal(isIPLiteral(ip), true, `expected ${JSON.stringify(ip)} to be recognized as IP`)
  }
})

test('W-08: computeNextPollMs is monotonically non-decreasing even when basePollMs > 15s', () => {
  for (const baseMs of [5_000, 10_000, 15_000, 30_000, 60_000]) {
    const d0 = computeNextPollMs(baseMs, 0)
    const d1 = computeNextPollMs(baseMs, 1)
    const d2 = computeNextPollMs(baseMs, 2)
    const d3 = computeNextPollMs(baseMs, 5)
    assert.equal(d0, baseMs)
    assert.ok(d1 >= d0, `base=${baseMs}: d1(${d1}) < d0(${d0})`)
    assert.ok(d2 >= d1, `base=${baseMs}: d2(${d2}) < d1(${d1})`)
    assert.equal(d3, d2)
  }
  // 特别验证 30s 间隔时第 2 次失败不会反向缩回 30s
  assert.equal(computeNextPollMs(30_000, 1), 60_000)
  assert.equal(computeNextPollMs(30_000, 2), 120_000)
})
