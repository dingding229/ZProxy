import assert from 'node:assert/strict'
import test from 'node:test'
import {
  canonicalizeProbeAddr,
  normalizeIPv6,
  parseProbeTargetLine,
  parseProbeTargetPaste,
  splitProbeAddr,
  validateProbeHost,
  validateProbePort,
  validateProbeTargetRows,
} from '../src/lib/probeTargets.ts'

test('TCPING: parseProbeTargetPaste supports all paste formats and ignores blank lines', () => {
  const pasted = [
    '',
    '  198.51.100.10:443  ',
    '[2001:0db8::0001]:8443',
    '2001:db8::2',
    'example.com',
    '198.51.100.20',
    '节点A 203.0.113.10:443',
    '东京 线路 example.org:8443',
    '节点B,203.0.113.20:8080',
    '节点C，[2001:db8::3]:443',
    '   ',
  ].join('\n')

  const parsed = parseProbeTargetPaste(pasted)
  assert.equal(parsed.length, 9)

  assert.deepEqual(parsed[0], { name: '', host: '198.51.100.10', port: '443', hasExplicitPort: true })
  assert.deepEqual(parsed[1], { name: '', host: '2001:0db8::0001', port: '8443', hasExplicitPort: true })
  assert.deepEqual(parsed[2], { name: '', host: '2001:db8::2', port: '', hasExplicitPort: false })
  assert.deepEqual(parsed[3], { name: '', host: 'example.com', port: '', hasExplicitPort: false })
  assert.deepEqual(parsed[4], { name: '', host: '198.51.100.20', port: '', hasExplicitPort: false })
  assert.deepEqual(parsed[5], { name: '节点A', host: '203.0.113.10', port: '443', hasExplicitPort: true })
  assert.deepEqual(parsed[6], { name: '东京 线路', host: 'example.org', port: '8443', hasExplicitPort: true })
  assert.deepEqual(parsed[7], { name: '节点B', host: '203.0.113.20', port: '8080', hasExplicitPort: true })
  assert.deepEqual(parsed[8], { name: '节点C', host: '2001:db8::3', port: '443', hasExplicitPort: true })

  assert.equal(parseProbeTargetLine('   '), null)
})

test('TCPING: normalizeIPv6 and canonicalizeProbeAddr match backend canonicalization', () => {
  assert.deepEqual(normalizeIPv6('2001:0DB8:0000:0000:0000:0000:0000:0001'), {
    canonical: '2001:db8::1',
    isIPv6: true,
  })
  assert.deepEqual(normalizeIPv6('::ffff:198.51.100.10'), {
    canonical: '198.51.100.10',
    isIPv6: false,
  })
  assert.equal(normalizeIPv6('2001:db8:::1'), null)

  assert.equal(canonicalizeProbeAddr('Example.COM:443'), 'example.com:443')
  assert.equal(canonicalizeProbeAddr('[2001:0db8::0001]:443'), '[2001:db8::1]:443')
  assert.deepEqual(splitProbeAddr('[2001:db8::1]:8443'), { host: '2001:db8::1', port: '8443' })
  assert.deepEqual(splitProbeAddr('198.51.100.10:443'), { host: '198.51.100.10', port: '443' })
})

test('TCPING: validateProbeHost and validateProbePort enforce strict boundaries', () => {
  assert.equal(validateProbeHost('198.51.100.10').ok, true)
  assert.equal(validateProbeHost('2001:0db8::1').canonicalHost, '2001:db8::1')
  assert.equal(validateProbeHost('Example.COM').canonicalHost, 'example.com')

  assert.equal(validateProbeHost('').ok, false)
  assert.equal(validateProbeHost('https://example.com').ok, false)
  assert.equal(validateProbeHost('999.999.999.999').ok, false)
  assert.equal(validateProbeHost('01.2.3.4').ok, false)

  assert.deepEqual(validateProbePort('1'), { ok: true, port: 1 })
  assert.deepEqual(validateProbePort('65535'), { ok: true, port: 65535 })
  assert.equal(validateProbePort('').ok, false)
  assert.equal(validateProbePort('0').ok, false)
  assert.equal(validateProbePort('65536').ok, false)
  assert.equal(validateProbePort('abc').ok, false)
})

test('TCPING: validateProbeTargetRows checks per-row errors, in-batch duplicates, and existing duplicates', () => {
  const res = validateProbeTargetRows(
    [
      { id: 'r1', name: '', host: 'Example.COM', port: '443' },
      { id: 'r2', name: 'BadPort', host: '198.51.100.10', port: '' },
      { id: 'r3', name: 'DupDomain', host: 'example.com', port: '443' },
      { id: 'r4', name: 'DupExistingV6', host: '2001:0DB8:0:0::1', port: '8443' },
      { id: 'r5', name: 'ValidV6', host: '2001:0db8::2', port: '443' },
    ],
    ['[2001:db8::1]:8443'],
  )

  assert.equal(res.valid, false)
  assert.equal(res.rowErrors.r1, undefined)
  assert.match(res.rowErrors.r2, /端口/)
  assert.match(res.rowErrors.r3, /第 1 行.*重复/)
  assert.match(res.rowErrors.r4, /已存在/)
  assert.equal(res.rowErrors.r5, undefined)

  const okRes = validateProbeTargetRows(
    [
      { id: 'a', name: '', host: '198.51.100.10', port: '443' },
      { id: 'b', name: 'IPv6 探测', host: '2001:0db8::2', port: '8443' },
    ],
    [],
  )
  assert.equal(okRes.valid, true)
  assert.deepEqual(okRes.payload, [
    { name: '198.51.100.10', addr: '198.51.100.10:443' },
    { name: 'IPv6 探测', addr: '[2001:db8::2]:8443' },
  ])
})

test('TCPing 目标名称按 Unicode 码点限制为 128 个字符', () => {
  for (const char of ['测', '𠮷']) {
    const name = char.repeat(128)
    const row = { id: 'demo', name, host: 'example.com', port: '443' }
    const valid = validateProbeTargetRows([row], [])
    assert.equal(valid.valid, true)
    assert.equal(valid.payload[0].name, name)
    const invalid = validateProbeTargetRows([{ ...row, name: name + char }], [])
    assert.equal(invalid.valid, false)
    assert.match(invalid.rowErrors.demo, /128 个字符/)
  }
})
