import assert from 'node:assert/strict'
import test from 'node:test'
import {
  CAP_FORWARD_SEND_THROUGH,
  buildNodeEgressCandidates,
  formatLocalAddrLabel,
  isExplicitListenIP,
  isValidIPLiteral,
  joinEgressIPList,
  nodeSupportsForwardSendThrough,
  parseEgressIPList,
  reconcileForwardIPsOnNodeChange,
} from '../src/lib/forwardIp.ts'

test('FWDIP: formatLocalAddrLabel and egress IP list parsing/joining', () => {
  assert.equal(
    formatLocalAddrLabel({ ip: '203.0.113.10', iface: 'eth0', family: 'ipv4', scope: 'public' }),
    '203.0.113.10 (IPv4 · eth0 · 公网)',
  )
  assert.equal(
    formatLocalAddrLabel({ ip: '2001:db8::1', iface: '', family: 'ipv6', scope: 'private' }),
    '2001:db8::1 (IPv6 · 私网)',
  )

  assert.deepEqual(
    parseEgressIPList('203.0.113.10, 2001:db8::1\n203.0.113.10，10.0.0.2'),
    ['203.0.113.10', '2001:db8::1', '10.0.0.2'],
  )
  assert.equal(
    joinEgressIPList(['203.0.113.10', '2001:db8::1', '203.0.113.10']),
    '203.0.113.10, 2001:db8::1',
  )
})

test('FWDIP: buildNodeEgressCandidates deduplicates reported and local addrs', () => {
  const cands = buildNodeEgressCandidates({
    reported_ipv4: '203.0.113.10',
    reported_ipv6: '2001:db8::1',
    local_addrs: [
      { ip: '203.0.113.10', iface: 'eth0', family: 'ipv4', scope: 'public' },
      { ip: '10.0.0.5', iface: 'eth1', family: 'ipv4', scope: 'private' },
    ],
  })
  assert.deepEqual(
    cands.map((c) => [c.ip, c.source]),
    [
      ['203.0.113.10', 'reported'],
      ['2001:db8::1', 'reported'],
      ['10.0.0.5', 'local'],
    ],
  )
})

test('FWDIP: reconcileForwardIPsOnNodeChange clears inapplicable IPs (B13)', () => {
  const nodeB = {
    capabilities: [CAP_FORWARD_SEND_THROUGH],
    local_addrs: [{ ip: '198.51.100.2', iface: 'eth0', family: 'ipv4', scope: 'public' }],
  }
  const oldNode = {
    capabilities: [],
    local_addrs: [{ ip: '198.51.100.2', iface: 'eth0', family: 'ipv4', scope: 'public' }],
  }

  // Preserves wildcard listens
  assert.deepEqual(reconcileForwardIPsOnNodeChange('0.0.0.0', '', nodeB), {
    listen: '0.0.0.0',
    sendThrough: '',
  })

  // Clears IP from node A not present on node B
  assert.deepEqual(reconcileForwardIPsOnNodeChange('203.0.113.1', '203.0.113.2', nodeB), {
    listen: '::',
    sendThrough: '',
  })

  // Keeps IP if present on node B and supported
  assert.deepEqual(reconcileForwardIPsOnNodeChange('198.51.100.2', '198.51.100.2', nodeB), {
    listen: '198.51.100.2',
    sendThrough: '198.51.100.2',
  })

  // Clears send_through when target node does not support capability
  assert.equal(nodeSupportsForwardSendThrough(oldNode), false)
  assert.deepEqual(reconcileForwardIPsOnNodeChange('198.51.100.2', '198.51.100.2', oldNode), {
    listen: '198.51.100.2',
    sendThrough: '',
  })
})

test('FWDIP: explicit listen check and basic IP literal validation', () => {
  assert.equal(isExplicitListenIP(''), false)
  assert.equal(isExplicitListenIP('::'), false)
  assert.equal(isExplicitListenIP('0.0.0.0'), true)
  assert.equal(isExplicitListenIP('203.0.113.10'), true)

  assert.equal(isValidIPLiteral('203.0.113.10'), true)
  assert.equal(isValidIPLiteral('2001:db8::1'), true)
  assert.equal(isValidIPLiteral('999.1.1.1'), false)
  assert.equal(isValidIPLiteral('example.com'), false)
})
