import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildNftablesForwardScript,
  computeUserTargetPorts,
  formatExtEntryPath,
} from '../src/lib/extEntries.ts'

test('EXTUSER: computeUserTargetPorts calculates single-port offset for direct and relay targets', () => {
  // Direct inbound: landing start 30700, user B port 30701 -> listen 30701
  const direct = computeUserTargetPorts({
    landingPortStart: 30700,
    userPort: 30701,
    directListenPort: 30700,
    directPublicPort: 0,
  })
  assert.deepEqual(direct, { offset: 1, listenPort: 30701, publicPort: 0 })

  // Relay forward: forward listen 32000, public 42000, user offset +3 -> listen 32003, public 42003
  const relay = computeUserTargetPorts({
    landingPortStart: 30700,
    userPort: 30703,
    directListenPort: 32000,
    directPublicPort: 42000,
  })
  assert.deepEqual(relay, { offset: 3, listenPort: 32003, publicPort: 42003 })
})

test('EXTUSER: formatExtEntryPath and nftables script render single port for user-bound entries', () => {
  const path = formatExtEntryPath({
    host: '203.0.113.15',
    port: 30015,
    port_span: 6,
    user_id: 2,
    user_name: 'ui-user-2',
    user_port: 30701,
    forward_id: 10,
    target_node_name: 'Demo Relay',
    target_listen_port: 32001,
    landing_node_name: 'Demo Landing',
    landing_inbound_port: 30700,
    landing_inbound_port_end: 30705,
    chain: [{ node_name: 'Demo Relay', port: 32000, port_end: 32005 }],
  })
  assert.equal(path, '外部 203.0.113.15:30015 → Demo Relay 中转:32001 → Demo Landing 落地:30701')

  const nft = buildNftablesForwardScript({
    extPort: 30015,
    targetAddress: '198.51.100.2',
    targetListenPort: 32001,
    targetPublicPort: 42001,
    network: 'tcp+udp',
    portSpan: 1,
    isForwardTarget: true,
  })
  assert.ok(nft.script.includes('tcp dport 30015 dnat to 198.51.100.2:32001'))
  assert.ok(nft.script.includes('udp dport 30015 dnat to 198.51.100.2:32001'))
  assert.ok(nft.publicPortNote.includes('42001'))
})
