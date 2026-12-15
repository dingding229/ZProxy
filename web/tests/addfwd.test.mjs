import assert from 'node:assert/strict'
import test from 'node:test'
import { CAP_FORWARD_SEND_THROUGH } from '../src/lib/forwardIp.ts'
import {
  buildMultiNodeRelayItems,
  buildStandaloneRelayItem,
  reconcileAddRelayIPsOnNodeSwitch,
} from '../src/lib/relayForm.ts'

test('ADDFWD: buildStandaloneRelayItem assembles defaults and optional fields', () => {
  const minimal = buildStandaloneRelayItem({
    nodeId: 2,
    port: 0,
    publicPort: 0,
    name: '   ',
    listen: '',
    sendThrough: '',
    network: 'tcp',
    enabled: true,
    healthCheck: true,
    connLog: false,
    remark: '  ',
  })
  assert.deepEqual(minimal, {
    node_id: 2,
    port: 0,
    listen: '::',
    network: 'tcp',
    enabled: true,
    health_check: true,
    conn_log: false,
  })
  assert.equal('name' in minimal, false)
  assert.equal('send_through' in minimal, false)
  assert.equal('public_port' in minimal, false)
  assert.equal('relay_target_host' in minimal, false)
  assert.equal('remark' in minimal, false)

  const full = buildStandaloneRelayItem({
    nodeId: 3,
    port: 24433,
    publicPort: 34433,
    name: '  HK -> JP Relay  ',
    listen: ' 203.0.113.10 ',
    sendThrough: ' 203.0.113.11 ',
    network: 'tcp+udp',
    enabled: false,
    healthCheck: false,
    connLog: true,
    remark: '  line-A  ',
    relayTargetHost: ' 198.51.100.5 ',
  })
  assert.deepEqual(full, {
    node_id: 3,
    port: 24433,
    public_port: 34433,
    name: 'HK -> JP Relay',
    listen: '203.0.113.10',
    send_through: '203.0.113.11',
    relay_target_host: '198.51.100.5',
    network: 'tcp+udp',
    enabled: false,
    health_check: false,
    conn_log: true,
    remark: 'line-A',
  })
})

test('ADDFWD: buildMultiNodeRelayItems merges per-node IPs/public_port with shared flags', () => {
  const items = buildMultiNodeRelayItems(
    [
      {
        nodeId: 10,
        port: 20001,
        publicPort: 30001,
        listen: '203.0.113.10',
        sendThrough: '203.0.113.11',
      },
      {
        nodeId: 11,
        port: 20002,
        publicPort: 0,
        listen: '',
        sendThrough: '',
      },
    ],
    {
      network: 'tcp+udp',
      enabled: false,
      healthCheck: false,
      connLog: true,
      remark: '  batch note ',
    },
  )

  assert.deepEqual(items, [
    {
      node_id: 10,
      port: 20001,
      public_port: 30001,
      listen: '203.0.113.10',
      send_through: '203.0.113.11',
      network: 'tcp+udp',
      enabled: false,
      health_check: false,
      conn_log: true,
      remark: 'batch note',
    },
    {
      node_id: 11,
      port: 20002,
      listen: '::',
      network: 'tcp+udp',
      enabled: false,
      health_check: false,
      conn_log: true,
      remark: 'batch note',
    },
  ])
})

test('ADDFWD: switching relay node resets entry/exit IPs that do not belong to new node', () => {
  const nodeB = {
    capabilities: [CAP_FORWARD_SEND_THROUGH],
    local_addrs: [{ ip: '198.51.100.20', iface: 'eth0', family: 'ipv4', scope: 'public' }],
  }
  const nodeOld = {
    capabilities: [],
    local_addrs: [{ ip: '198.51.100.20', iface: 'eth0', family: 'ipv4', scope: 'public' }],
  }

  // Node A IPs are cleared when switching to Node B
  assert.deepEqual(
    reconcileAddRelayIPsOnNodeSwitch('203.0.113.10', '203.0.113.11', nodeB),
    { listen: '::', sendThrough: '' },
  )

  // Wildcard listen preserved
  assert.deepEqual(
    reconcileAddRelayIPsOnNodeSwitch('0.0.0.0', '203.0.113.11', nodeB),
    { listen: '0.0.0.0', sendThrough: '' },
  )

  // Matching IP on new node preserved when supported
  assert.deepEqual(
    reconcileAddRelayIPsOnNodeSwitch('198.51.100.20', '198.51.100.20', nodeB),
    { listen: '198.51.100.20', sendThrough: '198.51.100.20' },
  )

  // Old agent without send_through capability clears exit IP even if IP exists in local_addrs
  assert.deepEqual(
    reconcileAddRelayIPsOnNodeSwitch('198.51.100.20', '198.51.100.20', nodeOld),
    { listen: '198.51.100.20', sendThrough: '' },
  )
})
