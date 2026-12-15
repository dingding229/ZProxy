import assert from 'node:assert/strict'
import test from 'node:test'
import {
  formatUserSubNodeDisplayName,
  formatUserSubNodeEndpoint,
  formatUserSubNodeRoute,
  sortUserSubNodes,
} from '../src/pages/users/userSubNodeFormat.ts'

test('USERNODES: display name fallback chain (display_name -> default_name -> inbound_name -> tag -> #id)', () => {
  assert.equal(
    formatUserSubNodeDisplayName({
      id: 1,
      kind: 'relay',
      inbound_id: 10,
      display_name: 'Demo GZ -> Demo HK | Snell',
      default_name: 'Default Name',
      inbound_name: 'Demo HK | Snell',
      inbound_tag: 'snell-hk',
    }),
    'Demo GZ -> Demo HK | Snell',
  )
  assert.equal(
    formatUserSubNodeDisplayName({
      id: 2,
      kind: 'direct',
      inbound_id: 10,
      display_name: '',
      default_name: '🇯🇵 Demo JP | Snell',
      inbound_name: 'Demo JP | Snell',
      inbound_tag: 'snell-jp',
    }),
    '🇯🇵 Demo JP | Snell',
  )
  assert.equal(
    formatUserSubNodeDisplayName({
      id: 3,
      kind: 'direct',
      inbound_id: 10,
      inbound_name: 'Inbound Name',
      inbound_tag: 'tag-1',
    }),
    'Inbound Name',
  )
  assert.equal(
    formatUserSubNodeDisplayName({
      id: 4,
      kind: 'direct',
      inbound_id: 10,
      inbound_tag: 'tag-only',
    }),
    'tag-only',
  )
  assert.equal(
    formatUserSubNodeDisplayName({
      id: 5,
      kind: 'direct',
      inbound_id: 42,
    }),
    '#42',
  )
})

test('USERNODES: route formatting for direct and relay', () => {
  assert.equal(
    formatUserSubNodeRoute({
      id: 1,
      kind: 'direct',
      inbound_id: 1,
      node_name: 'Demo JP',
    }),
    'Demo JP',
  )
  assert.equal(
    formatUserSubNodeRoute({
      id: 2,
      kind: 'relay',
      inbound_id: 2,
      relay_node_name: 'Demo GZ',
      node_name: 'Demo HK',
    }),
    'Demo GZ → Demo HK',
  )
})

test('USERNODES: endpoint formatting for direct, range relay, single-port relay, IPv6, and missing address', () => {
  // 直连专属端口
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 1,
      kind: 'direct',
      inbound_id: 1,
      node_address: '198.51.100.10',
      inbound_port: 30000,
      user_port: 30001,
    }),
    { endpoint: '198.51.100.10:30001', copyable: true, portModeLabel: '专属端口' },
  )

  // 直连共用端口
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 2,
      kind: 'direct',
      inbound_id: 2,
      node_address: '198.51.100.10',
      inbound_port: 443,
      user_port: 0,
    }),
    { endpoint: '198.51.100.10:443', copyable: true, portModeLabel: '共用端口' },
  )

  // 范围中转（mapped_port > 0 -> 专属端口）
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 3,
      kind: 'relay',
      inbound_id: 3,
      relay_node_address: '203.0.113.20',
      forward_port: 20000,
      mapped_port: 30000,
    }),
    { endpoint: '203.0.113.20:30000', copyable: true, portModeLabel: '专属端口' },
  )

  // 单端口中转（mapped_port == 0 -> 共用端口）
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 4,
      kind: 'relay',
      inbound_id: 4,
      relay_node_address: '203.0.113.20',
      forward_port: 20443,
      mapped_port: 0,
    }),
    { endpoint: '203.0.113.20:20443', copyable: true, portModeLabel: '共用端口' },
  )

  // IPv6 地址自动加方括号（直连与中转）
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 5,
      kind: 'direct',
      inbound_id: 5,
      node_address: '2001:db8::1',
      inbound_port: 443,
    }),
    { endpoint: '[2001:db8::1]:443', copyable: true, portModeLabel: '共用端口' },
  )
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 6,
      kind: 'relay',
      inbound_id: 6,
      relay_node_address: '[2001:db8::2]',
      mapped_port: 31000,
    }),
    { endpoint: '[2001:db8::2]:31000', copyable: true, portModeLabel: '专属端口' },
  )

  // 地址缺失时返回「—」，绝不出现「-:30000」
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 7,
      kind: 'direct',
      inbound_id: 7,
      node_address: '',
      user_port: 30000,
    }),
    { endpoint: '—', copyable: false, portModeLabel: '专属端口' },
  )
  assert.deepEqual(
    formatUserSubNodeEndpoint({
      id: 8,
      kind: 'relay',
      inbound_id: 8,
      relay_node_address: '-',
      mapped_port: 30000,
    }),
    { endpoint: '—', copyable: false, portModeLabel: '专属端口' },
  )
})

test('USERNODES: sortUserSubNodes matches global SubNodesPage order (sort ASC, id ASC)', () => {
  const sorted = sortUserSubNodes([
    { id: 3, sort: 20 },
    { id: 2, sort: 10 },
    { id: 1, sort: 10 },
  ])
  assert.deepEqual(
    sorted.map((x) => x.id),
    [1, 2, 3],
  )
})
