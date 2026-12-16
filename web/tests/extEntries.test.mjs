import test from 'node:test'
import assert from 'node:assert/strict'
import {
  buildNftablesForwardScript,
  formatExtEntryPath,
  formatExtHostPort,
} from '../src/lib/extEntries.ts'

test('buildNftablesForwardScript prefers relay IP, uses unified table name zproxy_ext_<port>', () => {
  const res = buildNftablesForwardScript({
    extPort: 30001,
    targetAddress: '198.51.100.10',
    targetRelayAddress: '198.51.100.99',
    targetListenPort: 18105,
    network: 'tcp+udp',
    portSpan: 1,
  })
  assert.equal(res.addressUncertain, false)
  assert.equal(res.targetAddr, '198.51.100.99')
  assert.equal(res.addressHint, '')
  assert.match(res.script, /table ip zproxy_ext_30001/)
  assert.match(res.script, /tcp dport 30001 dnat to 198\.51\.100\.99:18105/)
  assert.match(res.script, /udp dport 30001 dnat to 198\.51\.100\.99:18105/)
  assert.match(res.script, /masquerade/)
  assert.match(res.script, /net\.ipv4\.ip_forward=1/)
})

test('buildNftablesForwardScript uses Agent detected IP when target address is a domain', () => {
  const res = buildNftablesForwardScript({
    extPort: 30001,
    targetAddress: 'jp.example.com',
    targetReportedIPv4: '198.51.100.10',
    targetListenPort: 443,
    network: 'tcp',
  })
  assert.equal(res.addressUncertain, false)
  assert.equal(res.targetAddr, '198.51.100.10')
  assert.match(res.addressHint, /域名（jp\.example\.com）.*Agent 检测到的公网 IP（198\.51\.100\.10）/)
  assert.doesNotMatch(res.script, /dnat to jp\.example\.com/)
  assert.match(res.script, /tcp dport 30001 dnat to 198\.51\.100\.10:443/)
})

test('buildNftablesForwardScript uses detected IPv6 with table ip6 when only reported_ipv6 exists', () => {
  const res = buildNftablesForwardScript({
    extPort: 30001,
    targetAddress: 'v6.example.com',
    targetReportedIPv6: '2001:db8::10',
    targetListenPort: 443,
    network: 'tcp',
  })
  assert.equal(res.addressUncertain, false)
  assert.equal(res.targetAddr, '2001:db8::10')
  assert.match(res.script, /table ip6 zproxy_ext_30001/)
  assert.match(res.script, /tcp dport 30001 dnat to \[2001:db8::10\]:443/)
})

test('buildNftablesForwardScript uses placeholder when domain has no detected IP', () => {
  const res = buildNftablesForwardScript({
    extPort: 30001,
    targetAddress: 'unknown.example.com',
    targetListenPort: 443,
    network: 'tcp',
  })
  assert.equal(res.addressUncertain, true)
  assert.equal(res.targetAddr, '<目标服务器IP>')
  assert.match(res.addressHint, /unknown\.example\.com/)
  assert.match(res.script, /<目标服务器IP>:443/)
})

test('buildNftablesForwardScript never falls back to public IP when relay_address is a domain', () => {
  const res = buildNftablesForwardScript({
    extPort: 30001,
    targetAddress: '198.51.100.10',
    targetRelayAddress: 'iplc.example.com',
    targetReportedIPv4: '198.51.100.10',
    targetListenPort: 443,
    network: 'tcp',
  })
  assert.equal(res.addressUncertain, true)
  assert.equal(res.targetAddr, '<目标服务器IP>')
  assert.match(res.addressHint, /中转专用地址为域名（iplc\.example\.com）/)
  assert.doesNotMatch(res.script, /198\.51\.100\.10/)
})

test('buildNftablesForwardScript emits explicit per-port rules for port ranges', () => {
  const res = buildNftablesForwardScript({
    extPort: 31000,
    targetAddress: '198.51.100.10',
    targetListenPort: 20000,
    network: 'tcp+udp',
    portSpan: 3,
  })
  assert.match(res.script, /table ip zproxy_ext_31000/)
  assert.match(res.script, /tcp dport 31000 dnat to 198\.51\.100\.10:20000/)
  assert.match(res.script, /tcp dport 31001 dnat to 198\.51\.100\.10:20001/)
  assert.match(res.script, /tcp dport 31002 dnat to 198\.51\.100\.10:20002/)
  assert.match(res.script, /udp dport 31002 dnat to 198\.51\.100\.10:20002/)
})

test('buildNftablesForwardScript notes public port for both inbound and forward targets and old port delete hint', () => {
  const inbRes = buildNftablesForwardScript({
    extPort: 30002,
    previousExtPort: 30001,
    targetAddress: '198.51.100.10',
    targetListenPort: 18105,
    targetPublicPort: 28105,
    network: 'tcp',
    isForwardTarget: false,
  })
  assert.match(inbRes.publicPortNote, /该入站的对外端口.*28105/)
  assert.match(inbRes.script, /nft delete table ip zproxy_ext_30001/)

  const fwdRes = buildNftablesForwardScript({
    extPort: 30001,
    targetAddress: '198.51.100.20',
    targetListenPort: 20001,
    targetPublicPort: 25001,
    network: 'tcp',
    isForwardTarget: true,
  })
  assert.match(fwdRes.publicPortNote, /该转发的对外端口.*25001/)
})

test('formatExtEntryPath formats direct and multi-hop forward paths', () => {
  const direct = formatExtEntryPath({
    host: '203.0.113.5',
    port: 30001,
    target_node_name: 'Demo JP',
    target_listen_port: 18105,
  })
  assert.equal(direct, '外部 203.0.113.5:30001 → Demo JP 18105')

  const relay = formatExtEntryPath({
    host: '203.0.113.5',
    port: 30001,
    forward_id: 12,
    landing_node_name: 'Demo JP',
    landing_inbound_port: 443,
    chain: [{ node_name: 'Demo HK', port: 20001 }],
  })
  assert.equal(relay, '外部 203.0.113.5:30001 → Demo HK 中转:20001 → Demo JP 落地:443')

  assert.equal(formatExtHostPort('2001:db8::5', 30001, 3), '[2001:db8::5]:30001-30003')
})
