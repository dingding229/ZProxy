import assert from 'node:assert/strict'
import test from 'node:test'
import {
  DEFAULT_SNIFF_PROTOCOL,
  SNIFF_PROTOCOLS,
  formatSniffProtocol,
  formatSniffProtocolRuleValue,
  isValidSniffProtocol,
  normalizeSniffProtocol,
  resolvePatternOnMatchTypeChange,
} from '../src/lib/sniffProtocols.ts'

test('PROTOSEL: supported protocol options and normalization', () => {
  assert.deepEqual(
    SNIFF_PROTOCOLS.map((p) => p.value),
    ['bittorrent', 'tls', 'http', 'quic'],
  )
  assert.equal(DEFAULT_SNIFF_PROTOCOL, 'bittorrent')

  // 大小写与空白归一化
  assert.equal(normalizeSniffProtocol('bittorrent'), 'bittorrent')
  assert.equal(normalizeSniffProtocol('  QUIC '), 'quic')
  assert.equal(normalizeSniffProtocol('TLS'), 'tls')
  assert.equal(normalizeSniffProtocol('Http'), 'http')
  assert.equal(normalizeSniffProtocol('ssh'), null)
  assert.equal(normalizeSniffProtocol(''), null)

  assert.equal(isValidSniffProtocol('quic'), true)
  assert.equal(isValidSniffProtocol('QUIC'), true)
  assert.equal(isValidSniffProtocol('unknown'), false)
})

test('PROTOSEL: unified protocol display formatting', () => {
  assert.equal(formatSniffProtocol('bittorrent'), 'BitTorrent')
  assert.equal(formatSniffProtocol('tls'), 'TLS')
  assert.equal(formatSniffProtocol('http'), 'HTTP')
  assert.equal(formatSniffProtocol('quic'), 'QUIC')
  assert.equal(formatSniffProtocol('QUIC'), 'QUIC')
  assert.equal(formatSniffProtocol('ssh'), 'SSH')
  assert.equal(formatSniffProtocol(''), '')

  assert.equal(formatSniffProtocolRuleValue('bittorrent'), 'BitTorrent')
  assert.equal(formatSniffProtocolRuleValue('QUIC'), 'QUIC')
  assert.equal(formatSniffProtocolRuleValue('legacy_proto'), '未知值：legacy_proto')
  assert.equal(formatSniffProtocolRuleValue(''), '')
})

test('PROTOSEL: match type switching resets/clears pattern properly', () => {
  // 其他类型 -> protocol：非合法值重置为 bittorrent
  assert.equal(
    resolvePatternOnMatchTypeChange('domain_suffix', 'protocol', 'example.com'),
    'bittorrent',
  )
  assert.equal(resolvePatternOnMatchTypeChange('domain_suffix', 'protocol', ''), 'bittorrent')

  // 其他类型 -> protocol：原值已是合法协议（含大写）则保留归一化值
  assert.equal(resolvePatternOnMatchTypeChange('domain_keyword', 'protocol', 'QUIC'), 'quic')

  // protocol -> 其他类型：清空匹配模式
  assert.equal(resolvePatternOnMatchTypeChange('protocol', 'domain_suffix', 'bittorrent'), '')
  assert.equal(resolvePatternOnMatchTypeChange('protocol', 'port', 'quic'), '')

  // 非 protocol 类型间切换：保留原值
  assert.equal(
    resolvePatternOnMatchTypeChange('domain', 'domain_suffix', 'example.com'),
    'example.com',
  )
})
