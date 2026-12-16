import assert from 'node:assert/strict'
import test from 'node:test'
import {
  NODE_LINK_TARGETS,
  collectCopyableNodeLinks,
  filterAndSortNodeLinks,
  supportsNodeLinkQR,
} from '../src/lib/nodeLinks.ts'

test('NODELINK: target order and QR support flags', () => {
  assert.deepEqual(
    NODE_LINK_TARGETS.map((t) => t.value),
    ['surge', 'uri', 'shadowrocket', 'loon', 'qx', 'clash'],
  )
  assert.equal(supportsNodeLinkQR('uri'), true)
  assert.equal(supportsNodeLinkQR('shadowrocket'), true)
  assert.equal(supportsNodeLinkQR('surge'), false)
  assert.equal(supportsNodeLinkQR('loon'), false)
  assert.equal(supportsNodeLinkQR('qx'), false)
  assert.equal(supportsNodeLinkQR('clash'), false)
})

test('NODELINK: filterAndSortNodeLinks filters by name and places unsupported last', () => {
  const nodes = [
    { name: 'Demo HK | Snell', included: false, reason: 'URI 不支持 Snell', link: '' },
    { name: 'Demo HK | Trojan', included: true, reason: '', link: 'trojan://pw@203.0.113.10:443#Demo%20HK' },
    { name: 'Demo JP | VLESS', included: true, reason: '', link: 'vless://uuid@203.0.113.11:443#Demo%20JP' },
    { name: 'Demo SG | EmptyLink', included: true, reason: '', link: '   ' },
  ]

  const all = filterAndSortNodeLinks(nodes, '')
  assert.deepEqual(
    all.map((n) => n.name),
    ['Demo HK | Trojan', 'Demo JP | VLESS', 'Demo HK | Snell', 'Demo SG | EmptyLink'],
  )

  const hkOnly = filterAndSortNodeLinks(nodes, '  hk ')
  assert.deepEqual(
    hkOnly.map((n) => n.name),
    ['Demo HK | Trojan', 'Demo HK | Snell'],
  )

  const none = filterAndSortNodeLinks(nodes, 'nonexistent')
  assert.equal(none.length, 0)
})

test('NODELINK: collectCopyableNodeLinks joins only usable links', () => {
  const filtered = filterAndSortNodeLinks(
    [
      { name: 'A', included: false, reason: 'unsupported', link: '' },
      { name: 'B', included: true, link: 'Demo B = snell, 203.0.113.10, 50004, psk=abc, version=5' },
      { name: 'C', included: true, link: 'Demo C = trojan, 203.0.113.11, 443, password=def' },
    ],
    '',
  )

  const res = collectCopyableNodeLinks(filtered)
  assert.equal(res.count, 2)
  assert.equal(
    res.text,
    'Demo B = snell, 203.0.113.10, 50004, psk=abc, version=5\nDemo C = trojan, 203.0.113.11, 443, password=def',
  )

  const empty = collectCopyableNodeLinks([{ name: 'X', included: false, link: '' }])
  assert.equal(empty.count, 0)
  assert.equal(empty.text, '')
})
