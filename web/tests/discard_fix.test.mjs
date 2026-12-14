import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import {
  DEFAULT_HTTP_PORT,
  DEFAULT_SOCKS5_PORT,
  DEFAULT_WG_ADDRESS,
  DEFAULT_WG_ENDPOINT,
  DEFAULT_WG_MTU,
  isCreateOutboundDirty,
} from '../src/components/routing/outboundDirty.ts'

function baseDraft(overrides = {}) {
  return {
    mode: 'warp_auto',
    name: '',
    nodeId: '',
    server: '',
    port: DEFAULT_SOCKS5_PORT,
    username: '',
    password: '',
    useTls: false,
    sendThroughV4: '',
    sendThroughV6: '',
    domainStrategy: '',
    targetInboundId: '',
    viaUserId: '',
    secretKey: '',
    peerPublicKey: '',
    preSharedKey: '',
    endpoint: DEFAULT_WG_ENDPOINT,
    address: DEFAULT_WG_ADDRESS,
    reserved: '',
    mtu: DEFAULT_WG_MTU,
    ...overrides,
  }
}

test('DISCARDFIX: switching outbound create mode without editing fields is never dirty', () => {
  assert.equal(isCreateOutboundDirty(baseDraft()), false)

  // 切换到节点链式转发、直连、SOCKS5、WARP 导入、WireGuard 均不脏
  for (const mode of ['node', 'direct', 'socks5', 'warp_import', 'wireguard', 'warp_auto']) {
    assert.equal(
      isCreateOutboundDirty(baseDraft({ mode })),
      false,
      `switching to mode=${mode} should not be dirty`,
    )
  }

  // 切换到 HTTP（程序自动将端口置为 8080）不脏
  assert.equal(
    isCreateOutboundDirty(baseDraft({ mode: 'http', port: DEFAULT_HTTP_PORT })),
    false,
  )

  // 先切 HTTP（port 变为 8080）再切到节点链式转发（port 仍为 8080）也不应误判为脏
  assert.equal(
    isCreateOutboundDirty(baseDraft({ mode: 'node', port: DEFAULT_HTTP_PORT })),
    false,
  )
})

test('DISCARDFIX: editing actual fields marks create outbound dirty, reverting clears it', () => {
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'node', name: 'relay-us' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'node', nodeId: '2' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'node', targetInboundId: '10' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'node', viaUserId: '3' })), true)

  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'http', port: '8081' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'http', port: DEFAULT_HTTP_PORT, useTls: true })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'socks5', server: '1.2.3.4' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'direct', sendThroughV4: '10.0.0.1' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'direct', sendThroughV6: '2001:db8::1' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'warp_auto', mtu: '1400' })), true)
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'wireguard', secretKey: 'abc' })), true)

  // 清空回默认值后应恢复干净
  assert.equal(isCreateOutboundDirty(baseDraft({ mode: 'node', name: '' })), false)
})

test('DISCARDFIX: DiscardConfirmOverlay portals to body as fixed secondary modal without backdrop-blur', () => {
  const dialogPath = path.resolve(import.meta.dirname, '../src/components/ui/dialog.tsx')
  const src = fs.readFileSync(dialogPath, 'utf8')
  const overlayStart = src.indexOf('function DiscardConfirmOverlay')
  const overlayEnd = src.indexOf('export { DiscardConfirmOverlay }')
  assert.ok(overlayStart !== -1 && overlayEnd > overlayStart, 'DiscardConfirmOverlay not found')
  const overlaySrc = src.slice(overlayStart, overlayEnd)

  assert.match(overlaySrc, /createPortal\(/, 'DiscardConfirmOverlay must portal to document.body')
  assert.match(overlaySrc, /document\.body/, 'DiscardConfirmOverlay must target document.body')
  assert.match(overlaySrc, /fixed inset-0 z-\[60\]/, 'DiscardConfirmOverlay must use fixed z-[60] backdrop')
  assert.doesNotMatch(overlaySrc, /backdrop-blur/, 'DiscardConfirmOverlay must not add backdrop-blur')
  assert.doesNotMatch(overlaySrc, /absolute inset-0/, 'DiscardConfirmOverlay must not use in-panel absolute overlay')
})
