import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

const webRoot = path.resolve(import.meta.dirname, '..')
const readWeb = (rel) => fs.readFileSync(path.join(webRoot, rel), 'utf8')

test('B10: relays.ts distinguishes pure UDP as dns_only and excludes it from multi-hop RTT sum', () => {
  const src = readWeb('src/lib/relays.ts')
  assert.match(src, /export function isUdpOnlyForward\(/, 'should export isUdpOnlyForward helper')
  assert.match(src, /kind:\s*'dns_only'/, 'SingleHopLatencySummary & ForwardLatencySummary should support dns_only')
  assert.match(src, /anyDnsOnly\s*=\s*hops\.some\(/, 'multi-hop summary should check anyDnsOnly before summing RTT')
})

test('B10: ForwardShared and ForwardDetail render 仅 DNS 检查 for pure UDP instead of green ms', () => {
  const shared = readWeb('src/components/forwards/ForwardShared.tsx')
  assert.match(shared, /summary\.kind === 'dns_only'/, 'ForwardLatencyCell should handle dns_only')
  assert.match(shared, /仅 DNS 检查/, 'ForwardLatencyCell should render 仅 DNS 检查')
  assert.match(shared, /\(仅 DNS\)/, 'RelayTargetLink should render (仅 DNS) for UDP-only hop')

  const subCards = readWeb('src/pages/forwards/ForwardDetailSubCards.tsx')
  assert.match(subCards, /isUdpOnlyForward\(fwd\)/, 'ForwardTargetHealthCard should check isUdpOnlyForward')
  assert.match(subCards, /仅 DNS 检查/, 'ForwardTargetHealthCard should show 仅 DNS 检查 for pure UDP')

  const detailPage = readWeb('src/pages/ForwardDetailPage.tsx')
  assert.match(detailPage, /isUdpOnlyForward\(fwd\)/, 'ForwardDetailPage KPI should check isUdpOnlyForward')
})

test('B15: NodeInboundsTab builds forwardMap and passes it through NodeForwardsCards to RelayTargetLink', () => {
  const tab = readWeb('src/components/nodes/NodeInboundsTab.tsx')
  assert.match(tab, /forwardMap=\{forwardMap\}/, 'NodeInboundsTab must pass forwardMap to NodeForwardsCards')

  const cards = readWeb('src/components/nodes/NodeForwardsCards.tsx')
  assert.match(cards, /forwardMap\?:\s*Map<number,\s*Forward>/, 'NodeForwardsCards should accept forwardMap prop')
  const relayMatches = cards.match(/<RelayTargetLink\s+forward=\{f\}\s+forwardMap=\{forwardMap\}\s*\/>/g) || []
  assert.equal(relayMatches.length, 2, 'NodeForwardsCards desktop & mobile RelayTargetLink must receive forwardMap')
  assert.match(cards, /<ForwardTargetsCell\s+forward=\{f\}\s+forwardMap=\{forwardMap\}\s*\/>/, 'ForwardTargetsCell must receive forwardMap')
})

test('T01: Tooltip supports ReactNode content and ForwardShared uses Portal Tooltip without in-table absolute popovers', () => {
  const tooltip = readWeb('src/components/ui/tooltip.tsx')
  assert.match(tooltip, /content:\s*ReactNode/, 'Tooltip content prop should accept ReactNode')
  assert.match(tooltip, /createPortal\(/, 'Tooltip must render via createPortal')

  const shared = readWeb('src/components/forwards/ForwardShared.tsx')
  assert.match(shared, /import \{ Tooltip \} from '@\/components\/ui\/tooltip'/, 'ForwardShared should import Portal Tooltip')
  assert.doesNotMatch(
    shared,
    /top-\[calc\(100%\+6px\)\]/,
    'ForwardShared must not use in-table absolute hover popovers that clip inside overflow-x-auto',
  )
})
