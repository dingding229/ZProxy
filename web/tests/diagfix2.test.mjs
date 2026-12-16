import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import {
  SNELL_NFT_MISSING_TITLE,
  SNELL_NFT_RESTART_COMMANDS,
  buildSnellNftAttentionItems,
  isNodeSnellNftMissing,
  isSnellNftMissingWarningText,
  parseAgentSemver,
  supportsSnellNftAutoRecover,
} from '../src/lib/snellNftAlert.ts'

const webRoot = path.resolve(import.meta.dirname, '..')
const readWeb = (rel) => fs.readFileSync(path.join(webRoot, rel), 'utf8')

test('DIAGFIX2-A3: recognizes missing nft binary warnings and rejects kernel/table/permission errors', () => {
  assert.equal(
    isSnellNftMissingWarningText(
      'warning: snell traffic accounting unavailable: nft: nft binary not found: exec: "nft": executable file not found in $PATH',
    ),
    true,
  )
  assert.equal(
    isSnellNftMissingWarningText('warning: snell audit nft sync failed: exec: "nft": executable file not found in $PATH'),
    true,
  )
  // 反例：内核缺模块或表不存在也会返回 No such file or directory，绝不能误判为缺 nftables
  assert.equal(
    isSnellNftMissingWarningText(
      'warning: snell traffic accounting unavailable: nft: exit status 1 (Error: Could not process rule: No such file or directory)',
    ),
    false,
  )
  assert.equal(
    isSnellNftMissingWarningText('warning: snell audit nft sync failed: nft unavailable'),
    false,
  )
  assert.equal(
    isSnellNftMissingWarningText(
      'warning: snell traffic accounting unavailable: nft: permission denied (requires CAP_NET_ADMIN)',
    ),
    false,
  )
  assert.equal(isSnellNftMissingWarningText('some unrelated warning'), false)
})

test('DIAGFIX2-A3: version detection distinguishes Agent >= 1.0.5 auto-recover vs older Agent restart required', () => {
  assert.deepEqual(parseAgentSemver('1.0.5'), { major: 1, minor: 0, patch: 5, prerelease: '' })
  assert.deepEqual(parseAgentSemver('v1.2.3'), { major: 1, minor: 2, patch: 3, prerelease: '' })
  assert.deepEqual(parseAgentSemver('1.0.5-rc1'), { major: 1, minor: 0, patch: 5, prerelease: 'rc1' })
  assert.equal(parseAgentSemver(''), null)
  assert.equal(parseAgentSemver('dev'), null)

  assert.equal(supportsSnellNftAutoRecover('1.0.5'), true)
  assert.equal(supportsSnellNftAutoRecover('v1.0.6'), true)
  assert.equal(supportsSnellNftAutoRecover('1.1.0'), true)
  assert.equal(supportsSnellNftAutoRecover('2.0.0'), true)

  assert.equal(supportsSnellNftAutoRecover('1.0.4'), false)
  assert.equal(supportsSnellNftAutoRecover('1.0.0'), false)
  assert.equal(supportsSnellNftAutoRecover('1.0.5-rc1'), false)
  assert.equal(supportsSnellNftAutoRecover(''), false)
  assert.equal(supportsSnellNftAutoRecover(undefined), false)
  assert.equal(supportsSnellNftAutoRecover('dev'), false)
  assert.ok(SNELL_NFT_RESTART_COMMANDS.some((c) => c.cmd.includes('systemctl restart zproxy-agent')))
})

test('DIAGFIX2-A3: isNodeSnellNftMissing and buildSnellNftAttentionItems adapt copy to agent_version', () => {
  assert.equal(isNodeSnellNftMissing({ online: true, snell_nft_missing: true }), true)
  assert.equal(isNodeSnellNftMissing({ online: false, snell_nft_missing: true }), false)

  // 旧 Agent / 详情页兜底：仅在有启用 Snell 入站时识别 ConfigResult 告警
  const oldCfgRes = {
    revision: 3,
    ok: true,
    errors: [
      {
        tag: 'demo-snell',
        error: 'warning: snell traffic accounting unavailable: nft: nft binary not found',
      },
    ],
  }
  assert.equal(isNodeSnellNftMissing({ online: true, snell_nft_missing: false }, oldCfgRes, true), true)
  assert.equal(isNodeSnellNftMissing({ online: true, snell_nft_missing: false }, oldCfgRes, false), false)

  const items = buildSnellNftAttentionItems([
    { id: 1, name: 'Demo HK Old', online: true, snell_nft_missing: true, agent_version: '1.0.4' },
    { id: 2, name: 'Demo JP New', online: true, snell_nft_missing: true, agent_version: '1.0.5' },
    { id: 3, name: 'Demo SG Off', online: false, snell_nft_missing: true, agent_version: '1.0.5' },
  ])
  assert.equal(items.length, 2)
  assert.equal(items[0].title, `Demo HK Old：${SNELL_NFT_MISSING_TITLE}`)
  assert.equal(items[0].to, '/nodes/$nodeId')
  assert.equal(items[0].params.nodeId, '1')
  assert.match(items[0].subtitle, /安装 nftables 后需重启 Agent/)
  assert.match(items[0].subtitle, /systemctl restart zproxy-agent/)
  assert.doesNotMatch(items[0].subtitle, /无需重启/)

  assert.equal(items[1].title, `Demo JP New：${SNELL_NFT_MISSING_TITLE}`)
  assert.match(items[1].subtitle, /自动恢复 Snell 计量/)
})

test('DIAGFIX2-A3: DashboardPage and NodeDetailPage wire SnellNftMissing alerts', () => {
  const dash = readWeb('src/pages/DashboardPage.tsx')
  assert.match(dash, /buildSnellNftAttentionItems\(nodes\)/)
  const detail = readWeb('src/pages/NodeDetailPage.tsx')
  assert.match(detail, /<SnellNftMissingBanner/)
  assert.match(detail, /agentVersion=\{node\.agent_version\}/)
  const banner = readWeb('src/components/nodes/SnellNftMissingBanner.tsx')
  assert.match(banner, /SNELL_NFT_MISSING_TITLE/)
  assert.match(banner, /supportsSnellNftAutoRecover/)
  assert.match(banner, /SNELL_NFT_RESTART_COMMANDS/)
  assert.match(banner, /服务器/)
})
