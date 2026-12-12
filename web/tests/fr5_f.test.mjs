import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { formatAccessControlCapability } from '../src/components/nodes/nodeAccessControl.ts'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '../..')

test('FR5-F / FA-F: formatAccessControlCapability returns 未知 when capability field is missing and NodeOverviewTab uses 已下发', () => {
  assert.equal(formatAccessControlCapability(undefined), '未知')
  assert.equal(formatAccessControlCapability(null), '未知')
  assert.equal(formatAccessControlCapability(true), '支持严格模式')
  assert.equal(formatAccessControlCapability(false), '不支持严格模式')

  const overview = fs.readFileSync(
    path.join(repoRoot, 'web/src/components/nodes/NodeOverviewTab.tsx'),
    'utf8',
  )
  assert.match(overview, /已下发 rev/, 'NodeOverviewTab must show 已下发 rev instead of 已确认/已应用')
  assert.doesNotMatch(overview, /已确认 rev/, 'NodeOverviewTab must not show 已确认 rev for access control mode')
})

test('FR5-F / R5-20: e2e-f2.sh enforces same-clock full window and state.json pending_delivery/ACK + reconnect check', () => {
  const f2 = fs.readFileSync(path.join(repoRoot, 'scripts/dev/e2e-f2.sh'), 'utf8')
  // Case 4g: must read same-host kernel start time and require elapsed >= CONFIRM_SEC (no -2.0s slack)
  assert.match(f2, /AGENT_START_TS=/, 'Case 4g must capture same-clock AGENT_START_TS from /proc')
  assert.match(f2, /assert elapsed >= CONFIRM_SEC/, 'Case 4g must enforce strict full window elapsed >= CONFIRM_SEC')
  assert.doesNotMatch(f2, /CONFIRM_SEC - 2\.0/, 'Case 4g must not relax window by 2s')
  // Case 4h: must check pending_delivery cleared, exact 4-part acked_delivery_key match (no int-in-str), and reconnect no-redelivery
  assert.match(f2, /pending_delivery.*is None/, 'Case 4h must verify state.json.pending_delivery is cleared')
  assert.match(f2, /isinstance\(upg_id, int\) and upg_id > 0/, 'Case 4h must validate positive integer upgrade_id')
  assert.match(f2, /expected_ack_key = f\\?"\{db_inst\}:\{task_uid\}:\{upg_id\}:rolled_back\\?"/, 'Case 4h must construct exact 4-part delivery key')
  assert.match(f2, /assert ack_key == expected_ack_key/, 'Case 4h must compare acked_delivery_key by exact equality')
  assert.doesNotMatch(f2, /assert upg_id in ack_key/, 'Case 4h must not perform int-in-str check')
  assert.match(f2, /docker restart \$C_AGENT_RBCRASH/, 'Case 4h must trigger reconnect to verify no redelivery')
})

test('FR5-F / R5-21: CHANGELOG, DESIGN, and DEPLOY align drain budget, migration range, and downgrade rules', () => {
  const changelog = fs.readFileSync(path.join(repoRoot, 'CHANGELOG.md'), 'utf8')
  const design = fs.readFileSync(path.join(repoRoot, 'docs/DESIGN.md'), 'utf8')
  const deploy = fs.readFileSync(path.join(repoRoot, 'docs/DEPLOY.md'), 'utf8')

  assert.doesNotMatch(changelog, /恢复前 \*\*30 秒\*\*在途排空截止/, 'CHANGELOG must clarify per-barrier 30s drain budget')
  assert.doesNotMatch(changelog, /预留 `00058`/, 'CHANGELOG must no longer mark 00058 as placeholder')
  assert.match(changelog, /00057/, 'CHANGELOG must keep migration 00057 binding description')
  assert.match(changelog, /00058.*traffic_scope_reconciliations/, 'CHANGELOG must describe migration 00058')
  assert.match(changelog, /00059.*upgrade_slot_and_reconcile/, 'CHANGELOG must describe migration 00059')
  assert.match(changelog, /R5-14/, 'CHANGELOG known limitations must include R5-14')

  assert.doesNotMatch(design, /尽力将未确认流量汇总导出/, 'DESIGN must not use vague best-effort downgrade export wording')
  assert.doesNotMatch(design, /任何情况下不把数据报归给错误用户/, 'DESIGN must narrow absolute SOCKS5 UDP claim')
  assert.doesNotMatch(design, /预留 `00058`/, 'DESIGN must no longer mark 00058 as placeholder')
  assert.match(design, /00057.*00058.*00059/, 'DESIGN must list migrations 00057, 00058, and 00059')
  assert.match(design, /每个屏障各自具备 30 秒排空上限/, 'DESIGN must specify per-barrier 30s drain budget')

  assert.match(deploy, /每个屏障各自设置 30 秒排空上限/, 'DEPLOY must specify per-barrier 30s drain budget')
  assert.match(deploy, /拒绝导出/, 'DEPLOY must specify downgrade export rejection condition')
  assert.match(deploy, /R5-14/, 'DEPLOY known limitations must include R5-14')
})
