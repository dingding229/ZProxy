import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

const webRoot = path.resolve(import.meta.dirname, '..')
const readWeb = (rel) => fs.readFileSync(path.join(webRoot, rel), 'utf8')

test('B14: NodeSettingsTab shows historical snapshot hint when local_addrs_stale is true', () => {
  const types = readWeb('src/api/types/nodes.ts')
  assert.match(types, /local_addrs_stale\?:\s*boolean/, 'Node interface should include local_addrs_stale')

  const tab = readWeb('src/components/nodes/NodeSettingsTab.tsx')
  assert.match(tab, /node\.local_addrs_stale/, 'NodeSettingsTab should check node.local_addrs_stale')
  assert.match(tab, /历史快照/, 'NodeSettingsTab should show 历史快照 badge')
  assert.match(tab, /Agent 未上报最新地址/, 'NodeSettingsTab should indicate Agent did not report latest addresses')
})

test('N10: userAccessEntrySchema includes protocol and UserAccessLog renders protocol badge', () => {
  const types = readWeb('src/api/types/users.ts')
  assert.match(types, /protocol:\s*z\.string\(\)\.optional\(\)\.default\(''\)/, 'userAccessEntrySchema should define optional protocol')

  const table = readWeb('src/components/users/UserAccessLogTable.tsx')
  assert.match(table, /formatAccessProtocol/, 'UserAccessLogTable should format protocol')
  assert.match(table, /协议：/, 'UserAccessLogTable should display protocol badge')

  const tab = readWeb('src/components/users/UserAccessLogTab.tsx')
  assert.match(tab, /formatAccessProtocol/, 'UserAccessLogTab mobile card should also display protocol')
  assert.match(tab, /协议：/, 'UserAccessLogTab mobile card should display protocol badge')
})

test('N12: IssuesTab controls batch resolve button by filtered_unresolved and handles count_error', () => {
  const api = readWeb('src/api/systemLogs.ts')
  assert.match(api, /count_error\?:\s*boolean/, 'ErrorLogsResponse should declare optional count_error')

  const tab = readWeb('src/components/logs/IssuesTab.tsx')
  assert.match(tab, /resolveTargetCount > 0 && !data\?\.count_error/, 'batch resolve button should be controlled by resolveTargetCount and !count_error')
  assert.match(tab, /data\?\.count_error/, 'IssuesTab should render a warning when count_error is true')
})
