import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_CREATE_ACCESS_LOG,
  DEFAULT_CREATE_SNELL_IPV6,
  applyProtocolSwitchValues,
  resolveEditAccessLog,
  resolveEditSnellIPv6,
} from '../src/components/inbounds/inboundDefaults.ts'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const inboundsDir = path.resolve(__dirname, '../src/components/inbounds')

test('INBDEFAULT: 新建入站默认开启访问日志与 Snell IPv6 监听', () => {
  assert.equal(DEFAULT_CREATE_ACCESS_LOG, true)
  assert.equal(DEFAULT_CREATE_SNELL_IPV6, true)

  const typesSrc = fs.readFileSync(path.join(inboundsDir, 'types.ts'), 'utf8')
  assert.match(typesSrc, /accessLog:\s*DEFAULT_CREATE_ACCESS_LOG/)
  assert.match(typesSrc, /ipv6:\s*DEFAULT_CREATE_SNELL_IPV6/)

  const dialogSrc = fs.readFileSync(path.join(inboundsDir, 'InboundFormDialog.tsx'), 'utf8')
  assert.match(dialogSrc, /description="默认开启；在服务器本地记录连接目标域名与 IP/)
  assert.doesNotMatch(dialogSrc, /description="默认关闭；/)
})

test('INBDEFAULT: 编辑已有关闭的入站保持关闭，不因新建默认值被改为开启', () => {
  assert.equal(resolveEditAccessLog(false), false)
  assert.equal(resolveEditAccessLog(undefined), false)
  assert.equal(resolveEditAccessLog(true), true)

  assert.equal(resolveEditSnellIPv6({}), false)
  assert.equal(resolveEditSnellIPv6({ ipv6: false }), false)
  assert.equal(resolveEditSnellIPv6(undefined), false)
  assert.equal(resolveEditSnellIPv6({ ipv6: true }), true)

  const submitSrc = fs.readFileSync(path.join(inboundsDir, 'inboundFormSubmit.ts'), 'utf8')
  assert.match(submitSrc, /next\.accessLog\s*=\s*resolveEditAccessLog\(d\.access_log\)/)

  const protoSrc = fs.readFileSync(path.join(inboundsDir, 'protocol/index.ts'), 'utf8')
  assert.match(protoSrc, /ipv6:\s*resolveEditSnellIPv6\(s\)/)
})

test('INBDEFAULT: 手动关闭访问日志与 Snell IPv6 后切换协议再切回不被悄悄复原', () => {
  const initial = {
    protocol: 'snell',
    transport: '',
    security: '',
    accessLog: DEFAULT_CREATE_ACCESS_LOG,
    snell: { version: 6, ipv6: DEFAULT_CREATE_SNELL_IPV6 },
  }
  // 用户手动关闭两项开关
  const userEdited = {
    ...initial,
    accessLog: false,
    snell: { ...initial.snell, ipv6: false },
  }

  // 切换到 vless 再切回 snell
  const switchedToVless = applyProtocolSwitchValues(userEdited, 'vless', {
    transport: 'tcp',
    security: 'reality',
  })
  assert.equal(switchedToVless.protocol, 'vless')
  assert.equal(switchedToVless.accessLog, false)
  assert.equal(switchedToVless.snell.ipv6, false)

  const switchedBackToSnell = applyProtocolSwitchValues(switchedToVless, 'snell', {
    transport: '',
    security: '',
  })
  assert.equal(switchedBackToSnell.protocol, 'snell')
  assert.equal(switchedBackToSnell.accessLog, false)
  assert.equal(switchedBackToSnell.snell.ipv6, false)
})
