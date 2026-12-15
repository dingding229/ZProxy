import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

const webRoot = path.resolve(import.meta.dirname, '..')
const readWeb = (rel) => fs.readFileSync(path.join(webRoot, rel), 'utf8')

test('OWRTCMD: NodeInstallCard provides Linux/OpenWrt SegmentedControl, hint, and fallback wget builders', () => {
  const src = readWeb('src/components/nodes/NodeInstallCard.tsx')
  assert.match(src, /Linux（systemd \/ Alpine）/, 'should show Linux（systemd / Alpine） option')
  assert.match(src, /label:\s*'OpenWrt'/, 'should show OpenWrt option')
  assert.match(src, /需 OpenWrt 22\.03 及以上，x86_64 或 arm64；缺少的依赖会自动安装/, 'should show OpenWrt hint text')
  assert.match(src, /与 OpenWrt（procd）/, 'CardDescription should mention OpenWrt (procd)')
  assert.match(src, /isOpenWrtOS\(nodeOs\)\s*\?\s*'openwrt'\s*:\s*'linux'/, 'should default to openwrt when nodeOs is OpenWrt')
  assert.match(src, /wget -O - --no-check-certificate/, 'should support OpenWrt insecure fallback')
  assert.match(src, /wget -O - \$\{shellSingleQuote\(scriptUrl\)\} \| sh -s -- uninstall --purge/, 'should support OpenWrt uninstall fallback')
})

test('OWRTCMD: NodeItem, CreateNodeResponse, ResetTokenResponse and callers wire OpenWrt command fields', () => {
  const types = readWeb('src/api/types/nodes.ts')
  for (const field of [
    'install_command_openwrt',
    'install_command_openwrt_insecure',
    'uninstall_command_openwrt',
  ]) {
    const matches = types.match(new RegExp(`\\b${field}\\?:\\s*string`, 'g')) || []
    assert.equal(matches.length, 3, `types/nodes.ts should declare ${field} on NodeItem, CreateNodeResponse, and ResetTokenResponse`)
  }

  for (const rel of [
    'src/components/TokenReveal.tsx',
    'src/components/nodes/NodeSettingsTab.tsx',
    'src/components/CreateNodeDialog.tsx',
    'src/pages/NodeDetailPage.tsx',
  ]) {
    const content = readWeb(rel)
    assert.match(content, /installCommandOpenWrt/, `${rel} should wire installCommandOpenWrt`)
    assert.match(content, /installCommandOpenWrtInsecure/, `${rel} should wire installCommandOpenWrtInsecure`)
    assert.match(content, /uninstallCommandOpenWrt/, `${rel} should wire uninstallCommandOpenWrt`)
  }
})
