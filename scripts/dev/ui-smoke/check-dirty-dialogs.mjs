#!/usr/bin/env node
/**
 * UIPOLISH1 静态脏表单弹窗检查脚本：
 * 扫描所有使用 <Dialog> / <Drawer> 且包含 <Input>/<Select>/<textarea> 的组件文件，
 * 要求必须传入 dirty= 属性，或在显式白名单中写明豁免理由（如只读/搜索/测试弹窗）。
 */
import fs from 'node:fs'
import path from 'node:path'

const ROOT = path.resolve(process.cwd(), 'web/src')

// 非编辑表单弹窗的显式白名单（每条必须说明理由）
const NON_FORM_DIALOG_ALLOWLIST = {
  'web/src/components/CommandPalette.tsx': '全局快捷搜索命令面板，无持久化表单数据',
  'web/src/components/history/ConfigHistoryPanel.tsx': 'Input/Select 位于页面筛选栏，Dialog 仅只读展示 JSON 差异',
  'web/src/components/inbounds/security/RealityProbeDialog.tsx': '临时只读 REALITY 探测工具弹窗，关闭不丢失持久化表单',
  'web/src/components/nodes/BatchUpgradeDialog.tsx': '目标版本选择 + 勾选节点批量触发升级，无文本输入表单',
  'web/src/components/routing/OutboundTestDialog.tsx': '临时连通性测试工具弹窗（测试 URL 不持久化）',
  'web/src/pages/ForwardsPage.tsx': 'Input/Select 位于页面筛选栏，Dialog 仅只读展示删除阻止引用列表',
  'web/src/pages/PlansPage.tsx': 'Dialog 仅展示套餐同步确认/预览，无编辑表单',
  'web/src/pages/portal/PortalOverviewTab.tsx': 'Dialog 仅只读展示订阅二维码/预览',
}

function walk(dir) {
  const out = []
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name)
    if (ent.isDirectory()) out.push(...walk(p))
    else if (/\.tsx$/.test(ent.name)) out.push(p)
  }
  return out
}

const files = walk(ROOT)
const failures = []
let checked = 0

for (const file of files) {
  const rel = path.relative(process.cwd(), file)
  if (rel.startsWith('web/src/components/ui/')) continue
  const src = fs.readFileSync(file, 'utf8')
  if (!/<(Dialog|Drawer)\b/.test(src)) continue
  if (!/<(Input|Select|textarea)\b/.test(src)) continue

  checked++
  if (Object.prototype.hasOwnProperty.call(NON_FORM_DIALOG_ALLOWLIST, rel)) continue
  if (!/\bdirty\s*=/.test(src)) {
    failures.push(rel)
  }
}

console.log(`[check-dirty-dialogs] checked ${checked} dialog/drawer files with inputs`)
console.log(`[check-dirty-dialogs] allowlisted (non-form): ${Object.keys(NON_FORM_DIALOG_ALLOWLIST).length}`)
console.log(`[check-dirty-dialogs] missing dirty prop: ${failures.length}`)
for (const f of failures) console.log(`  FAIL missing dirty=: ${f}`)

if (failures.length > 0) {
  process.exit(1)
}
console.log('[check-dirty-dialogs] PASS')
