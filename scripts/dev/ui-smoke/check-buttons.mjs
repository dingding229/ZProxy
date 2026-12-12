#!/usr/bin/env node
/**
 * UIPOLISH1 静态按钮检查脚本：
 * 1. 检查所有 <Button> 均显式传了 variant（零漏传）
 * 2. 检查没有 type="submit" 且 variant="outline" 的写操作提交按钮
 * 3. 检查每个 Dialog/Drawer 的 footer 块里没有并排超过 1 个 variant="default"
 * 4. 统计业务代码中的原生 <button>（供交付报告审计）
 */
import fs from 'node:fs'
import path from 'node:path'

const ROOT = path.resolve(process.cwd(), 'web/src')

function walk(dir) {
  const out = []
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name)
    if (ent.isDirectory()) out.push(...walk(p))
    else if (/\.(tsx|ts)$/.test(ent.name)) out.push(p)
  }
  return out
}

// 只读查询/搜索表单的 submit 按钮按 §1.2 使用 outline（非写操作）
const READONLY_SUBMIT_ALLOWLIST = new Set([
  'web/src/components/ipblocks/IPBlockLookupCard.tsx',
  'web/src/components/ipblocks/IPBlocksTab.tsx',
  'web/src/components/users/UserAccessLogTab.tsx',
])

// 从 footer={ 开始按大括号深度提取完整 footer 表达式
function extractFooterBlocks(src) {
  const blocks = []
  const re = /\bfooter\s*=\s*\{/g
  let m
  while ((m = re.exec(src))) {
    const start = m.index + m[0].length
    let depth = 1
    let i = start
    while (i < src.length && depth > 0) {
      const ch = src[i]
      if (ch === '{') depth++
      else if (ch === '}') depth--
      i++
    }
    const line = src.slice(0, m.index).split('\n').length
    blocks.push({ line, body: src.slice(start, i - 1) })
  }
  return blocks
}

const files = walk(ROOT)
const missingVariant = []
const outlineSubmit = []
const multiDefaultFooter = []
const rawButtons = []

for (const file of files) {
  const rel = path.relative(process.cwd(), file)
  const src = fs.readFileSync(file, 'utf8')

  // 1 & 2: 检查所有 <Button ...> 开标签
  const btnRe = /<Button\b([\s\S]*?)>/g
  let m
  while ((m = btnRe.exec(src))) {
    const attrs = m[1]
    const line = src.slice(0, m.index).split('\n').length
    if (!/\bvariant\s*=/.test(attrs)) {
      missingVariant.push(`${rel}:${line}`)
    }
    if (
      /\btype\s*=\s*["']submit["']/.test(attrs) &&
      /\bvariant\s*=\s*["']outline["']/.test(attrs) &&
      !READONLY_SUBMIT_ALLOWLIST.has(rel)
    ) {
      outlineSubmit.push(`${rel}:${line}`)
    }
  }

  // 3: 检查每个 footer 块内未拆分支的 variant="default" 数量（按互斥分支 ? / : 拆分后每分支最多 1 个）
  for (const fb of extractFooterBlocks(src)) {
    // 若包含条件分支（如多步骤向导），按 JSX 片段 <>...</> 或顶层分支分别检查
    const fragments = fb.body.includes('<>') ? fb.body.split('<>') : [fb.body]
    for (const frag of fragments) {
      const defaults = frag.match(/<Button\b[^>]*\bvariant\s*=\s*["']default["']/g) || []
      if (defaults.length > 1) {
        multiDefaultFooter.push(`${rel}:${fb.line} (${defaults.length} default buttons in same footer branch)`)
      }
    }
  }

  // 4: 统计业务代码中的原生 <button（排除 components/ui/）
  if (!rel.startsWith('web/src/components/ui/')) {
    const rawRe = /<button\b/g
    let rm
    while ((rm = rawRe.exec(src))) {
      const line = src.slice(0, rm.index).split('\n').length
      rawButtons.push(`${rel}:${line}`)
    }
  }
}

console.log(`[check-buttons] scanned ${files.length} files`)
console.log(`[check-buttons] missing variant: ${missingVariant.length}`)
for (const x of missingVariant) console.log(`  FAIL missing variant: ${x}`)
console.log(`[check-buttons] outline submit: ${outlineSubmit.length}`)
for (const x of outlineSubmit) console.log(`  FAIL outline submit: ${x}`)
console.log(`[check-buttons] multi-default footer: ${multiDefaultFooter.length}`)
for (const x of multiDefaultFooter) console.log(`  FAIL multi-default footer: ${x}`)
console.log(`[check-buttons] raw <button> outside components/ui: ${rawButtons.length}`)

if (missingVariant.length > 0 || outlineSubmit.length > 0 || multiDefaultFooter.length > 0) {
  process.exit(1)
}
console.log('[check-buttons] PASS')
