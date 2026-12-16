import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const WEB_SRC_DIR = path.resolve(__dirname, '../src')

// 明确指代 Agent 机器的旧词，不得在前端界面文案中回流
const FORBIDDEN_TERMS = [
  '在线节点',
  '离线节点',
  '新建节点',
  '所属节点',
  '转发节点',
  '中转节点',
  '落地节点',
  '台节点',
  '选择节点',
  '检测节点',
  '节点域名',
  '节点离线',
  '本节点',
  '节点公网地址',
]

// 明确指代订阅条目的合法复合词，避免被上面的禁用词误匹配：
// - 「订阅转发节点」：SettingsBasicFormCard 中「订阅转发节点名称模板」（指订阅里的转发条目名称模板，而非转发服务器）
// - 「选择节点后」：portalUtils 客户端使用说明「在策略组中选择节点后开启连接」（指客户端选择订阅节点）
const ALLOWED_SUB_NODE_PHRASES = ['订阅转发节点', '选择节点后']

function walkSourceFiles(dir, baseDir = dir) {
  const results = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      results.push(...walkSourceFiles(fullPath, baseDir))
      continue
    }
    if (!entry.name.endsWith('.ts') && !entry.name.endsWith('.tsx')) {
      continue
    }
    const relPath = path.relative(baseDir, fullPath).split(path.sep).join('/')
    results.push({ fullPath, relPath })
  }
  return results
}

// 剥离单行与块级注释，保留换行符以维持行号准确
function stripCommentsPreserveLines(src) {
  let out = ''
  let i = 0
  const n = src.length
  while (i < n) {
    const ch = src[i]
    const next = src[i + 1]
    // 跳过字符串字面量，避免误把含 // 的 URL 或正则当作注释
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch
      out += ch
      i++
      while (i < n) {
        const c = src[i]
        out += c
        if (c === '\\' && i + 1 < n) {
          out += src[i + 1]
          i += 2
          continue
        }
        i++
        if (c === quote) break
      }
      continue
    }
    if (ch === '/' && next === '/') {
      i += 2
      while (i < n && src[i] !== '\n') {
        i++
      }
      continue
    }
    if (ch === '/' && next === '*') {
      i += 2
      while (i < n) {
        if (src[i] === '*' && src[i + 1] === '/') {
          i += 2
          break
        }
        if (src[i] === '\n') out += '\n'
        i++
      }
      continue
    }
    out += ch
    i++
  }
  return out
}

test('SRVNAME: web/src 不应包含指代服务器的旧词', () => {
  const files = walkSourceFiles(WEB_SRC_DIR)
  assert.ok(files.length > 0, 'expected web/src to contain TypeScript files')

  const violations = []
  for (const { fullPath, relPath } of files) {
    const raw = fs.readFileSync(fullPath, 'utf8')
    const stripped = stripCommentsPreserveLines(raw)
    const lines = stripped.split('\n')
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx]
      let scrubbed = line
      for (const allowed of ALLOWED_SUB_NODE_PHRASES) {
        scrubbed = scrubbed.replaceAll(allowed, '')
      }
      for (const term of FORBIDDEN_TERMS) {
        if (scrubbed.includes(term)) {
          violations.push(`${relPath}:${idx + 1}: 命中禁用词「${term}」 → ${line.trim()}`)
        }
      }
    }
  }

  assert.deepEqual(
    violations,
    [],
    `发现未替换的服务器旧词：\n${violations.join('\n')}`,
  )
})

test('SRVNAME: 概览协议用量占比明确使用「个订阅节点」避免歧义', () => {
  const content = fs.readFileSync(
    path.join(WEB_SRC_DIR, 'pages/dashboard/DashboardInsightsRow.tsx'),
    'utf8',
  )
  assert.match(content, /\{item\.count\} 个订阅节点/)
})
