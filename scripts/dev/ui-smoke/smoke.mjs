#!/usr/bin/env node
// U1 前端冒烟回归脚本（在测试服务器的 Playwright 容器内运行）。
// 自动从 web/src/router.tsx 提取全部路由，结合真实后端种子数据遍历检查：
//   - 无未捕获 JS 异常（pageerror）
//   - 无非白名单 console.error
//   - 无非白名单 5xx / 4xx 接口响应
//   - 页面主体非空
//   - 桌面 1440x900 与移动 390x844 各截一张图
//   - 3 条关键交互：新建 Socks5 入站、编辑用户并刷新持久化、删除转发规则

import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'
import { runInteractionTopology, runInteractionTopologyReal } from './topology-smoke.mjs'

const require = createRequire(import.meta.url)
const { chromium } = require('playwright-core')

const BASE_URL = (process.env.UI_SMOKE_BASE_URL || 'http://zproxy-ui-web:8080').replace(/\/+$/, '')
const ADMIN_USER = process.env.UI_SMOKE_ADMIN_USER || 'admin'
const ADMIN_PASS = process.env.UI_SMOKE_ADMIN_PASS || 'zproxy-ui-smoke-2026'
const ROUTER_FILE = process.env.UI_SMOKE_ROUTER_FILE || '/src/web/src/router.tsx'
const SCREENSHOT_DIR = process.env.UI_SMOKE_SCREENSHOT_DIR || '/tmp/ui-smoke-shots'
const SEED_IDS = JSON.parse(process.env.UI_SMOKE_SEED_IDS || '{}')
const DISABLE_WHITELIST = process.env.UI_SMOKE_DISABLE_WHITELIST === '1'
const EXTRA_ROUTES = (process.env.UI_SMOKE_EXTRA_ROUTES || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean)

// 明确记录白名单原因；当 UI_SMOKE_DISABLE_WHITELIST=1 时清空以验证脚本失败检测能力。
const CONSOLE_ERROR_WHITELIST = DISABLE_WHITELIST
  ? []
  : [
      {
        reason: '未登录访问 /login 时，前端 /api/auth/me 探活返回 401 产生的浏览器资源错误日志',
        match: (text, routePath) => routePath === '/login' && text.includes('401'),
      },
      {
        reason: '未登录用户门户访问 /portal* 时，前端 /api/portal/me 探活返回 401 属正常（独立于管理员会话）',
        match: (text, routePath) => routePath.startsWith('/portal') && text.includes('401'),
      },
      {
        reason: 'dev 环境未预装 GeoIP 数据库时，/api/ipgeo/lookup 返回 503 产生的浏览器资源错误日志',
        match: (text) => text.includes('503') && text.toLowerCase().includes('service unavailable'),
      },
      {
        reason: '节点尚未执行过升级时，GET /api/nodes/:id/upgrade 返回 404（无升级记录）',
        match: (text, routePath) => routePath.startsWith('/nodes/') && text.includes('404'),
      },
    ]

const HTTP_STATUS_WHITELIST = DISABLE_WHITELIST
  ? []
  : [
      {
        reason: '未登录态在 /login 页面检查会话，/api/auth/me 返回 401 属正常',
        match: (status, url, routePath) =>
          routePath === '/login' && status === 401 && url.includes('/api/auth/me'),
      },
      {
        reason: '未登录用户门户在 /portal* 检查会话，/api/portal/me 返回 401 属正常',
        match: (status, url, routePath) =>
          routePath.startsWith('/portal') && status === 401 && url.includes('/api/portal/me'),
      },
      {
        reason: 'dev 容器可能未预装 GeoIP 库，/api/ipgeo/lookup 返回 503 ipgeo_unavailable 属预期',
        match: (status, url) => status === 503 && url.includes('/api/ipgeo/lookup'),
      },
      {
        reason: '节点无历史升级记录时，GET /api/nodes/:id/upgrade 返回 404 属正常',
        match: (status, url) => status === 404 && /\/api\/nodes\/\d+\/upgrade$/.test(new URL(url).pathname),
      },
    ]

/**
 * 从 web/src/router.tsx 自动提取所有 createRoute({ ... path: '...' }) 路由定义。
 */
function discoverRoutes(routerFile) {
  const src = fs.readFileSync(routerFile, 'utf8')
  const routes = []
  const seen = new Set()
  const re = /createRoute\(\s*\{[\s\S]*?path\s*:\s*['"`]([^'"`]+)['"`]/g
  let m
  while ((m = re.exec(src)) !== null) {
    const raw = m[1]
    if (!seen.has(raw)) {
      seen.add(raw)
      routes.push(raw)
    }
  }
  if (routes.length === 0) {
    throw new Error(`No routes discovered from ${routerFile}`)
  }
  return routes
}

function resolveRoute(rawPath, seed) {
  const map = {
    nodeId: seed.node_id ?? 1,
    userId: seed.user_id ?? 1,
    inboundId: seed.inbound_id ?? 1,
    forwardId: seed.forward_id ?? 1,
    certificateId: seed.certificate_id ?? 1,
    outboundId: seed.outbound_id ?? 1,
    routeSetId: seed.route_set_id ?? 1,
    id: seed.node_id ?? 1,
  }
  return rawPath.replace(/[$:]([A-Za-z0-9_]+)/g, (_, key) => {
    if (map[key] === undefined) {
      throw new Error(`Unmapped route param "${key}" in "${rawPath}"`)
    }
    return String(map[key])
  })
}

function slugifyRoute(p) {
  if (p === '/') return 'index'
  return p.replace(/^\/+/, '').replace(/[^A-Za-z0-9_-]+/g, '_')
}

function isWhitelistedConsole(text, routePath) {
  return CONSOLE_ERROR_WHITELIST.some((w) => w.match(text, routePath))
}

function isWhitelistedHTTP(status, url, routePath) {
  return HTTP_STATUS_WHITELIST.some((w) => w.match(status, url, routePath))
}

// 使用 Node 侧轮询 + page.evaluate，避免 Playwright waitForFunction 在严格 CSP（无 unsafe-eval）下触发 EvalError。
async function waitForPageReady(page, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const ready = await page.evaluate(() => {
      const root = document.getElementById('root')
      if (!root) return false
      const text = (root.innerText || '').trim()
      if (text.length === 0) return false
      // 等待 Suspense 骨架屏（aria-label="页面加载中"）与登录态验证占位消失
      if (root.querySelector('[aria-busy="true"][aria-label="页面加载中"]')) return false
      if (text === '正在验证登录状态...' || text === '正在加载...') return false
      return true
    })
    if (ready) return
    await page.waitForTimeout(100)
  }
  throw new Error(`waitForPageReady timeout after ${timeoutMs}ms`)
}

async function checkRoute(context, rawRoute, resolvedPath, viewport, shotSuffix) {
  const page = await context.newPage()
  await page.setViewportSize(viewport)

  const pageErrors = []
  const consoleErrors = []
  const badResponses = []

  page.on('pageerror', (err) => {
    pageErrors.push(err.message || String(err))
  })
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text()
      if (!isWhitelistedConsole(text, resolvedPath)) {
        consoleErrors.push(text)
      }
    }
  })
  page.on('response', (resp) => {
    const contentType = (resp.headers()['content-type'] || '').toLowerCase()
    // SSE / EventSource 长连接不计入未完成请求或错误
    if (contentType.includes('text/event-stream')) {
      return
    }
    const status = resp.status()
    const url = resp.url()
    if (status >= 400) {
      if (!isWhitelistedHTTP(status, url, resolvedPath)) {
        badResponses.push(`${status} ${resp.request().method()} ${new URL(url).pathname}`)
      }
    }
  })

  const targetURL = `${BASE_URL}${resolvedPath}`
  let navErr = null
  try {
    const resp = await page.goto(targetURL, { waitUntil: 'load', timeout: 25000 })
    if (!resp || resp.status() >= 400) {
      badResponses.push(`NAV ${resp ? resp.status() : 'NO_RESP'} ${resolvedPath}`)
    }
    await waitForPageReady(page)
    // 额外等待 1.5s 收集异步接口与渲染错误（不依赖 networkidle，兼容 SSE 与定时轮询）
    await page.waitForTimeout(1500)
  } catch (err) {
    navErr = err.message || String(err)
  }

  let bodyTextLen = 0
  let rootHtmlLen = 0
  let overflowIssues = []
  try {
    const metrics = await page.evaluate(() => {
      const root = document.getElementById('root')
      const docEl = document.documentElement
      const docOverflow = docEl.scrollWidth > docEl.clientWidth + 1
        ? `documentElement scrollWidth=${docEl.scrollWidth} > clientWidth=${docEl.clientWidth}`
        : null

      const describeEl = (el) => {
        let sel = el.tagName.toLowerCase()
        if (el.id) sel += `#${el.id}`
        const cls = typeof el.className === 'string'
          ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 3).join('.')
          : ''
        if (cls) sel += `.${cls}`
        return sel
      }

      const innerOverflows = []
      const tdOverflows = []
      const all = document.querySelectorAll('*')
      for (const el of all) {
        if (el === docEl || el === document.body) continue
        if (el.clientWidth <= 0 || el.clientHeight <= 0) continue
        const cs = window.getComputedStyle(el)
        if (cs.display === 'none' || cs.visibility === 'hidden') continue
        if (
          (cs.overflowX === 'auto' || cs.overflowX === 'scroll') &&
          !el.hasAttribute('data-allow-h-scroll') &&
          el.scrollWidth > el.clientWidth + 1
        ) {
          innerOverflows.push(`${describeEl(el)} (scrollWidth=${el.scrollWidth} > clientWidth=${el.clientWidth}, overflowX=${cs.overflowX})`)
          if (innerOverflows.length >= 5) break
        }
        if (el.tagName === 'TD' && el.scrollWidth > el.clientWidth + 2 && cs.overflowX !== 'hidden' && cs.overflowX !== 'clip') {
          const snippet = (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 40)
          tdOverflows.push(`td "${snippet}" (scrollWidth=${el.scrollWidth} > clientWidth=${el.clientWidth}, overflowX=${cs.overflowX})`)
          if (tdOverflows.length >= 5) break
        }
      }

      return {
        htmlLen: root ? root.innerHTML.trim().length : 0,
        textLen: root ? (root.innerText || '').trim().length : 0,
        docOverflow,
        innerOverflows,
        tdOverflows,
      }
    })
    rootHtmlLen = metrics.htmlLen
    bodyTextLen = metrics.textLen
    if (metrics.docOverflow) {
      overflowIssues.push(`h-scroll(${viewport.width}px): ${metrics.docOverflow}`)
    }
    for (const ov of metrics.innerOverflows) {
      overflowIssues.push(`h-scroll(${viewport.width}px): ${ov}`)
    }
    for (const td of metrics.tdOverflows) {
      overflowIssues.push(`td-overflow(${viewport.width}px): ${td}`)
    }
  } catch (err) {
    pageErrors.push(`evaluate failed: ${err.message}`)
  }

  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true })
  const shotPath = path.join(SCREENSHOT_DIR, `${slugifyRoute(resolvedPath)}-${shotSuffix}.png`)
  try {
    await page.screenshot({ path: shotPath, fullPage: false })
  } catch {
    // 截图失败不覆盖主错误
  }

  await page.close()

  const issues = []
  if (navErr) issues.push(`navigation: ${navErr}`)
  if (rootHtmlLen === 0 || bodyTextLen === 0) {
    issues.push(`empty page body (rootHtml=${rootHtmlLen}, textLen=${bodyTextLen})`)
  }
  for (const e of pageErrors) issues.push(`pageerror: ${e}`)
  for (const e of consoleErrors) issues.push(`console.error: ${e}`)
  for (const r of badResponses) issues.push(`http: ${r}`)
  for (const o of overflowIssues) issues.push(o)

  return {
    rawRoute,
    resolvedPath,
    viewport: shotSuffix,
    ok: issues.length === 0,
    issues,
  }
}

async function loginUI(context) {
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto(`${BASE_URL}/login`, { waitUntil: 'load', timeout: 25000 })
  await waitForPageReady(page)
  await page.fill('input[name="username"], #username', ADMIN_USER)
  await page.fill('input[name="password"], #password, input[type="password"]', ADMIN_PASS)
  await Promise.all([
    page.waitForURL((u) => !u.pathname.endsWith('/login'), { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ])
  await waitForPageReady(page)
  await page.close()
}

async function runInteractionCreateSocks5(context) {
  const name = 'interaction:create-socks5-inbound'
  const tag = 'ui-smoke-socks'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '新建入站' }).first().click()
    await page.locator('#ib-name').waitFor({ state: 'visible', timeout: 10000 })
    await page.locator('#ib-name').fill(tag)
    // 展开「高级选项（内部标识）」填写自定义 tag
    await page.locator('form#inbound-form summary', { hasText: /高级选项/ }).first().click()
    await page.locator('#ib-tag').waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('#ib-tag').fill(tag)

    // 选择协议 Socks5（自定义 Select 组件）
    const protoField = page.locator('form#inbound-form').locator('div', { has: page.locator('label', { hasText: /^协议$/ }) }).first()
    await protoField.locator('button').first().click()
    await page.getByRole('option', { name: /SOCKS5/i }).or(page.locator('[role="listbox"] button, [role="option"]', { hasText: /SOCKS5/i })).first().click()

    // 填写空闲端口 18199
    const portInput = page.locator('#ib-port').or(page.locator('form#inbound-form input[type="number"]').first())
    await portInput.fill('18199')

    await page.getByRole('button', { name: '创建并下发' }).click()
    await page.locator('#ib-tag').waitFor({ state: 'hidden', timeout: 15000 })
    await page.waitForTimeout(500)
    await page.getByText(tag).first().waitFor({ state: 'visible', timeout: 10000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionEditUser(context) {
  const name = 'interaction:edit-user-persist'
  const noteVal = 'ui-smoke-quota-100gb'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '编辑 ui-user-1' }).first().click()
    await page.locator('form#user-form').waitFor({ state: 'visible', timeout: 10000 })
    await page.locator('form#user-form input[name="note"], #user-note').first().fill(noteVal)
    await page.getByRole('button', { name: '保存更改' }).click()
    await page.locator('form#user-form').waitFor({ state: 'hidden', timeout: 15000 })

    // 刷新页面确认持久化仍在
    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText(noteVal).first().waitFor({ state: 'visible', timeout: 10000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionRealitySelfStealSNI(context) {
  const name = 'interaction:reality-self-steal-sni'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '新建入站' }).first().click()
    await page.locator('#ib-sni').waitFor({ state: 'visible', timeout: 10000 })

    // 1. 默认偷别人模式 SNI 为 www.microsoft.com
    const initialSni = await page.locator('#ib-sni').inputValue()
    if (!initialSni.includes('microsoft.com')) {
      issues.push(`expected default SNI to include microsoft.com, got "${initialSni}"`)
    }

    // 2. 切到「偷自己」后应清空默认 SNI
    await page.getByRole('button', { name: /偷自己/ }).click()
    await page.waitForTimeout(200)
    const selfSniEmpty = await page.locator('#ib-sni').inputValue()
    if (selfSniEmpty !== '') {
      issues.push(`expected SNI cleared after switching to self-steal, got "${selfSniEmpty}"`)
    }

    // 3. 切回「偷别人」应恢复回落目标对应的默认 SNI
    await page.getByRole('button', { name: /偷别人/ }).click()
    await page.waitForTimeout(200)
    const restoredSni = await page.locator('#ib-sni').inputValue()
    if (!restoredSni.includes('microsoft.com')) {
      issues.push(`expected SNI restored on switch back to other, got "${restoredSni}"`)
    }

    // 4. 再切到「偷自己」并选择种子证书 ui-self-cert，SNI 自动填入 ui.local.test
    await page.getByRole('button', { name: /偷自己/ }).click()
    await page.waitForTimeout(300)
    const certField = page.locator('form#inbound-form').locator('div', { has: page.locator('label', { hasText: /选择证书/ }) }).first()
    await certField.locator('button').first().click()
    await page.getByRole('option', { name: /ui-self-cert/i }).or(page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-self-cert/i })).first().click()
    await page.waitForTimeout(200)
    const certSni = await page.locator('#ib-sni').inputValue()
    if (certSni !== 'ui.local.test') {
      issues.push(`expected SNI auto-filled to "ui.local.test", got "${certSni}"`)
    }

    // 5. 输入不被证书覆盖的 SNI，应即时显示前端校验错误
    await page.locator('#ib-sni').fill('other.example.com')
    await page.waitForTimeout(200)
    await page.getByText(/未被所选证书覆盖/).first().waitFor({ state: 'visible', timeout: 5000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionDeleteForward(context) {
  const name = 'interaction:delete-forward'
  const fwdName = 'ui-fwd-del'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const row = page.locator('tr', { hasText: fwdName }).first()
    await row.waitFor({ state: 'visible', timeout: 10000 })
    await row.getByRole('button', { name: '删除' }).click()
    await page.getByRole('button', { name: '确认删除' }).click()
    await row.waitFor({ state: 'hidden', timeout: 15000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionPortRangeRelayUI(context) {
  const name = 'interaction:port-range-relay-ui'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    // 1. 入站列表中 ui-snell 不再显示「仅直连」
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const snellRow = page.locator('tbody tr', { hasText: 'Snell' }).first()
    await snellRow.waitFor({ state: 'visible', timeout: 10000 })
    const rowText = await snellRow.innerText()
    if (rowText.includes('仅直连')) {
      issues.push('ui-snell row still displays "仅直连"')
    }

    // 2. 进入 ui-snell 详情页，确认「添加转发」按钮可用且无禁用提示
    await snellRow.locator('a[href*="/inbounds/"]').first().click()
    await waitForPageReady(page)
    const addBtn = page.getByRole('button', { name: '添加转发' }).first()
    await addBtn.waitFor({ state: 'visible', timeout: 10000 })
    if (await addBtn.isDisabled()) {
      issues.push('Add relay button is still disabled on Snell inbound detail')
    }
    const unsupportedCount = await page.getByText(/第一版不支持中转入口/).count()
    if (unsupportedCount > 0) {
      issues.push('Unsupported notice still visible on Snell inbound detail')
    }

    // 3. 打开「添加转发」弹窗，校验端口范围、映射公式与自动计算结束端口
    await addBtn.click()
    await page.locator('form#add-relay-form').waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('30700–30705（共 6 个端口）').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText(/每个用户的中转端口 = 起点 \+ \(用户落地端口 − 落地起点\)/).first().waitFor({ state: 'visible', timeout: 5000 })

    const startPortInput = page.locator('form#add-relay-form input[type="number"]:not([disabled])').first()
    await startPortInput.waitFor({ state: 'visible', timeout: 5000 })
    await startPortInput.fill('32000')
    await page.waitForTimeout(150)
    await page.getByText('32000–32005（共 6 个）').first().waitFor({ state: 'visible', timeout: 5000 })

    // 4. 真实提交创建端口范围转发，并在入站详情、转发列表与用户详情校验范围与映射端口
    await page.locator('button[type="submit"][form="add-relay-form"]').click()
    await page.locator('form#add-relay-form').waitFor({ state: 'hidden', timeout: 15000 })
    await page.getByText('32000–32005').first().waitFor({ state: 'visible', timeout: 10000 })

    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('32000–32005').first().waitFor({ state: 'visible', timeout: 10000 })

    if (SEED_IDS.user_id) {
      // 将新创建的端口范围转发订阅节点同步到该用户的活跃套餐中，验证用户详情展示映射后的转发端口
      await page.evaluate(async (userId) => {
        const upRes = await fetch(`/api/users/${userId}/plans`, { credentials: 'include' })
        const upData = await upRes.json()
        const activePlan = (upData.user_plans || []).find((p) => p.status === 'active') || (upData.user_plans || [])[0]
        if (!activePlan) return
        const snRes = await fetch('/api/sub-nodes', { credentials: 'include' })
        const snData = await snRes.json()
        const allIds = (snData.sub_nodes || []).filter((s) => s.visible !== false).map((s) => s.id)
        await fetch(`/api/plans/${activePlan.plan_id}`, {
          method: 'PUT',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ sub_node_ids: allIds }),
        })
      }, SEED_IDS.user_id)

      await page.goto(`${BASE_URL}/users/${SEED_IDS.user_id}`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(page)
      await page.getByText('专属端口').first().waitFor({ state: 'visible', timeout: 10000 })
      await page.getByText(/:3200[0-5]/).first().waitFor({ state: 'visible', timeout: 10000 })
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionSnellEmptyDestination(context) {
  const name = 'interaction:snell-empty-dest-conn'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1280, height: 800 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  const mockConnId = 'snell-tcp-30700-198.51.100.1-54321'
  const expectedHint = 'Snell 当前目标按服务器、入站和用户汇总，多条连接共享。旧版 Agent 的 Snell 连接不提供实时目标，可在访问记录查看。'
  let requests = 0
  try {
    await page.route('**/api/users/*/access?**', async route => {
      requests++
      const node_id = SEED_IDS.node_id ?? 1
      if (Number(new URL(route.request().url()).searchParams.get('node_id')) !== node_id) issues.push('wrong node filter')
      const entry = { node_id, time: Math.floor(Date.now() / 1000), inbound: 'ui-snell', destination: 'recent.example.com:443' }
      await route.fulfill({ json: { entries: [entry, entry, { ...entry, inbound: 'other', destination: 'other.example.com' }] } })
    })
    await page.route('**/api/conns*', async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          conns: [
            {
              via: [{ node_id: 7, id: 'demo', forward_id: 11, node_name: 'Demo GZ', forward_name: 'Demo GZ' },
                { node_id: 8, id: 'demo', forward_id: 12, node_name: 'Demo IX', forward_name: 'Demo IX' }],
              id: mockConnId,
              node_id: SEED_IDS.node_id ?? 1,
              user_id: SEED_IDS.user_id ?? 1,
              inbound_tag: 'ui-snell',
              network: 'tcp',
              source: '198.51.100.1:54321',
              destination: '',
              start: Math.floor(Date.now() / 1000) - 290,
              up: 22_425_600_000,
              down: 237_568_000_000,
            },
            {
              source_kind: 'relay_server', source_name: 'Demo GZ', draining: true,
              id: 'demo-forward', node_id: SEED_IDS.node_id ?? 1, user_id: 0, inbound_tag: 'fwd-42', is_forward: true,
              forward_id: 42, forward_name: 'Demo HK '.repeat(30), network: 'tcp', source: '[2001:db8:abcd:1234:abcd:1234:abcd:1234]:45000',
              destination: 'very-long.'.repeat(12) + 'example.com:443', start: Math.floor(Date.now() / 1000) - 54321, up: 12, down: 90,
            },
          ],
          partial_nodes: [],
        }),
      })
    })

    await page.goto(`${BASE_URL}/connections`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const row = page.locator('tr', { hasText: '198.51.100.1:54321' }).first()
    await row.waitFor({ state: 'visible', timeout: 10000 })

    // 1. 协议徽章从入站 tag 关联出 Snell
    const rowText = await row.innerText()
    if (!rowText.includes('Snell')) {
      issues.push(`expected Snell protocol badge in row, got "${rowText.replace(/\s+/g, ' ')}"`)
    }

    // 2. 空目标必须是可交互的最近目标按钮，表头保留提示。
    await page.locator(`th [aria-label="${expectedHint}"]`).waitFor({ state: 'visible' })
    await row.getByText('经 Demo GZ → Demo IX').waitFor({ state: 'visible' })
    const recent = row.getByRole('button', { name: '最近目标' })
    await recent.waitFor({ state: 'visible', timeout: 5000 })
    if (requests !== 0) issues.push('access was prefetched')
    await recent.press('Enter')
    const modal = page.getByRole('dialog')
    await modal.getByText('recent.example.com:443').waitFor({ state: 'visible', timeout: 5000 })
    if (await modal.getByText('other.example.com').count() || await modal.getByText('2', { exact: true }).count() !== 1) issues.push('bad grouping')
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'connui-dialog.jpg'), quality: 65 })
    await page.waitForTimeout(5200)
    await page.keyboard.press('Escape')
    await modal.waitFor({ state: 'hidden', timeout: 3000 })
    for (const width of [1024, 1440, 1920, 390, 1280]) {
      await page.setViewportSize({ width, height: 850 })
      await page.waitForTimeout(250)
      const buttons = page.getByRole('button', { name: '断开', exact: true })
      if (await buttons.count() !== 2 || !await buttons.evaluateAll(items => items.every(el => {
        const r = el.getBoundingClientRect()
        const box = el.closest('td')?.getBoundingClientRect()
        return r.width > 30 && r.left >= 0 && r.right <= innerWidth && (!box || (r.left >= box.left && r.right <= box.right)) &&
          document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll('[data-allow-h-scroll]')].every(x => x.scrollWidth <= x.clientWidth + 1)
      }))) issues.push(`clipped action or horizontal overflow at ${width}`)
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, `connui-${width}.jpg`), quality: 65 })
      if (width === 390) {
        await page.getByRole('button', { name: '最近目标' }).click()
        await modal.getByText('recent.example.com:443').waitFor({ state: 'visible' })
        await page.keyboard.press('Escape')
      }
    }
    if (requests !== 1) issues.push(`expected one access request, got ${requests}`)

    // 3. NF1: 1280px 宽度下含较大字节数时 td 不溢出（已传输流量与时长列不重叠）
    const tdOverflows = await page.evaluate(() => {
      const bad = []
      for (const td of document.querySelectorAll('td')) {
        if (td.clientWidth <= 0 || td.clientHeight <= 0) continue
        const cs = window.getComputedStyle(td)
        if (cs.display === 'none' || cs.visibility === 'hidden') continue
        if (td.scrollWidth > td.clientWidth + 2 && cs.overflowX !== 'hidden' && cs.overflowX !== 'clip') {
          bad.push(`td "${(td.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 40)}" (${td.scrollWidth} > ${td.clientWidth})`)
        }
      }
      return bad
    })
    for (const ov of tdOverflows) {
      issues.push(`td-overflow(1280px): ${ov}`)
    }

    const unresolved = page.locator('tr', { hasText: '中转服务器 Demo GZ' })
    await unresolved.getByText('升级排空中').waitFor({ state: 'visible', timeout: 5000 })
    if (await unresolved.getByText('屏蔽此 IP').count() || await unresolved.getByText('2001:db8', { exact: false }).count()) {
      issues.push('relay exposed as blockable visitor')
    }
    await row.getByText('屏蔽此 IP').waitFor({ state: 'visible', timeout: 5000 })
    const toggle = page.getByRole('checkbox', { name: '隐藏未合并的转发' })
    await toggle.click()
    await page.getByText('显示 1 条', { exact: true }).waitFor({ state: 'visible', timeout: 5000 })
    await row.getByText('经 Demo GZ → Demo IX').waitFor({ state: 'visible', timeout: 5000 })
    const killed = []
    await page.route('**/api/nodes/*/conns/kill', async route => {
      const id = Number(new URL(route.request().url()).pathname.split('/').at(-3))
      killed.push([id, route.request().postDataJSON().ids])
      if (id === 8) await route.fulfill({ status: 409, json: { error: 'offline' } })
      else await route.fulfill({ json: { ok: true } })
    })

    // 4. 点击「断开」后确认框文案不含空括号「（）」
    await row.getByRole('button', { name: '断开' }).click()
    const dialog = page.getByRole('dialog').first()
    await dialog.waitFor({ state: 'visible', timeout: 5000 })
    const dialogText = await dialog.innerText()
    if (!dialogText.includes(mockConnId)) {
      issues.push(`expected kill confirm dialog to include ${mockConnId}, got "${dialogText}"`)
    }
    if (dialogText.includes('（）') || dialogText.includes('()')) {
      issues.push(`kill confirm dialog contains empty parentheses: "${dialogText}"`)
    }
    await dialog.getByRole('button', { name: '断开连接', exact: true }).click()
    await page.getByText('部分服务器发送失败', { exact: false }).first().waitFor({ state: 'visible', timeout: 5000 })
    for (const [id, conn] of [[7, 'demo'], [8, 'demo'], [SEED_IDS.node_id ?? 1, mockConnId]]) {
      if (!killed.some(([node, ids]) => node === id && ids.length === 1 && ids[0] === conn)) issues.push(`missing disconnect for ${id}`)
    }
    if (killed.length !== 3) issues.push('expected one request per server')
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionNF1ForwardsAndName(context) {
  const name = 'interaction:nf1-forwards-and-inbound-name'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    // 1. 转发页：无「通用转发」页签、只有一个「新建转发」按钮、默认协议 TCP、选 Hysteria2 固定 UDP
    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    // 等待懒加载的 ForwardsPage 标题渲染完成后再计数，避免在 chunk 尚未挂载时抢跑断言
    await page.getByRole('heading', { name: '端口转发' }).waitFor({ state: 'visible', timeout: 10000 })

    const genericTabCount = await page.getByRole('tab', { name: /通用转发|中转入口/ }).count()
    if (genericTabCount > 0) {
      issues.push(`expected no legacy/relay tabs on /forwards, found ${genericTabCount}`)
    }
    const createBtnCount = await page.getByRole('button', { name: '新建转发' }).count()
    if (createBtnCount !== 1) {
      issues.push(`expected exactly 1 "新建转发" button on /forwards, found ${createBtnCount}`)
    }
    await page.locator('th', { hasText: /^协议$/ }).first().waitFor({ state: 'visible', timeout: 5000 })

    await page.getByRole('button', { name: '新建转发' }).click()
    await page.locator('form#add-relay-form').waitFor({ state: 'visible', timeout: 10000 })

    // 确认转发节点选中非 landing 节点（如 ui-relay-node），使目标入站包含 ui-hy2
    const relayNodeBtn = page.getByRole('button', { name: '选择转发服务器' }).first()
    await relayNodeBtn.click()
    await page.getByRole('option', { name: /ui-relay-node/ }).or(page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-relay-node/ })).first().click()
    await page.waitForTimeout(200)

    // 默认选中 TCP
    const tcpRadio = page.locator('input[name="add-relay-network"][value="tcp"]')
    const tcpUdpRadio = page.locator('input[name="add-relay-network"][value="tcp_udp"]')
    const udpRadio = page.locator('input[name="add-relay-network"][value="udp"]')
    if (!(await tcpRadio.isChecked())) {
      issues.push('expected default network radio to be TCP')
    }
    if (!(await udpRadio.isDisabled())) {
      issues.push('expected UDP radio to be disabled for non-Hysteria2 target')
    }

    // 选择 Hysteria2 目标入站后固定 UDP 并禁用 TCP / TCP+UDP
    const targetIbBtn = page.getByRole('button', { name: '选择目标入站' }).first()
    await targetIbBtn.click()
    await page.getByRole('option', { name: /ui-hy2|Hysteria2/i }).or(page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-hy2|Hysteria2/i })).first().click()
    await page.waitForTimeout(200)

    if (!(await udpRadio.isChecked())) {
      issues.push('expected UDP radio to be checked when Hysteria2 target is selected')
    }
    if (!(await tcpRadio.isDisabled()) || !(await tcpUdpRadio.isDisabled())) {
      issues.push('expected TCP and TCP+UDP radios to be disabled for Hysteria2 target')
    }
    await page.getByRole('button', { name: '取消' }).click()
    const discardRelayBtn = page.getByRole('button', { name: '放弃修改' })
    if (await discardRelayBtn.isVisible().catch(() => false)) {
      await discardRelayBtn.click()
    }
    await page.locator('[role="dialog"]').waitFor({ state: 'hidden', timeout: 5000 })

    // 2. 入站列表：显示入站 name（通过 route 注入带国旗的 name，兼容后端未合入场景）
    const mockInboundName = '🇯🇵 Demo JP | Snell'
    await page.route('**/api/inbounds*', async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      const resp = await route.fetch()
      const data = await resp.json()
      if (Array.isArray(data?.inbounds)) {
        for (const ib of data.inbounds) {
          if (ib.tag === 'ui-snell') {
            ib.name = mockInboundName
          }
        }
      }
      await route.fulfill({ response: resp, json: data })
    })

    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText(mockInboundName).first().waitFor({ state: 'visible', timeout: 10000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionNF2MultiHop(context) {
  const name = 'interaction:nf2-multi-hop-forward'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const landingIbId = SEED_IDS.inbound_id ?? 1
  const landingNodeId = SEED_IDS.node_id ?? 1
  const mockLandingName = '🇯🇵 Demo JP | VLESS'
  const mockForwards = [
    {
      id: 901,
      node_id: 2,
      node_name: 'ui-relay-node',
      tag: 'fwd-901',
      name: 'jp-relay-tcp',
      kind: 'relay',
      relay_inbound_id: landingIbId,
      relay_forward_id: null,
      relay_inbound: {
        id: landingIbId,
        node_id: landingNodeId,
        node_name: 'ui-node-1',
        protocol: 'vless',
        port: 18101,
        name: mockLandingName,
        tag: 'ui-vless',
      },
      chain: [
        { forward_id: 901, node_id: 2, node_name: 'ui-relay-node', port: 20001 },
        {
          inbound_id: landingIbId,
          node_id: landingNodeId,
          node_name: 'ui-node-1',
          protocol: 'vless',
          port: 18101,
          name: mockLandingName,
          tag: 'ui-vless',
        },
      ],
      listen: '::',
      port: 20001,
      network: 'tcp',
      targets: [{ addr: '10.99.0.1:18101', weight: 1 }],
      balance: 'roundrobin',
      health_check: true,
      conn_log: false,
      udp_idle_sec: 60,
      enabled: true,
      remark: '',
      status: 'ok',
      error: '',
      health: [],
      today_up: 1024,
      today_down: 4096,
      month_up: 1024,
      month_down: 4096,
      created_at: 1700000000,
      updated_at: 1700000000,
    },
    {
      id: 902,
      node_id: 3,
      node_name: 'ui-node-long-hostname-tokyo-edge-01',
      tag: 'fwd-902',
      name: 'hk-multihop-relay',
      kind: 'relay',
      relay_inbound_id: null,
      relay_forward_id: 901,
      relay_inbound: null,
      chain: [
        {
          forward_id: 902,
          node_id: 3,
          node_name: 'ui-node-long-hostname-tokyo-edge-01',
          port: 20002,
        },
        { forward_id: 901, node_id: 2, node_name: 'ui-relay-node', port: 20001 },
        {
          inbound_id: landingIbId,
          node_id: landingNodeId,
          node_name: 'ui-node-1',
          protocol: 'vless',
          port: 18101,
          name: mockLandingName,
          tag: 'ui-vless',
        },
      ],
      listen: '::',
      port: 20002,
      network: 'tcp',
      targets: [{ addr: '10.99.0.2:20001', weight: 1 }],
      balance: 'roundrobin',
      health_check: true,
      conn_log: false,
      udp_idle_sec: 60,
      enabled: true,
      remark: '',
      status: 'ok',
      error: '',
      health: [],
      today_up: 512,
      today_down: 2048,
      month_up: 512,
      month_down: 2048,
      created_at: 1700000001,
      updated_at: 1700000001,
    },
    {
      id: 903,
      node_id: 2,
      node_name: 'ui-relay-node',
      tag: 'fwd-903',
      name: 'jp-relay-udp',
      kind: 'relay',
      relay_inbound_id: 8,
      relay_forward_id: null,
      relay_inbound: {
        id: 8,
        node_id: landingNodeId,
        node_name: 'ui-node-1',
        protocol: 'hysteria2',
        port: 18108,
        name: '🇯🇵 Demo JP | Hysteria2',
        tag: 'ui-hy2',
      },
      chain: [
        { forward_id: 903, node_id: 2, node_name: 'ui-relay-node', port: 20003 },
        {
          inbound_id: 8,
          node_id: landingNodeId,
          node_name: 'ui-node-1',
          protocol: 'hysteria2',
          port: 18108,
          name: '🇯🇵 Demo JP | Hysteria2',
          tag: 'ui-hy2',
        },
      ],
      listen: '::',
      port: 20003,
      network: 'udp',
      targets: [{ addr: '10.99.0.1:18108', weight: 1 }],
      balance: 'roundrobin',
      health_check: true,
      conn_log: false,
      udp_idle_sec: 60,
      enabled: true,
      remark: '',
      status: 'ok',
      error: '',
      health: [],
      today_up: 0,
      today_down: 0,
      month_up: 0,
      month_down: 0,
      created_at: 1700000002,
      updated_at: 1700000002,
    },
  ]

  try {
    await page.route(/\/api\/forwards(\/\d+)?(\?.*)?$/, async (route) => {
      const req = route.request()
      const url = new URL(req.url())
      if (req.method() === 'DELETE' && url.pathname.endsWith('/api/forwards/901')) {
        await route.fulfill({
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({
            error: {
              code: 'forward_in_use',
              message: 'forward is referenced by downstream forwards',
              details: {
                downstreams: [
                  {
                    id: 902,
                    name: 'hk-multihop-relay',
                    node_name: 'ui-node-long-hostname-tokyo-edge-01',
                  },
                ],
              },
            },
          }),
        })
        return
      }
      if (req.method() === 'GET' && url.pathname === '/api/forwards') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ forwards: mockForwards }),
        })
        return
      }
      await route.continue()
    })

    // 1. 转发列表展示完整链路，支持链路筛选
    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText(`ui-relay-node → ${mockLandingName}`).first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('2 跳链路').first().waitFor({ state: 'visible', timeout: 5000 })

    // 2. 新建转发弹窗：选择「已有转发」，校验同节点禁用与上游协议限制
    await page.getByRole('button', { name: '新建转发' }).click()
    await page.locator('form#add-relay-form').waitFor({ state: 'visible', timeout: 10000 })

    // 切到转发节点 ui-relay-node，切目标类型为「已有转发」
    await page.getByRole('button', { name: '选择转发服务器' }).first().click()
    await page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-relay-node/ }).first().click()
    await page.locator('form#add-relay-form').getByRole('button', { name: '已有转发' }).click()
    await page.waitForTimeout(200)

    await page.getByRole('button', { name: '选择上游转发' }).first().click()
    const sameNodeOpt = page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-relay-node :20001/ }).first()
    await sameNodeOpt.waitFor({ state: 'visible', timeout: 5000 })
    if (!(await sameNodeOpt.isDisabled())) {
      issues.push('expected same-node upstream forward option to be disabled')
    }
    const sameNodeText = await sameNodeOpt.innerText()
    if (!sameNodeText.includes('同服务器不可选')) {
      issues.push(`expected "同服务器不可选" badge on same-node option, got "${sameNodeText}"`)
    }
    // 再次点击下拉触发器关闭选项列表（避免 Escape 关闭整个弹窗），再改选转发节点为 ui-node-1
    await page.getByRole('button', { name: '选择上游转发' }).first().click()
    await page.getByRole('button', { name: '选择转发服务器' }).first().click()
    await page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-node-1/ }).first().click()
    await page.waitForTimeout(200)

    // 选上游 TCP 转发 (20001) -> 本层禁用 TCP+UDP
    await page.getByRole('button', { name: '选择上游转发' }).first().click()
    await page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-relay-node :20001/ }).first().click()
    await page.waitForTimeout(200)
    const tcpRadio = page.locator('input[name="add-relay-network"][value="tcp"]')
    const tcpUdpRadio = page.locator('input[name="add-relay-network"][value="tcp_udp"]')
    const udpRadio = page.locator('input[name="add-relay-network"][value="udp"]')
    if (!(await tcpRadio.isChecked()) || !(await tcpUdpRadio.isDisabled())) {
      issues.push('expected TCP checked and TCP+UDP disabled when upstream forward is TCP-only')
    }

    // 选上游 UDP 转发 (20003) -> 本层固定 UDP
    await page.getByRole('button', { name: '选择上游转发' }).first().click()
    await page.locator('[role="listbox"] button, [role="option"]', { hasText: /ui-relay-node :20003/ }).first().click()
    await page.waitForTimeout(200)
    if (!(await udpRadio.isChecked()) || !(await tcpRadio.isDisabled()) || !(await tcpUdpRadio.isDisabled())) {
      issues.push('expected UDP locked when upstream forward is UDP-only')
    }
    await page.getByRole('button', { name: '取消' }).click()
    const discardRelayBtn = page.getByRole('button', { name: '放弃修改' })
    if (await discardRelayBtn.isVisible().catch(() => false)) {
      await discardRelayBtn.click()
    }
    await page.locator('[role="dialog"]').waitFor({ state: 'hidden', timeout: 5000 })

    // 3. 删除被下游引用的转发 -> 展示 409 下游列表，不提供强制删除
    const upstreamRow = page.locator('tr', { hasText: 'jp-relay-tcp' }).first()
    await upstreamRow.getByRole('button', { name: '删除' }).click()
    await page.getByRole('button', { name: '确认删除' }).click()
    const blockedDialog = page.locator('[role="dialog"]', { hasText: /无法删除转发/ }).first()
    await blockedDialog.waitFor({ state: 'visible', timeout: 8000 })
    const blockedText = await blockedDialog.innerText()
    if (!blockedText.includes('hk-multihop-relay')) {
      issues.push(`expected 409 downstream dialog listing hk-multihop-relay, got "${blockedText}"`)
    }
    if (blockedText.includes('强制删除')) {
      issues.push('409 forward_in_use dialog should not offer force delete')
    }
    await blockedDialog.getByRole('button', { name: '知道了' }).click()

    // 4. 入站详情页「转发（N）」把多层链路计入并显示路径
    await page.goto(`${BASE_URL}/inbounds/${landingIbId}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('2 跳').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText(/ui-relay-node :20001 → 本入站/).first().waitFor({ state: 'visible', timeout: 10000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionNF3UserAccessLog(context) {
  const name = 'interaction:nf3-user-access-log'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1280, height: 800 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const uid = SEED_IDS.user_id ?? 1
  const nid = SEED_IDS.node_id ?? 1
  const nowSec = Math.floor(Date.now() / 1000)

  const checkTdOverflow = async (label) => {
    const bad = await page.evaluate(() => {
      const list = []
      for (const td of document.querySelectorAll('td')) {
        if (td.clientWidth <= 0 || td.clientHeight <= 0) continue
        const cs = window.getComputedStyle(td)
        if (cs.display === 'none' || cs.visibility === 'hidden') continue
        if (td.scrollWidth > td.clientWidth + 2 && cs.overflowX !== 'hidden' && cs.overflowX !== 'clip') {
          list.push(`td "${(td.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 40)}" (${td.scrollWidth} > ${td.clientWidth})`)
        }
      }
      return list
    })
    for (const ov of bad) issues.push(`${label} td-overflow(1280px): ${ov}`)
  }

  try {
    await page.route(/\/api\/users\/\d+\/access(\?.*)?$/, async (route) => {
      const reqUrl = new URL(route.request().url())
      const groupBy = reqUrl.searchParams.get('group_by') || 'domain'
      const kw = (reqUrl.searchParams.get('keyword') || '').toLowerCase()

      if (groupBy === 'domain') {
        const allDomains = [
          {
            domain: 'github.com',
            count: 42,
            up: 12_345_678,
            down: 987_654_321,
            first: nowSec - 7200,
            last: nowSec - 120,
          },
          {
            domain: 'google.com',
            count: 18,
            up: 2_345_678,
            down: 45_678_901,
            first: nowSec - 3600,
            last: nowSec - 60,
          },
        ]
        const domains = kw ? allDomains.filter((d) => d.domain.includes(kw)) : allDomains
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            domains,
            entries: [],
            partial_nodes: [2],
            truncated: true,
            next_cursor: '',
          }),
        })
        return
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          domains: [],
          entries: [
            {
              time: nowSec - 120,
              node_id: nid,
              node_name: 'ui-node-1',
              inbound: 'ui-snell',
              inbound_name: '🇯🇵 Demo JP | Snell',
              user_id: uid,
              source: '',
              destination: 'api.github.com:443',
              dest_ip: '140.82.121.6',
              network: 'tcp',
              up: 12_345_678,
              down: 987_654_321,
              duration_ms: 145000,
            },
            {
              time: nowSec - 150,
              node_id: nid,
              node_name: 'ui-node-1',
              inbound: 'ui-vless',
              inbound_name: '🇯🇵 Demo JP | VLESS',
              user_id: uid,
              source: '[2001:db8:102:abcd:ef01:2345:6789:10a0]:54321',
              destination: 'analytics.immersivetranslate.example.com:443',
              dest_ip: '93.184.216.34',
              network: 'tcp',
              up: 4096,
              down: 16384,
              duration_ms: 820,
            },
          ],
          partial_nodes: [2],
          truncated: false,
          next_cursor: 'cursor-next-1',
        }),
      })
    })

    await page.goto(`${BASE_URL}/users/${uid}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 1. 切换到「访问记录」页签
    await page.getByRole('tab', { name: '访问记录' }).click()
    await page.getByText('github.com').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('google.com').first().waitFor({ state: 'visible', timeout: 5000 })

    // 校验节点离线提示、截断提示、未开启访问日志提示与导出 CSV 链接
    await page.getByText(/部分服务器离线或未响应/).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText(/单次扫描已达到上限/).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText(/尚未开启「访问日志」/).first().waitFor({ state: 'visible', timeout: 5000 })
    const exportHref = await page.locator('a', { hasText: '导出 CSV' }).first().getAttribute('href')
    if (!exportHref || !exportHref.includes(`/api/users/${uid}/access/export.csv`)) {
      issues.push(`unexpected export CSV href: "${exportHref}"`)
    }
    await checkTdOverflow('domain-view')

    // 2. 点击域名行展开明细子面板
    await page.locator('tr', { hasText: 'github.com' }).first().click()
    await page.getByText('api.github.com:443').first().waitFor({ state: 'visible', timeout: 8000 })

    // 3. 切换筛选（7 天 + 关键词）
    await page.getByRole('button', { name: '7 天' }).click()
    await page.getByPlaceholder('筛选域名或 IP…').fill('github')
    await page.getByRole('button', { name: '查询' }).click()
    await page.waitForTimeout(300)
    if ((await page.locator('tr', { hasText: 'google.com' }).count()) > 0) {
      issues.push('expected google.com to be filtered out when keyword="github"')
    }

    // 4. 切换到「明细」视图，校验目标 IP tooltip、ALV1 来源/目标不截断、IPv6 去括号拆端口、Snell 空来源提示与 1280px td 不溢出
    await page.getByRole('button', { name: '明细' }).click()
    const destCell = page.locator('span[title*="140.82.121.6"]', { hasText: 'api.github.com:443' }).first()
    await destCell.waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('🇯🇵 Demo JP | Snell').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('2001:db8:102:abcd:ef01:2345:6789:10a0').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('analytics.immersivetranslate.example.com:443').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('[title^="Snell 同时有多个来源 IP 无法确定归属"]').first().waitFor({ state: 'visible', timeout: 5000 })

    const truncIssues = await page.evaluate(() => {
      const bad = []
      for (const td of document.querySelectorAll('td[data-access-cell="source"], td[data-access-cell="destination"]')) {
        if (td.clientWidth <= 0 || td.clientHeight <= 0) continue
        if (td.scrollWidth > td.clientWidth + 2) {
          bad.push(`${td.getAttribute('data-access-cell')} td scrollWidth=${td.scrollWidth} > clientWidth=${td.clientWidth}`)
        }
        for (const el of td.querySelectorAll('span, button')) {
          const cs = window.getComputedStyle(el)
          if (cs.textOverflow === 'ellipsis' && cs.overflowX === 'hidden') {
            bad.push(`${td.getAttribute('data-access-cell')} inner element has ellipsis truncation`)
          }
        }
      }
      return bad
    })
    for (const msg of truncIssues) issues.push(`ALV1 detail-view truncation: ${msg}`)
    await checkTdOverflow('detail-view')

    // 5. 设置页包含访问日志保留天数配置
    await page.goto(`${BASE_URL}/settings?tab=nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('#s-access-log-days').waitFor({ state: 'visible', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionV9AAlerts(context) {
  const name = 'V9A 告警通知：设置页渠道增删、事件矩阵与发送历史'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/settings?tab=alerts`, { waitUntil: 'domcontentloaded', timeout: 20000 })
    await waitForPageReady(page)

    const section = page.locator('#settings-alerts')
    await section.waitFor({ state: 'visible', timeout: 8000 })

    // 1. 新增 Webhook 渠道
    await section.getByRole('button', { name: '新增渠道' }).click()
    const dlg = page.locator('[role="dialog"]')
    await dlg.waitFor({ state: 'visible', timeout: 5000 })
    const chName = `smoke-wh-${Date.now()}`
    await dlg.locator('#alert-ch-name').fill(chName)
    await dlg.locator('#alert-wh-url').fill('http://127.0.0.1:9999/hook')
    await dlg.locator('#alert-wh-secret').fill('smoke-secret')
    await dlg.getByRole('button', { name: '保存' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 8000 })
    await section.getByText(chName).waitFor({ state: 'visible', timeout: 8000 })

    // 2. 切换至「事件矩阵」并确认关键事件存在
    await section.getByRole('tab', { name: /事件矩阵/ }).click()
    await section.getByText('服务器离线').waitFor({ state: 'visible', timeout: 5000 })
    await section.getByText('用户在线 IP 超限').waitFor({ state: 'visible', timeout: 5000 })

    // 3. 切换至「发送历史」
    await section.getByRole('tab', { name: /发送历史/ }).click()
    await section.getByRole('button', { name: '刷新' }).waitFor({ state: 'visible', timeout: 5000 })

    // 4. 切回「渠道配置」并删除刚才创建的测试渠道
    await section.getByRole('tab', { name: /渠道配置/ }).click()
    const row = section.locator('div', { hasText: chName }).filter({ has: page.getByRole('button', { name: '删除' }) }).first()
    await row.getByRole('button', { name: '删除' }).click()
    const confirmDlg = page.locator('[role="dialog"]')
    await confirmDlg.waitFor({ state: 'visible', timeout: 5000 })
    await confirmDlg.getByRole('button', { name: '确认删除' }).click()
    await confirmDlg.waitFor({ state: 'hidden', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionV9DConfigHistory(authCtx) {
  const name = 'V9D 配置变更历史、差异视图与详情页历史页签'
  const issues = []
  const page = await authCtx.newPage({ viewport: { width: 1440, height: 900 } })
  page.on('pageerror', (err) => issues.push(`pageerror: ${err.message}`))
  try {
    // 1. 打开全局「变更历史」页，验证存在种子数据的历史记录并可打开差异弹窗
    await page.goto(`${BASE_URL}/history`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const diffBtn = page.getByRole('button', { name: '差异' }).first()
    await diffBtn.waitFor({ state: 'visible', timeout: 10000 })
    await diffBtn.click()
    await page.getByRole('dialog').waitFor({ state: 'visible', timeout: 8000 })
    await page.getByRole('button', { name: '关闭' }).last().click()

    // 2. 打开入站详情页，切换到「历史」页签
    const inbId = SEED_IDS.inbound_id ?? 1
    await page.goto(`${BASE_URL}/inbounds/${inbId}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('tab', { name: '历史' }).click()
    await page.getByRole('button', { name: '差异' }).first().waitFor({ state: 'visible', timeout: 10000 })

    // 3. 设置页包含变更历史保留策略字段
    await page.goto(`${BASE_URL}/settings?tab=nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('#s-history-max-per-obj').waitFor({ state: 'visible', timeout: 8000 })
    await page.locator('#s-history-max-days').waitFor({ state: 'visible', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionV9BC(context) {
  const name = 'V9B/V9C: 访问控制规则 CRUD+命中测试 + 默认正则审计规则 + 用户在线 IP/生效规则卡片 + 设置窗口'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  try {
    // 1. 访问规则页：验证 5 条内置默认正则规则 + BitTorrent 协议规则可见，支持作用域筛选
    await page.goto(`${BASE_URL}/access-rules`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('heading', { name: '访问控制规则' }).waitFor({ state: 'visible', timeout: 8000 })

    for (const defName of [
      'BT/P2P 特征',
      '迅雷与 P2P 下载',
      '敏感站点',
      '矿池',
      '安全软件与测速',
      'BitTorrent 协议',
    ]) {
      await page.getByText(defName).first().waitFor({ state: 'visible', timeout: 8000 })
    }

    // 亮色截图 1：规则页（含内置默认规则与作用域筛选）
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'auditregex-rules-light-1440.png') })

    // 验证作用域筛选切换（全局 / 用户 / 全部）
    await page.getByRole('button', { name: /^全局 \(/ }).click()
    await page.waitForTimeout(150)
    await page.getByText('迅雷与 P2P 下载').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: /^全部 \(/ }).click()
    await page.waitForTimeout(150)

    // 新建 domain_regex 规则 + 亮色截图 2（规则表单的正则类型）
    await page.getByRole('button', { name: '新建规则' }).click()
    const dlg = page.locator('[role="dialog"]').last()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.locator('#ar-name').fill('UI Smoke 正则屏蔽规则')
    // 切换匹配类型为 domain_regex
    const matchTypeTrigger = dlg.locator('button[aria-haspopup="listbox"]').first()
    await matchTypeTrigger.click()
    await page.getByRole('option', { name: /域名正则/ }).click()
    await dlg.getByText(/Go RE2 正则语法/).waitFor({ state: 'visible', timeout: 5000 })
    await dlg.locator('#ar-match-val').fill('(^|\\.)smoke-blocked\\.example$')
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'auditregex-form-light-1440.png') })
    await dlg.getByRole('button', { name: '保存' }).click()
    await page.getByText('UI Smoke 正则屏蔽规则').first().waitFor({ state: 'visible', timeout: 8000 })

    // 命中测试（页内卡片）
    await page.locator('#ar-test-target').fill('sub.smoke-blocked.example')
    await page.getByRole('button', { name: '测试匹配' }).click()
    await page.getByText(/命中：拦截/).first().waitFor({ state: 'visible', timeout: 8000 })

    // 删除该测试规则（需通过 ConfirmDialog 确认）
    const ruleRow = page.locator('tr', { hasText: 'UI Smoke 正则屏蔽规则' }).first()
    await ruleRow.locator('button[title="删除"]').click()
    await page.getByRole('button', { name: '删除规则' }).click()
    await page.waitForTimeout(400)
    if ((await page.locator('tr', { hasText: 'UI Smoke 正则屏蔽规则' }).count()) > 0) {
      issues.push('expected UI Smoke rule to be deleted')
    }

    // 2. 用户详情页：在线 IP / 设备数限制卡片 + 生效的审计规则卡片（亮色截图 3）
    const uid = SEED_IDS.userId || 1
    await page.goto(`${BASE_URL}/users/${uid}?tab=limits`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('在线 IP / 设备数限制').first().waitFor({ state: 'visible', timeout: 8000 })
    const rulesCardTitle = page.getByText('生效的审计规则').first()
    await rulesCardTitle.waitFor({ state: 'visible', timeout: 8000 })
    await rulesCardTitle.scrollIntoViewIfNeeded()
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'auditregex-user-rules-light-1440.png') })

    // 3. 设置页：在线 IP 统计窗口输入框
    await page.goto(`${BASE_URL}/settings?tab=nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('#s-online-ip-window').waitFor({ state: 'visible', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionV9FHG(context) {
  const name = 'interaction:v9-fhg-shortlink-adminpath-portal'
  const issues = []
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  try {
    // 1. V9F & V9H on /settings
    await page.goto(`${BASE_URL}/settings`, { waitUntil: 'networkidle', timeout: 30_000 })
    await page.waitForTimeout(400)
    const adminPathInput = page.locator('#s-admin-path')
    if ((await adminPathInput.count()) === 0) {
      issues.push('设置页缺少管理后台路径输入框 #s-admin-path（V9H）')
    }
    const settingsText = await page.locator('body').innerText()
    if (settingsText.includes('禁用长链')) {
      issues.push('设置页仍包含已移除的「禁用长链」开关（V9F）')
    }

    // 2. V9F & V9G on /users/:id?tab=credentials
    if (SEED_IDS.userId) {
      await page.goto(`${BASE_URL}/users/${SEED_IDS.userId}?tab=credentials`, { waitUntil: 'networkidle', timeout: 30_000 })
      await page.waitForTimeout(400)
      const userText = await page.locator('body').innerText()
      if (userText.includes('生成短链')) {
        issues.push('用户详情页仍包含已移除的短链接按钮（V9F）')
      }
      if (!userText.includes('用户门户登录')) {
        issues.push('用户详情页缺少「用户门户登录」配置卡片（V9G）')
      }
    }

    // 3. V9G on /portal
    await page.goto(`${BASE_URL}/portal`, { waitUntil: 'networkidle', timeout: 30_000 })
    await page.waitForTimeout(400)
    const portalText = await page.locator('body').innerText()
    if (!portalText.includes('登录用户中心')) {
      issues.push('/portal 未渲染用户中心登录页面（V9G）')
    }
    if (/zproxy/i.test(portalText)) {
      issues.push('/portal 登录前页面不应包含 ZProxy 字样')
    }
  } catch (err) {
    issues.push(`exception: ${err.message}`)
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionV9EShadowTLS(context) {
  const name = 'interaction:v9e-shadowtls'
  const issues = []
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const testTag = `smoke-stls-${Date.now().toString(36).slice(-5)}`
  const testPort = String(24500 + (Date.now() % 400))

  try {
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    await page.getByRole('button', { name: '新建入站' }).first().click()
    await page.locator('#ib-name').waitFor({ state: 'visible', timeout: 10000 })
    await page.locator('#ib-name').fill(testTag)

    // 展开「高级选项」填写自定义 tag
    await page.locator('form#inbound-form summary', { hasText: /高级选项/ }).first().click()
    await page.locator('#ib-tag').waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('#ib-tag').fill(testTag)

    // 选择协议 SS2022（自定义 Select 组件）
    const protoField = page.locator('form#inbound-form').locator('div', { has: page.locator('label', { hasText: /^协议$/ }) }).first()
    await protoField.locator('button').first().click()
    await page.getByRole('option', { name: /SS2022/i }).or(page.locator('[role="listbox"] button, [role="option"]', { hasText: /SS2022/i })).first().click()
    await page.waitForTimeout(200)

    const portInput = page.locator('#ib-port').or(page.locator('form#inbound-form input[type="number"]').first())
    await portInput.fill(testPort)

    // 开启 ShadowTLS v3 外层封装
    const stlsRow = page.locator('form#inbound-form div', { hasText: '启用 ShadowTLS v3 外层封装' }).locator('button[role="switch"]').first()
    await stlsRow.click()
    await page.waitForTimeout(200)

    const hsInput = page.locator('#ib-stls-handshake')
    await hsInput.waitFor({ state: 'visible', timeout: 5000 })
    await hsInput.fill('www.apple.com:443')

    await page.getByRole('button', { name: '创建并下发' }).click()
    await page.locator('#ib-tag').waitFor({ state: 'hidden', timeout: 15000 })
    await page.waitForTimeout(500)
    const newRow = page.locator('tr', { hasText: testTag }).first()
    await newRow.waitFor({ state: 'visible', timeout: 10000 })
    const rowText = await newRow.innerText()
    if (!rowText.includes('ShadowTLS v3')) {
      issues.push(`expected created row to display ShadowTLS v3, got: ${rowText}`)
    }

    // 访问用户详情页（订阅与凭据标签）确认展示 ShadowTLS v3 密码凭据
    const userId = SEED_IDS.user_id ?? 1
    await page.goto(`${BASE_URL}/users/${userId}?tab=credentials`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('ShadowTLS v3 密码').first().waitFor({ state: 'visible', timeout: 10000 })

    // 验证订阅格式目标按钮：Quantumult X / Loon / Egern 为正式选项（无虚线、无「回退 URI」），MeowX / Hiddify 已移除
    for (const label of ['Quantumult X', 'Loon', 'Egern']) {
      const btn = page.getByRole('button', { name: label, exact: true }).first()
      await btn.waitFor({ state: 'visible', timeout: 8000 })
      const cls = (await btn.getAttribute('class')) || ''
      if (cls.includes('border-dashed')) {
        issues.push(`target button "${label}" should not have border-dashed`)
      }
      const txt = await btn.innerText()
      if (txt.includes('回退 URI')) {
        issues.push(`target button "${label}" should not show 回退 URI`)
      }
    }
    const credsBody = await page.locator('body').innerText()
    for (const removed of ['MeowX', 'Hiddify', '虚线项暂未原生适配']) {
      if (credsBody.includes(removed)) {
        issues.push(`subscription targets should not contain removed text "${removed}"`)
      }
    }
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionNR1NodeRegion(context) {
  const name = 'interaction:nr1-node-region'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  const nodeId = SEED_IDS.node_id ?? 1

  try {
    await page.goto(`${BASE_URL}/nodes/${nodeId}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 打开编辑节点弹窗并选择「🇯🇵 日本」
    await page.getByRole('button', { name: '编辑服务器' }).click()
    const regionBtn = page.locator('#edit-node-region')
    await regionBtn.waitFor({ state: 'visible', timeout: 8000 })
    await regionBtn.click()
    const searchInput = page.locator('[role="listbox"] input[type="text"]').first()
    await searchInput.waitFor({ state: 'visible', timeout: 5000 })
    await searchInput.fill('JP')
    await page.locator('[role="option"]', { hasText: '日本' }).first().click()

    await page.getByRole('button', { name: '保存' }).click()
    await regionBtn.waitFor({ state: 'hidden', timeout: 15000 })
    await page.waitForTimeout(400)

    const h1Text = await page.locator('h1').first().innerText()
    if (!h1Text.includes('🇯🇵')) {
      issues.push(`expected node detail header to show JP flag after override, got: ${h1Text}`)
    }

    // 恢复为自动（按 IP 归属地），避免污染后续用例
    await page.getByRole('button', { name: '编辑服务器' }).click()
    await regionBtn.waitFor({ state: 'visible', timeout: 8000 })
    await regionBtn.click()
    await page.locator('[role="option"]', { hasText: '自动（按 IP 归属地' }).first().click()
    await page.getByRole('button', { name: '保存' }).click()
    await regionBtn.waitFor({ state: 'hidden', timeout: 15000 })
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionDIAG1NodeDiag(context) {
  const name = 'interaction:diag1-node-diag'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  const nodeId = SEED_IDS.node_id ?? 1

  try {
    // 拦截节点详情与自检接口以稳定验证支持 diag.v1 时的分组报告、汇总与复制按钮
    await page.route(`**/api/nodes/${nodeId}`, async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      try {
        const upstream = await route.fetch()
        const data = await upstream.json()
        data.online = true
        const caps = Array.isArray(data.capabilities) ? [...data.capabilities] : []
        if (!caps.includes('diag.v1')) caps.push('diag.v1')
        data.capabilities = caps
        await route.fulfill({
          status: upstream.status(),
          contentType: 'application/json',
          body: JSON.stringify(data),
        })
      } catch (e) {
        issues.push(`route /api/nodes/${nodeId} error: ${e.message}`)
        await route.continue()
      }
    })
    await page.route(`**/api/nodes/${nodeId}/diag`, async (route) => {
      if (route.request().method() === 'GET') {
        await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ cached: false, result: null }) })
        return
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          node_id: nodeId,
          checked_at: Math.floor(Date.now() / 1000),
          duration_ms: 42,
          summary: { ok: 2, warn: 1, fail: 0, skip: 1 },
          items: [
            { id: 'env.agent_version', category: 'env', name: 'Agent 版本', status: 'ok', detail: 'Agent 0.0.11', duration_ms: 1 },
            { id: 'resource.disk', category: 'resource', name: '数据目录磁盘与 inode', status: 'ok', detail: '可用 20.00 GiB / 40.00 GiB (50.0%)', duration_ms: 2 },
            { id: 'snell_audit.sysctl', category: 'snell_audit', name: 'conntrack sysctl 参数', status: 'warn', detail: 'nf_conntrack_acct=0', hint: '建议开启 nf_conntrack_acct=1', duration_ms: 3 },
            { id: 'cert.expiry', category: 'cert', name: '入站证书到期时间', status: 'skip', detail: '无证书入站', duration_ms: 1 },
          ],
        }),
      })
    })

    await page.goto(`${BASE_URL}/nodes/${nodeId}`, { waitUntil: 'load', timeout: 30000 })
    await waitForPageReady(page)

    const diagBtn = page.getByRole('button', { name: '诊断' }).first()
    await diagBtn.waitFor({ state: 'visible', timeout: 15000 })
    await diagBtn.click()

    await page.getByText('2 项正常').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('1 警告').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('建议开启 nf_conntrack_acct=1').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '复制报告' }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '重新检测' }).first().waitFor({ state: 'visible', timeout: 5000 })
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionUPD1UpdateAndBatch(context) {
  const name = 'interaction:upd1-update-notice-and-batch'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  try {
    // Mock 主控有新版本
    await page.route(/\/api\/system\/update$/, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          current_version: '0.0.14',
          latest_version: '0.0.15',
          has_update: true,
          ignored: false,
          ignored_version: '',
          enabled: true,
          summary: '### 主控\n- UPD1 测试新版本摘要',
          release_url: 'https://github.com/dingding229/ZProxy/releases/tag/master-v0.0.15',
          published_at: 1796800000,
          last_checked_at: 1796800100,
        }),
      })
    })

    // 1. 仪表盘「待处理事项」展示主控新版本入口，顶栏出现新版本提示点并可点开查看升级命令与忽略按钮
    await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('主控发现新版本 v0.0.15').waitFor({ state: 'visible', timeout: 8000 })
    const topDot = page.getByRole('button', { name: '主控新版本 v0.0.15' })
    await topDot.waitFor({ state: 'visible', timeout: 8000 })
    await topDot.click()
    await page.getByText('docker compose pull && docker compose up -d').waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('UPD1 测试新版本摘要').waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '忽略此版本' }).waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '关闭' }).last().click()

    // 2. 设置页存在「检查主控新版本」开关
    await page.goto(`${BASE_URL}/settings?tab=nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('#s-master-update-check').waitFor({ state: 'visible', timeout: 8000 })
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionSUBL1SubLeak(authCtx) {
  const name = 'SUBL1 订阅泄露检测来源表、风险提示与设置项'
  const issues = []
  const page = await authCtx.newPage({ viewport: { width: 1440, height: 900 } })
  page.on('pageerror', (err) => issues.push(`pageerror: ${err.message}`))
  try {
    const uid = SEED_IDS.user_id ?? 1
    // 1. 拦截 /sub-ips 返回模拟风险数据，验证风险提示条、拉取来源表与「经节点」标记
    await page.route(`**/api/users/${uid}/sub-ips*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          window: '24h',
          items: [
            {
              user_id: uid,
              ip: '203.0.113.10',
              country_code: 'US',
              first_seen: Math.floor(Date.now() / 1000) - 3600,
              last_seen: Math.floor(Date.now() / 1000) - 60,
              count: 4,
              last_ua: 'ClashMeta/1.18',
              via_node: false,
            },
            {
              user_id: uid,
              ip: '198.51.100.77',
              country_code: 'JP',
              first_seen: Math.floor(Date.now() / 1000) - 1800,
              last_seen: Math.floor(Date.now() / 1000) - 30,
              count: 2,
              last_ua: 'Shadowrocket/2.2',
              via_node: true,
            },
          ],
          risk: {
            risk: 'warn',
            distinct_ips: 6,
            distinct_countries: 3,
            countries: ['DE', 'JP', 'US'],
            via_node_count: 1,
            window_hours: 24,
            ip_threshold: 5,
            country_threshold: 3,
          },
        }),
      })
    })

    await page.goto(`${BASE_URL}/users/${uid}?tab=credentials`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 验证风险提示条可见
    await page.getByText('检测到订阅链接疑似泄露').first().waitFor({ state: 'visible', timeout: 10000 })

    // 切换到「拉取来源」页签，验证 IP、国家码与经节点标记
    await page.getByRole('button', { name: /拉取来源/ }).first().click()
    await page.getByText('203.0.113.10').first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('经服务器').first().waitFor({ state: 'visible', timeout: 5000 })

    // 2. 设置页包含订阅泄露阈值配置
    await page.goto(`${BASE_URL}/settings?tab=subscription`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('#s-sub-leak-window').waitFor({ state: 'visible', timeout: 8000 })
    await page.locator('#s-sub-leak-ips').waitFor({ state: 'visible', timeout: 8000 })
    await page.locator('#s-sub-leak-countries').waitFor({ state: 'visible', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionALS1AccessStats(context) {
  const name = 'ALS1 访问记录统计视图：流量页访问统计、用户详情统计子视图、节点与设置页占用'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    // 1. 流量页 -> 访问统计标签页
    await page.goto(`${BASE_URL}/traffic`, { waitUntil: 'domcontentloaded', timeout: 20000 })
    await waitForPageReady(page)
    await page.getByRole('tab', { name: '访问统计' }).click()
    await page.locator('[data-testid="access-stats-panel"]').waitFor({ state: 'visible', timeout: 8000 })

    // 2. 用户详情页 -> 访问记录 -> 统计子视图
    const uid = SEED_IDS.user_id ?? 1
    await page.goto(`${BASE_URL}/users/${uid}`, { waitUntil: 'domcontentloaded', timeout: 20000 })
    await waitForPageReady(page)
    await page.getByRole('tab', { name: '访问记录' }).click()
    await page.getByRole('button', { name: '统计', exact: true }).click()
    await page.locator('[data-testid="access-stats-panel"]').waitFor({ state: 'visible', timeout: 8000 })

    // 3. 节点详情页 -> 访问日志占用
    const nid = SEED_IDS.node_id ?? 1
    await page.goto(`${BASE_URL}/nodes/${nid}`, { waitUntil: 'domcontentloaded', timeout: 20000 })
    await waitForPageReady(page)
    await page.locator('[data-testid="node-access-log-usage"]').waitFor({ state: 'visible', timeout: 8000 })

    // 4. 设置页 -> 访问日志总占用
    await page.goto(`${BASE_URL}/settings?tab=nodes`, { waitUntil: 'domcontentloaded', timeout: 20000 })
    await waitForPageReady(page)
    await page.locator('[data-testid="settings-access-log-total"]').waitFor({ state: 'visible', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionBKR1RemoteBackup(context) {
  const name = 'interaction:bkr1-remote-backup'
  const issues = []
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/settings?tab=backup`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    await page.getByText('远程存储（异地加密备份）').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText(/口令丢失将无法恢复远程备份/).first().waitFor({ state: 'visible', timeout: 5000 })

    // 填写 S3 远程配置（不启用自动上传，避免无远端时触发背景任务），等待保存接口成功后再刷新确认凭据与口令脱敏为 ***
    await page.locator('#bkr-endpoint').waitFor({ state: 'visible', timeout: 10000 })
    await page.locator('#bkr-endpoint').fill('https://s3.example.com')
    await page.locator('#bkr-bucket').fill('zproxy-smoke-bucket')
    await page.locator('#bkr-access-key').fill('AKIA_SMOKE_KEY')
    await page.locator('#bkr-secret-key').fill('super-secret-smoke-key')
    await page.locator('#bkr-passphrase').fill('smoke-passphrase-2026')
    const saveRespP = page.waitForResponse(
      (res) => res.url().includes('/api/backups/remote/settings') && res.request().method() === 'PUT',
      { timeout: 15000 },
    )
    await page.locator('#bkr-passphrase').locator('xpath=ancestor::form').getByRole('button', { name: '保存', exact: true }).click()
    const saveResp = await saveRespP
    if (!saveResp.ok()) {
      const body = await saveResp.text().catch(() => '')
      issues.push(`save remote backup settings failed: HTTP ${saveResp.status()} ${body}`)
    }
    await page.getByText('远程存储设置已保存').first().waitFor({ state: 'visible', timeout: 5000 })

    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('#bkr-secret-key').waitFor({ state: 'visible', timeout: 10000 })

    const secretVal = await page.locator('#bkr-secret-key').inputValue()
    const passVal = await page.locator('#bkr-passphrase').inputValue()
    if (secretVal !== '***') {
      issues.push(`expected masked secret_key "***", got "${secretVal}"`)
    }
    if (passVal !== '***') {
      issues.push(`expected masked passphrase "***", got "${passVal}"`)
    }
    await page.getByText(/远程备份列表/).first().waitFor({ state: 'visible', timeout: 5000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionDCY1DecoyModes(context) {
  const name = 'interaction:dcy1-decoy-modes'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '新建入站' }).first().click()
    await page.locator('#ib-dest').waitFor({ state: 'visible', timeout: 10000 })

    // 1. 非偷自己模式下应提示支持本机地址（127.0.0.1:8443）
    await page.getByText(/127\.0\.0\.1:8443/).first().waitFor({ state: 'visible', timeout: 5000 })

    // 2. 切到「偷自己」后应显示诱饵站点内容三模式
    await page.getByRole('button', { name: /偷自己/ }).click()
    await page.getByText('诱饵站点内容').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: /默认（Caddy 空站点）/ }).waitFor({ state: 'visible', timeout: 5000 })

    // 3. 切到「静态目录」显示路径输入框
    await page.getByRole('button', { name: '静态目录' }).click()
    await page.locator('#ib-decoy-static-dir').waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('#ib-decoy-static-dir').fill('/var/www/decoy')

    // 4. 切到「反向代理」显示上游地址输入框
    await page.getByRole('button', { name: '反向代理' }).click()
    await page.locator('#ib-decoy-upstream').waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('#ib-decoy-upstream').fill('http://127.0.0.1:8080')

    // 5. 切回「默认（Caddy 空站点）」隐藏路径与上游输入框
    await page.getByRole('button', { name: /默认（Caddy 空站点）/ }).click()
    await page.waitForTimeout(150)
    if (await page.locator('#ib-decoy-upstream').isVisible()) {
      issues.push('expected #ib-decoy-upstream hidden in default decoy mode')
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionL6ModalFocusAndNestedEsc(context) {
  const name = 'interaction:l6-modal-focus-and-nested-esc'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '新建入站' }).first().click()
    const destInput = page.locator('#ib-dest')
    await destInput.waitFor({ state: 'visible', timeout: 10000 })

    // 1. 在非首个输入框（#ib-dest，每次输入都会触发父组件重渲染）连续键入多字符，断言焦点不跳回首元素且值完整
    await destInput.click()
    await destInput.fill('')
    await destInput.pressSequentially('example.org:443', { delay: 25 })
    const activeId = await page.evaluate(() => document.activeElement?.id || '')
    const typedVal = await destInput.inputValue()
    if (activeId !== 'ib-dest') {
      issues.push(`expected focus to stay on #ib-dest after typing, got #${activeId}`)
    }
    if (typedVal !== 'example.org:443') {
      issues.push(`expected #ib-dest value "example.org:443", got "${typedVal}"`)
    }

    // 2. 打开嵌套弹窗（RealityProbeDialog），按一次 Esc 仅关闭最上层弹窗，下层「新建入站」仍保持打开
    await page.getByRole('button', { name: '检测' }).first().click()
    await page.waitForTimeout(250)
    const countOpen = await page.locator('[role="dialog"]').count()
    if (countOpen !== 2) {
      issues.push(`expected 2 nested dialogs open, got ${countOpen}`)
    }

    await page.keyboard.press('Escape')
    await page.waitForTimeout(250)
    const countAfterFirstEsc = await page.locator('[role="dialog"]').count()
    if (countAfterFirstEsc !== 1) {
      issues.push(`expected 1 dialog remaining after first Escape, got ${countAfterFirstEsc}`)
    }
    if (!(await destInput.isVisible())) {
      issues.push('expected parent InboundFormDialog to remain visible after closing nested dialog with Escape')
    }

    // 3. 再按一次 Esc：因表单已有未保存修改，先弹出「放弃未保存的修改？」确认，点「放弃修改」后关闭
    await page.keyboard.press('Escape')
    await page.waitForTimeout(200)
    await page.getByText('放弃未保存的修改？').waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '放弃修改' }).click()
    await page.waitForTimeout(250)
    const countAfterSecondEsc = await page.locator('[role="dialog"]').count()
    if (countAfterSecondEsc !== 0) {
      issues.push(`expected 0 dialogs after confirming discard, got ${countAfterSecondEsc}`)
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionSP1StatusPage(browser, authCtx) {
  const name = 'sp1_status_page_and_404_matrix'
  const issues = []
  const adminPath = '/adm-ui-sp1'
  const portalPath = '/usr-ui-sp1'
  let enabledByTest = false

  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  try {
    // 1. 后台设置页「首页伪装」分区截图
    await page.goto(`${BASE_URL}/settings`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const section = page.locator('#settings-status-page')
    await section.waitFor({ state: 'visible', timeout: 15000 })
    await section.scrollIntoViewIfNeeded()
    await page.waitForTimeout(300)
    const defaultTitleVal = await page.locator('#sp-title').inputValue()
    if (defaultTitleVal !== '服务器状态') {
      issues.push(`[settings] expected default #sp-title "服务器状态", got "${defaultTitleVal}"`)
    }
    await section.screenshot({ path: path.join(SCREENSHOT_DIR, 'sp1-settings-section.png') })

    // 2. 通过真实 API 启用状态页（包含 1 台在线节点）
    const enableRes = await page.evaluate(
      async ({ adminPath: ap, portalPath: pp, nodeId }) => {
        const res = await fetch('/api/settings', {
          method: 'PUT',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          body: JSON.stringify({
            admin_path: ap,
            portal_path: pp,
            status_page_enabled: true,
            status_page_title: '生产状态监控',
            status_page_subtitle: '实时运行监测',
            status_page_nodes: [{ node_id: nodeId, alias: '东京 · 01', region_label: 'JP' }],
            status_page_fields: {
              online: true,
              cpu: true,
              mem: true,
              disk: true,
              uptime: true,
              load: true,
              net_speed: false,
              traffic: false,
              region: true,
            },
          }),
        })
        return { ok: res.ok, status: res.status, text: await res.text() }
      },
      { adminPath, portalPath, nodeId: SEED_IDS.node_id },
    )
    if (!enableRes.ok) {
      issues.push(`enable status page failed: HTTP ${enableRes.status} ${enableRes.text}`)
      return { name, ok: false, issues }
    }
    enabledByTest = true

    // 3. 在 1440/1024/390 × dark/light 下访问 /（状态页）与随机 404 路径，截图并检查无横向溢出与无控制台错误
    const viewports = [
      { label: '1440', width: 1440, height: 900 },
      { label: '1024', width: 1024, height: 768 },
      { label: '390', width: 390, height: 844 },
    ]
    const schemes = ['dark', 'light']

    for (const scheme of schemes) {
      for (const vp of viewports) {
        const ctx = await browser.newContext({
          viewport: { width: vp.width, height: vp.height },
          colorScheme: scheme,
        })
        const p = await ctx.newPage()
        const pErrors = []
        p.on('pageerror', (e) => pErrors.push(`pageerror: ${e.message}`))
        p.on('console', (msg) => {
          if (msg.type() === 'error') pErrors.push(`console.error: ${msg.text()}`)
        })
        try {
          // 3a. 状态页首页 /
          const homeResp = await p.goto(`${BASE_URL}/`, { waitUntil: 'networkidle', timeout: 25000 })
          if (!homeResp || homeResp.status() !== 200) {
            issues.push(`[status ${vp.label} ${scheme}] expected HTTP 200, got ${homeResp?.status()}`)
          }
          await p.locator('#hostMatrix .host').first().waitFor({ state: 'visible', timeout: 15000 })
          await p.waitForTimeout(300)
          const homeCheck = await p.evaluate(() => ({
            title: document.getElementById('pageTitle')?.textContent?.trim() || '',
            overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
            scrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
            bodyLower: (document.body.innerText || '').toLowerCase(),
            isCompact: document.getElementById('hostMatrix')?.classList.contains('matrix--compact') || false,
            hostCount: document.querySelectorAll('#hostMatrix .host').length,
          }))
          if (homeCheck.title !== '生产状态监控') {
            issues.push(`[status ${vp.label} ${scheme}] unexpected title "${homeCheck.title}"`)
          }
          if (homeCheck.overflow) {
            issues.push(`[status ${vp.label} ${scheme}] horizontal overflow: scrollWidth=${homeCheck.scrollWidth} > innerWidth=${homeCheck.innerWidth}`)
          }
          if (homeCheck.bodyLower.includes('zproxy')) {
            issues.push(`[status ${vp.label} ${scheme}] leaked "zproxy" in rendered body`)
          }
          if (homeCheck.hostCount === 1 && !homeCheck.isCompact) {
            issues.push(`[status ${vp.label} ${scheme}] expected .matrix--compact for 1 host`)
          }
          if (pErrors.length > 0) {
            issues.push(`[status ${vp.label} ${scheme}] ${pErrors.join('; ')}`)
          }
          await p.screenshot({
            path: path.join(SCREENSHOT_DIR, `sp1-status-${vp.label}-${scheme}.png`),
            fullPage: true,
          })

          // 3b. 随机路径伪装 404
          const err404Errors = []
          p.removeAllListeners('console')
          p.removeAllListeners('pageerror')
          p.on('pageerror', (e) => err404Errors.push(`pageerror: ${e.message}`))
          p.on('console', (msg) => {
            if (msg.type() === 'error') {
              const t = msg.text()
              if (!t.includes('status of 404')) err404Errors.push(`console.error: ${t}`)
            }
          })
          const notFoundResp = await p.goto(`${BASE_URL}/sp1-random-missing-${vp.label}`, {
            waitUntil: 'load',
            timeout: 25000,
          })
          if (!notFoundResp || notFoundResp.status() !== 404) {
            issues.push(`[404 ${vp.label} ${scheme}] expected HTTP 404, got ${notFoundResp?.status()}`)
          }
          await p.waitForTimeout(200)
          const nfCheck = await p.evaluate(() => ({
            overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
            scrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
            text: document.body.innerText || '',
          }))
          if (nfCheck.overflow) {
            issues.push(`[404 ${vp.label} ${scheme}] horizontal overflow: scrollWidth=${nfCheck.scrollWidth} > innerWidth=${nfCheck.innerWidth}`)
          }
          if (!nfCheck.text.includes('404') || !nfCheck.text.includes('页面不存在')) {
            issues.push(`[404 ${vp.label} ${scheme}] missing 404/页面不存在 text`)
          }
          if (nfCheck.text.toLowerCase().includes('zproxy')) {
            issues.push(`[404 ${vp.label} ${scheme}] leaked "zproxy" in 404 page`)
          }
          if (err404Errors.length > 0) {
            issues.push(`[404 ${vp.label} ${scheme}] ${err404Errors.join('; ')}`)
          }
          await p.screenshot({
            path: path.join(SCREENSHOT_DIR, `sp1-404-${vp.label}-${scheme}.png`),
            fullPage: true,
          })
        } finally {
          await ctx.close()
        }
      }
    }

    // 4. 额外验证 2 台与 10 台主机布局（1440×900 深色，采集 >=4 次采样验证实线折线），确认 2 台启用宽卡、10 台启用 3 列网格且无溢出
    for (const hostTotal of [2, 10]) {
      const ctx = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        colorScheme: 'dark',
      })
      const p = await ctx.newPage()
      let sampleTick = 0
      try {
        await p.route('**/status.json', async (route) => {
          sampleTick += 1
          const t = sampleTick
          const servers = Array.from({ length: hostTotal }, (_, i) => {
            const baseCpu = i === 2 ? 91.2 : 24 + ((i * 9) % 52)
            const baseMem = 42 + ((i * 7) % 40)
            const cpu = Number(Math.min(99, Math.max(5, baseCpu + Math.sin(t * 1.1 + i) * 5.5)).toFixed(1))
            const mem = Number(Math.min(98, Math.max(12, baseMem + Math.cos(t * 0.9 + i) * 3.5)).toFixed(1))
            return {
              alias: `EDGE-${String(i + 1).padStart(2, '0')}`,
              region: ['HK', 'JP', 'SG', 'US', 'DE'][i % 5],
              online: i !== hostTotal - 1 || hostTotal < 10,
              cpu,
              mem,
              disk: 30 + ((i * 5) % 40),
              load: [
                Number((0.42 + i * 0.15 + Math.abs(Math.sin(t + i)) * 0.2).toFixed(2)),
                Number((0.38 + i * 0.12).toFixed(2)),
                Number((0.31 + i * 0.1).toFixed(2)),
              ],
              uptime: 86400 * (5 + i * 3) + 3600 * (i + 1) + t * 5,
            }
          })
          await route.fulfill({
            status: 200,
            contentType: 'application/json; charset=utf-8',
            body: JSON.stringify({
              title: '生产状态监控',
              subtitle: '实时运行监测',
              updated_at: Math.floor(Date.now() / 1000),
              poll_interval_sec: 1,
              fields: {
                online: true,
                cpu: true,
                mem: true,
                disk: true,
                uptime: true,
                load: true,
                net_speed: false,
                traffic: false,
                region: true,
              },
              servers,
            }),
          })
        })
        await p.goto(`${BASE_URL}/`, { waitUntil: 'networkidle', timeout: 25000 })
        await p.locator('#hostMatrix .host').first().waitFor({ state: 'visible', timeout: 10000 })
        // 等待采集至少 4 次采样，验证 CPU 实线折线与内存虚线折线均渲染
        const deadline = Date.now() + 10000
        while (sampleTick < 4 && Date.now() < deadline) {
          await p.waitForTimeout(250)
        }
        await p.waitForTimeout(250)
        const check = await p.evaluate(() => ({
          count: document.querySelectorAll('#hostMatrix .host').length,
          compact: document.getElementById('hostMatrix')?.classList.contains('matrix--compact') || false,
          overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
          polylines: document.querySelectorAll('#hostMatrix .host .scope svg polyline').length,
          scopeHeads: document.querySelectorAll('#hostMatrix .host .scope-head').length,
          dupUptimeInHead: document.querySelectorAll('#hostMatrix .host-head .host-meta').length
            ? Array.from(document.querySelectorAll('#hostMatrix .host-head .host-meta')).some((el) =>
                (el.textContent || '').includes('已运行'),
              )
            : false,
        }))
        const onlineExpected = hostTotal >= 10 ? hostTotal - 1 : hostTotal
        if (check.count !== hostTotal) {
          issues.push(`[status ${hostTotal}hosts] expected ${hostTotal} cards, got ${check.count}`)
        }
        if (hostTotal <= 2 && !check.compact) {
          issues.push(`[status ${hostTotal}hosts] expected .matrix--compact`)
        }
        if (hostTotal > 2 && check.compact) {
          issues.push(`[status ${hostTotal}hosts] unexpected .matrix--compact for ${hostTotal} hosts`)
        }
        if (check.overflow) {
          issues.push(`[status ${hostTotal}hosts] horizontal overflow`)
        }
        if (sampleTick < 3 || check.polylines < onlineExpected * 2) {
          issues.push(`[status ${hostTotal}hosts] expected >=3 samples & >=${onlineExpected * 2} polylines, got samples=${sampleTick} polylines=${check.polylines}`)
        }
        if (check.scopeHeads !== onlineExpected) {
          issues.push(`[status ${hostTotal}hosts] expected ${onlineExpected} .scope-head labels outside svg, got ${check.scopeHeads}`)
        }
        if (check.dupUptimeInHead) {
          issues.push(`[status ${hostTotal}hosts] duplicate uptime found in card header`)
        }
        const shotName =
          hostTotal === 10
            ? 'sp1-status-10hosts-multi-1440-dark.png'
            : `sp1-status-${hostTotal}hosts-1440-dark.png`
        await p.screenshot({
          path: path.join(SCREENSHOT_DIR, shotName),
          fullPage: true,
        })
      } finally {
        await ctx.close()
      }
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (enabledByTest) {
      try {
        await page.evaluate(
          async ({ ap }) => {
            await fetch(`${ap}/api/settings`, {
              method: 'PUT',
              credentials: 'include',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
              body: JSON.stringify({
                status_page_enabled: false,
                admin_path: '/',
                portal_path: '/',
              }),
            })
          },
          { ap: adminPath },
        )
      } catch {
        // best-effort restore
      }
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function main() {
  const routes = [...discoverRoutes(ROUTER_FILE), ...EXTRA_ROUTES]
  console.log(`Discovered ${routes.length} routes from ${ROUTER_FILE}:`, routes.join(', '))
  if (DISABLE_WHITELIST) {
    console.log('[INFO] Whitelist disabled via UI_SMOKE_DISABLE_WHITELIST=1')
  }

  const browser = await chromium.launch({ headless: true })
  const results = []
  try {
    // 1. 先未登录检查 /login（1280 / 1440 / 390）
    if (routes.includes('/login')) {
      const anonCtx = await browser.newContext()
      results.push(await checkRoute(anonCtx, '/login', '/login', { width: 1280, height: 800 }, 'w1280'))
      results.push(await checkRoute(anonCtx, '/login', '/login', { width: 1440, height: 900 }, 'desktop'))
      results.push(await checkRoute(anonCtx, '/login', '/login', { width: 390, height: 844 }, 'mobile'))
      await anonCtx.close()
    }

    // 2. 登录后遍历其余所有路由（1280x800 + 1440x900 + 390x844）
    const authCtx = await browser.newContext()
    await loginUI(authCtx)

    for (const raw of routes) {
      if (raw === '/login') continue
      const resolved = resolveRoute(raw, SEED_IDS)
      results.push(await checkRoute(authCtx, raw, resolved, { width: 1280, height: 800 }, 'w1280'))
      results.push(await checkRoute(authCtx, raw, resolved, { width: 1440, height: 900 }, 'desktop'))
      results.push(await checkRoute(authCtx, raw, resolved, { width: 390, height: 844 }, 'mobile'))
    }

    // 3. 九条关键交互
    const interactions = [
      await runInteractionDashboardEmptyCreateNode(authCtx),
      await runInteractionCreateSocks5(authCtx),
      await runInteractionEditUser(authCtx),
      await runInteractionDeleteForward(authCtx),
      await runInteractionRealitySelfStealSNI(authCtx),
      await runInteractionPortRangeRelayUI(authCtx),
      await runInteractionSnellEmptyDestination(authCtx),
      await runInteractionNF1ForwardsAndName(authCtx),
      await runInteractionNF2MultiHop(authCtx),
      await runInteractionNF3UserAccessLog(authCtx),
      await runInteractionV9AAlerts(authCtx),
      await runInteractionV9DConfigHistory(authCtx),
      await runInteractionV9BC(authCtx),
      await runInteractionV9EShadowTLS(authCtx),
      await runInteractionV9FHG(authCtx),
      await runInteractionNR1NodeRegion(authCtx),
      await runInteractionDIAG1NodeDiag(authCtx),
      await runInteractionUPD1UpdateAndBatch(authCtx),
      await runInteractionSUBL1SubLeak(authCtx),
      await runInteractionALS1AccessStats(authCtx),
      await runInteractionBKR1RemoteBackup(authCtx),
      await runInteractionDCY1DecoyModes(authCtx),
      await runInteractionL6ModalFocusAndNestedEsc(authCtx),
      await runInteractionIB1IPBlock(authCtx),
      await runInteractionIB2IPBlockOptimize(authCtx),
      await runInteractionIPL1UnifiedAndLists(authCtx),
      await runInteractionPG1PortGuard(authCtx),
      await runInteractionUIPolish1(authCtx),
      await runInteractionUB1UserBatch(authCtx),
      await runInteractionSubNodesAndPlans(authCtx),
      await runInteractionUserAssignedSubNodes(authCtx),
      await runInteractionSubNodeCustomName(authCtx),
      await runInteractionTlsDomainWildcard(authCtx),
      await runInteractionAgentLogsTab(authCtx),
      await runInteractionSelectPopInDialog(authCtx),
      await runInteractionProtoSel(authCtx),
      await runInteractionFwdTargetMultiHop(authCtx),
      await runInteractionOwrtCmd(authCtx),
      await runInteractionNodeReorder(authCtx),
      await runInteractionSocksCred(authCtx),
      await runInteractionRelayAddrDetect(authCtx),
      await runInteractionFwdIP(authCtx),
      await runInteractionNodeWait(authCtx),
      await runInteractionRegenSubNodeNames(authCtx),
      await runInteractionCreateNodeHangCancel(authCtx),
      await runInteractionGetHangRetryRecover(authCtx),
      await runInteractionCatChart(authCtx),
      await runInteractionAddFwd(authCtx),
      await runInteractionNodeLink(authCtx),
      await runInteractionUIPolish20261215(authCtx),
      await runInteractionOverviewRedesign(authCtx),
      await runInteractionDiscardConfirmFix(authCtx),
      await runInteractionCFIPsSettings(authCtx),
      await runInteractionInbDefault(authCtx),
      await runInteractionTcpingBatchAndSelectWidth(authCtx),
      await runInteractionSmall4(authCtx),
      await runInteractionInbSort(authCtx),
      await runInteractionInbLayout(authCtx),
      await runInteractionPortGap(authCtx),
      await runInteractionExtEntry(authCtx),
      await runInteractionDiagfix2SnellNftAlerts(authCtx),
      await runInteractionTopology(authCtx, { baseUrl: BASE_URL, screenshotDir: SCREENSHOT_DIR, waitForPageReady }),
      await runInteractionTopologyReal(authCtx, { baseUrl: BASE_URL, waitForPageReady }),
      await runInteractionPortalUI1(browser, authCtx),
      await runInteractionExtSub(browser, authCtx),
      await runInteractionUserPwd(browser, authCtx),
      await runInteractionSP1StatusPage(browser, authCtx),
    ]

    await authCtx.close()

    // 打印页面结果表（按路由汇总 1280 / 1440 / 390）
    console.log('\n=== UI SMOKE ROUTE REPORT ===')
    console.log('| Route | Resolved | 1280x800 | Desktop (1440x900) | Mobile (390x844) | Status |')
    console.log('|---|---|---|---|---|---|')
    let routePass = 0
    let routeFail = 0
    const failedDetails = []

    for (const raw of routes) {
      const w12 = results.find((r) => r.rawRoute === raw && r.viewport === 'w1280')
      const d = results.find((r) => r.rawRoute === raw && r.viewport === 'desktop')
      const m = results.find((r) => r.rawRoute === raw && r.viewport === 'mobile')
      const ok = Boolean(w12?.ok && d?.ok && m?.ok)
      if (ok) routePass++
      else {
        routeFail++
        failedDetails.push({
          target: `${raw} (${d?.resolvedPath || raw})`,
          issues: [
            ...(w12?.issues || []).map((x) => `[1280] ${x}`),
            ...(d?.issues || []).map((x) => `[desktop] ${x}`),
            ...(m?.issues || []).map((x) => `[mobile] ${x}`),
          ],
        })
      }
      console.log(`| ${raw} | ${d?.resolvedPath || raw} | ${w12?.ok ? 'PASS' : 'FAIL'} | ${d?.ok ? 'PASS' : 'FAIL'} | ${m?.ok ? 'PASS' : 'FAIL'} | ${ok ? 'PASS' : 'FAIL'} |`)
    }

    console.log('\n=== UI SMOKE INTERACTIONS ===')
    let interFail = 0
    for (const it of interactions) {
      console.log(`- ${it.name}: ${it.ok ? 'PASS' : 'FAIL'}`)
      if (!it.ok) {
        interFail++
        failedDetails.push({ target: it.name, issues: it.issues })
      }
    }

    console.log(`\nSUMMARY: routes=${routes.length} passed=${routePass} failed=${routeFail} interactions_failed=${interFail}`)
    console.log(`SCREENSHOTS: ${SCREENSHOT_DIR}`)

    if (failedDetails.length > 0) {
      console.error('\n=== FAILURE DETAILS ===')
      for (const f of failedDetails) {
        console.error(`* ${f.target}`)
        for (const msg of f.issues) {
          console.error(`    - ${msg}`)
        }
      }
      process.exitCode = 1
    }
  } finally {
    await browser.close()
  }
}

async function runInteractionIB1IPBlock(context) {
  const name = 'interaction:ib1-ip-block'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const testIP = '203.0.113.55'
  const testPrefix = `${testIP}/32`
  let origSettings = null

  try {
    await page.goto(`${BASE_URL}/access-rules`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 记录原始自动屏蔽设置，便于结束后恢复
    origSettings = await page.evaluate(async () => {
      const r = await fetch('/api/ip-blocks/settings')
      return r.ok ? await r.json() : null
    })

    // 切换到「IP 屏蔽」标签页（真实后端接口）
    const ipBlockTab = page.getByRole('tab', { name: 'IP 屏蔽' })
    await ipBlockTab.waitFor({ state: 'visible', timeout: 8000 })
    await ipBlockTab.click()

    await page.getByText('按来源 IP / CIDR 在服务器入口处拦截恶意连接').first().waitFor({ state: 'visible', timeout: 8000 })

    // 1. 打开「添加屏蔽」弹窗并校验实时校验、共享出口提醒、截图（1440 / 390）及真实部分失败回显
    await page.getByRole('button', { name: '添加屏蔽' }).first().click()
    await page.getByText(/同一网络（如公司、校园、运营商共享出口）/).first().waitFor({ state: 'visible', timeout: 5000 })

    const textarea = page.locator('#ipblock-prefixes')
    await textarea.fill('0.0.0.0/0')
    await page.getByText(/禁止屏蔽 0\.0\.0\.0\/0/).first().waitFor({ state: 'visible', timeout: 5000 })
    const submitBtn = page.getByRole('button', { name: '确认屏蔽' })
    if (!(await submitBtn.isDisabled())) {
      issues.push('submit button should be disabled when 0.0.0.0/0 is entered')
    }

    await textarea.fill(`${testIP}\n127.0.0.1`)
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib1-add-dialog-1440.png'), fullPage: false })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib1-add-dialog-390.png'), fullPage: false })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)

    await submitBtn.click()
    await page.getByText(/命中保护地址/).first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByRole('button', { name: '取消' }).first().click()
    const discardBtn = page.getByRole('button', { name: '放弃修改' })
    if (await discardBtn.isVisible().catch(() => false)) {
      await discardBtn.click()
    }

    // 2. 列表验证真实写入的 203.0.113.55（单 IP 已去 /32），归属地显示「保留地址」
    await page.getByText(testIP, { exact: true }).first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('保留地址').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(250)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib1-ip-block-page-1440.png'), fullPage: false })

    // 3. 停用条目（真实 PATCH /api/ip-blocks/{id}）
    const toggleSwitch = page.getByRole('switch', { name: `切换 ${testIP} 启用状态` }).first()
    await toggleSwitch.waitFor({ state: 'visible', timeout: 5000 })
    await toggleSwitch.click()
    await page
      .locator(`[aria-label="切换 ${testIP} 启用状态"][aria-checked="false"]`)
      .first()
      .waitFor({ state: 'visible', timeout: 8000 })

    // 4. 切换到「设置」子标签，修改阈值并保存自动屏蔽设置（真实 PUT /api/ip-blocks/settings）
    await page.getByRole('tab', { name: '设置' }).first().click()
    await page.getByText('自动屏蔽设置').first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('哪些 IP 会被自动屏蔽，哪些永远不会？').first().waitFor({ state: 'visible', timeout: 5000 })
    const failInput = page.locator('#auto-fail-threshold')
    await failInput.waitFor({ state: 'visible', timeout: 5000 })
    await failInput.fill('25')
    await page.getByRole('button', { name: '保存', exact: true }).first().click()
    await page.getByText('自动屏蔽设置已保存').first().waitFor({ state: 'visible', timeout: 8000 })

    // 切回「节点屏蔽」子标签
    await page.getByRole('tab', { name: /服务器屏蔽/ }).first().click()
    await page.getByText(testIP, { exact: true }).first().waitFor({ state: 'visible', timeout: 8000 })

    // 5. 移动端 390px 截图与无横向溢出检查
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(300)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib1-ip-block-page-390.png'), fullPage: false })
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    )
    if (overflow > 2) {
      issues.push(`mobile 390px horizontal overflow on IP 屏蔽 tab: +${overflow}px`)
    }
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)

    // 6. 删除条目（真实 DELETE /api/ip-blocks/{id}）并验证从列表移除
    await page.getByRole('button', { name: `删除 ${testIP}` }).first().click()
    await page.getByRole('dialog').getByRole('button', { name: '删除', exact: true }).click()
    await page.getByText(`已删除屏蔽规则 ${testIP}`).first().waitFor({ state: 'visible', timeout: 8000 })
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    // 兜底清理：删除残留测试条目并恢复设置
    try {
      await page.evaluate(
        async ({ prefix, orig }) => {
          const r = await fetch(`/api/ip-blocks?q=${encodeURIComponent(prefix)}`)
          if (r.ok) {
            const d = await r.json()
            for (const it of d.items || []) {
              if (it.prefix === prefix) {
                await fetch(`/api/ip-blocks/${it.id}`, {
                  method: 'DELETE',
                  headers: { 'Content-Type': 'application/json' },
                })
              }
            }
          }
          if (orig) {
            const { unsupported_nodes: _u, ...rest } = orig
            await fetch('/api/ip-blocks/settings', {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(rest),
            })
          }
        },
        { prefix: testPrefix, orig: origSettings },
      )
    } catch {
      // ignore cleanup error
    }
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionIB2IPBlockOptimize(context) {
  const name = 'interaction:ib2-ip-block-optimize'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  let origSettings = null
  const waitNoToast = async () => {
    const deadline = Date.now() + 8000
    while (Date.now() < deadline) {
      const cnt = await page
        .evaluate(() => document.querySelectorAll('[data-sonner-toast], [role="status"]').length)
        .catch(() => 0)
      if (cnt === 0) break
      await page.waitForTimeout(200)
    }
    await page.waitForTimeout(250)
  }

  try {
    await page.goto(`${BASE_URL}/access-rules`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    origSettings = await page.evaluate(async () => {
      const r = await fetch('/api/ip-blocks/settings')
      return r.ok ? await r.json() : null
    })

    await page.getByRole('tab', { name: 'IP 屏蔽' }).click()

    // 1. 验证页面副标题切换为 IP 屏蔽说明
    await page.getByText('按来源 IP / CIDR 在服务器入口处拦截恶意连接').first().waitFor({ state: 'visible', timeout: 8000 })

    // 2. 验证真实后端返回的条目：单 IP 去 /32、/128，保留地址显示「保留地址」，「拦截」列与数据包数 tooltip
    await page.getByText('203.0.113.42', { exact: true }).first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('2001:db8::1', { exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('保留地址').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('thead th', { hasText: '拦截' }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: /拦截 14 次连接.*丢弃数据包：128.*连接次数为近似值/ }).first().waitFor({ state: 'visible', timeout: 5000 })

    // 3. 切换到「待确认」子标签，验证真实后端返回的「待确认」卡片（would_block 与 known_user 关联用户说明）
    await page.getByRole('tab', { name: /待确认/ }).first().click()
    const candHeading = page.getByText('待确认').first()
    await candHeading.waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('203.0.113.88', { exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('2001:db8:abcd::/64', { exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('关联用户：ui-user-1、ui-user-2').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText(/近 30 天内有已认证用户使用/).first().waitFor({ state: 'visible', timeout: 5000 })

    // 截图：待确认卡片（1440 & 390，等 toast 消失并滚动到对应卡片）
    await waitNoToast()
    await candHeading.scrollIntoViewIfNeeded()
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib2-candidates-1440.png'), fullPage: false })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(300)
    await candHeading.scrollIntoViewIfNeeded()
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib2-candidates-390.png'), fullPage: false })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)

    // 4. 切换到「设置」子标签，验证自动屏蔽三档模式、保护老用户 IP、IPv6 范围及文案修正，并切换至「试运行」保存
    await page.getByRole('tab', { name: '设置' }).first().click()
    const settingsHeading = page.getByText('自动屏蔽设置').first()
    await settingsHeading.waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '试运行' }).first().click()
    await page.getByRole('button', { name: '保存', exact: true }).first().click()
    await page.getByText('自动屏蔽设置已保存').first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('窗口内累计认证失败次数（默认 20）').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText('多端口认证失败阈值（3–32）').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText(/Snell 不参与，Xray 入站仅按次数统计/).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('#auto-known-ip-days').waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '/64 网段（推荐）' }).first().waitFor({ state: 'visible', timeout: 5000 })

    // 截图：自动屏蔽三档设置卡片（1440 & 390，等 toast 消失并滚动到对应卡片）
    await waitNoToast()
    await settingsHeading.scrollIntoViewIfNeeded()
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib2-auto-settings-1440.png'), fullPage: false })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(300)
    await settingsHeading.scrollIntoViewIfNeeded()
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ib2-auto-settings-390.png'), fullPage: false })

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    )
    if (overflow > 2) {
      issues.push(`mobile 390px horizontal overflow on IPBLOCK2 tab: +${overflow}px`)
    }
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)

    // 5. 切回「待确认」子标签：点击「屏蔽」弹出预填弹窗 -> 关闭；点击「忽略」真实删除候选
    await page.getByRole('tab', { name: /待确认/ }).first().click()
    await page.getByRole('button', { name: '屏蔽', exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '屏蔽', exact: true }).first().click()
    const prefilled = await page.locator('#ipblock-prefixes').inputValue()
    if (prefilled.trim() !== '203.0.113.88' && prefilled.trim() !== '2001:db8:abcd::/64') {
      issues.push(`unexpected prefilled candidate IP: ${prefilled}`)
    }
    await page.getByRole('button', { name: '取消' }).first().click()

    await page.getByRole('button', { name: '忽略' }).first().click()
    await page.getByText(/已忽略/).first().waitFor({ state: 'visible', timeout: 8000 })
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    // 清理测试种子数据并恢复默认设置
    try {
      await page.evaluate(async (orig) => {
        await fetch('/api/ip-blocks/candidates', {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
        })
        const r = await fetch('/api/ip-blocks?page=1&page_size=50')
        if (r.ok) {
          const d = await r.json()
          const ids = (d.items || [])
            .filter((it) => it.prefix === '203.0.113.42/32' || it.prefix === '2001:db8::1/128')
            .map((it) => it.id)
          if (ids.length > 0) {
            await fetch('/api/ip-blocks/batch-delete', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ ids }),
            })
          }
        }
        if (orig) {
          const { unsupported_nodes: _u, ...rest } = orig
          await fetch('/api/ip-blocks/settings', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(rest),
          })
        }
      }, origSettings)
    } catch {
      // ignore cleanup error
    }
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionIPL1UnifiedAndLists(context) {
  const name = 'interaction:ipl1-unified-and-lists'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const waitToastGone = async (p) => {
    try {
      await p.locator('[data-sonner-toast]').first().waitFor({ state: 'hidden', timeout: 7000 })
    } catch {
      // ignore if no toast or already gone
    }
    await p.waitForTimeout(250)
  }

  const snapBoth = async (p, baseName) => {
    await p.setViewportSize({ width: 1440, height: 900 })
    await waitToastGone(p)
    await p.screenshot({ path: path.join(SCREENSHOT_DIR, `${baseName}-1440.png`), fullPage: false })
    await p.setViewportSize({ width: 390, height: 844 })
    await p.waitForTimeout(300)
    await p.screenshot({ path: path.join(SCREENSHOT_DIR, `${baseName}-390.png`), fullPage: false })
    const overflow = await p.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    )
    if (overflow > 2) {
      issues.push(`mobile 390px horizontal overflow on ${baseName}: +${overflow}px`)
    }
    await p.setViewportSize({ width: 1440, height: 900 })
    await p.waitForTimeout(150)
  }

  let createdBlockId = null
  let createdListId = null

  try {
    // 0. 真实后端写入一条 1.1.1.42/32 单条屏蔽与一条踢出记录，供「查 IP」命中多处展示（不污染前面路由遍历）
    await page.goto(`${BASE_URL}/access-rules?tab=ip-blocks&sub=lists`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    createdBlockId = await page.evaluate(async (uid) => {
      await fetch(`/api/users/${uid}/online-ips/kick`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: '1.1.1.42', duration_sec: 3600 }),
      })
      const r = await fetch('/api/ip-blocks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefixes: ['1.1.1.42/32'], remark: 'IPLIST1 联调屏蔽', node_ids: [], expires_at: 0 }),
      })
      if (!r.ok) return null
      const d = await r.json()
      return d.items?.[0]?.id ?? null
    }, SEED_IDS.user_id ?? 1)

    // 1. 新建名单弹窗：依次截图三种类型（国家 / ASN / 订阅链接）+ ASN 批量识别 + 真实 preview 影响用户确认
    await page.getByRole('button', { name: '新建名单' }).first().click()
    await page.getByText('国家/地区').first().waitFor({ state: 'visible', timeout: 8000 })
    await snapBoth(page, 'ipl1-modal-country')

    await page.getByRole('button', { name: 'ASN / 运营商' }).first().click()
    await page.locator('#iplist-asn-batch').waitFor({ state: 'visible', timeout: 5000 })
    await page.locator('#iplist-asn-batch').fill('AS13335, 999999')
    await page.getByRole('button', { name: '识别并添加' }).first().click()
    await page.getByText(/没有查到对应的 IP 段/).first().waitFor({ state: 'visible', timeout: 8000 })
    await snapBoth(page, 'ipl1-modal-asn')

    await page.getByRole('button', { name: '订阅链接' }).first().click()
    await page.getByRole('button', { name: 'Spamhaus DROP' }).first().waitFor({ state: 'visible', timeout: 5000 })
    await snapBoth(page, 'ipl1-modal-url')

    // 切回 ASN / 运营商，填名称并走真实 preview（1.1.1.42/43 属 AS13335，命中 ui-user-1、ui-user-2）
    await page.getByRole('button', { name: 'ASN / 运营商' }).first().click()
    await page.locator('#iplist-name').fill('Cloudflare ASN 联调')
    await page.getByRole('button', { name: '预览影响' }).first().click()
    await page.getByText('会影响这些用户，请再次确认').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText(/ui-user-1/).first().waitFor({ state: 'visible', timeout: 5000 })
    await snapBoth(page, 'ipl1-preview-confirm')

    await page.getByRole('button', { name: '已知晓影响，确认保存' }).first().click()
    await page.getByText('Cloudflare ASN 联调').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText(/AS13335/).first().waitFor({ state: 'visible', timeout: 5000 })
    await waitToastGone(page)

    // 记录新建名单 ID 供清理
    createdListId = await page.evaluate(async () => {
      const r = await fetch('/api/ip-lists')
      if (!r.ok) return null
      const d = await r.json()
      const hit = (d.items || []).find((x) => x.name === 'Cloudflare ASN 联调')
      return hit ? hit.id : null
    })

    // 2. 查 IP（真实后端）：1.1.1.42 同时命中单条屏蔽、名单、订阅封禁、踢出、已知用户并显示 AS13335 与归属地
    const lookupInput = page.getByLabel('查询 IP 屏蔽状态')
    await lookupInput.fill('1.1.1.42')
    await lookupInput.press('Enter')
    await page.getByText(/AS13335/).first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText(/Australia|澳大利亚/).first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('Cloudflare ASN 联调').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText(/ui-user-1/).first().waitFor({ state: 'visible', timeout: 5000 })
    await snapBoth(page, 'ipl1-lookup-multi')

    // 3. 遍历合并管理页六个二级标签并分别截图（1440 & 390）
    const subTabs = [
      { sub: 'node-blocks', shot: 'ipl1-tab-blocks' },
      { sub: 'lists', shot: 'ipl1-tab-lists' },
      { sub: 'sub-bans', shot: 'ipl1-tab-sub-bans' },
      { sub: 'kicked', shot: 'ipl1-tab-kicked' },
      { sub: 'candidates', shot: 'ipl1-tab-candidates' },
      { sub: 'settings', shot: 'ipl1-tab-settings' },
    ]
    for (const t of subTabs) {
      await page.goto(`${BASE_URL}/access-rules?tab=ip-blocks&sub=${t.sub}`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(page)
      await snapBoth(page, t.shot)
    }

    // 4. 在「踢出的 IP」标签真实执行取消踢出
    await page.goto(`${BASE_URL}/access-rules?tab=ip-blocks&sub=kicked`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('1.1.1.42').first().waitFor({ state: 'visible', timeout: 8000 })
    await page.getByRole('button', { name: '取消踢出' }).first().click()
    await page.getByText('当前没有被临时踢出的 IP').first().waitFor({ state: 'visible', timeout: 8000 })
    await waitToastGone(page)

    // 5. 设置页「订阅安全」只留设置项与「查看封禁列表」链接
    await page.goto(`${BASE_URL}/settings?tab=subscription`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const banLink = page.getByRole('link', { name: '查看封禁列表' }).first()
    await banLink.waitFor({ state: 'visible', timeout: 8000 })
    await banLink.click()
    await page.getByText('订阅封禁列表').first().waitFor({ state: 'visible', timeout: 8000 })

    // 6. 出站类型卡片「推荐」标签截图（/routing -> 新建出站，约 720 宽弹窗）
    await page.goto(`${BASE_URL}/routing`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '新建出站' }).first().click()
    await page.getByText('推荐').first().waitFor({ state: 'visible', timeout: 8000 })
    await snapBoth(page, 'ipl1-outbound-badge')
    await page.getByRole('button', { name: '取消' }).first().click()

    // 7. §1.1 真实浏览器端到端（单镜像 + 状态页）：使用独立上下文修改 admin_path，避免清理主 context 的会话 Cookie
    const browser = context.browser()
    const setupCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
    const setupPage = await setupCtx.newPage()
    try {
      await setupPage.goto(`${BASE_URL}/login`, { waitUntil: 'load', timeout: 25000 })
      const setRes = await setupPage.evaluate(
        async ({ user, pass }) => {
          const lr = await fetch('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: user, password: pass }),
          })
          if (!lr.ok) return { ok: false, status: lr.status, text: 'login failed' }
          const r = await fetch('/api/settings', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              admin_path: '/my-admin1',
              portal_path: '/users',
              status_page_enabled: true,
            }),
          })
          return { ok: r.ok, status: r.status, text: await r.text() }
        },
        { user: ADMIN_USER, pass: ADMIN_PASS },
      )
      if (!setRes.ok) {
        throw new Error(`enable /users + /my-admin1 failed: ${setRes.status} ${setRes.text}`)
      }
    } finally {
      await setupCtx.close()
    }

    // 7a. 独立未登录上下文访问 /users：应出现用户登录页，可登录、刷新、退出
    const portalCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
    const portalPage = await portalCtx.newPage()
    portalPage.on('pageerror', (e) => issues.push(`portal(/users) pageerror: ${e.message}`))
    try {
      await portalPage.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(portalPage)
      await portalPage.locator('input[type="password"]').first().waitFor({ state: 'visible', timeout: 10000 })
      await snapBoth(portalPage, 'ipl1-portal-users-login')

      await portalPage.locator('input[type="text"], input:not([type])').first().fill('ui-user-1')
      await portalPage.locator('input[type="password"]').first().fill('uiuserpass123')
      await portalPage.locator('button[type="submit"]').first().click()
      await portalPage.getByText(/订阅|节点|退出/).first().waitFor({ state: 'visible', timeout: 10000 })

      await portalPage.reload({ waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(portalPage)
      await portalPage.getByText(/订阅|节点|退出/).first().waitFor({ state: 'visible', timeout: 10000 })

      const logoutBtn = portalPage.getByRole('button', { name: /退出/ }).first()
      await logoutBtn.click()
      await portalPage.locator('input[type="password"]').first().waitFor({ state: 'visible', timeout: 10000 })
    } finally {
      await portalCtx.close()
    }

    // 7b. 独立上下文从 /my-admin1 登录后把 admin_path 设为 /nodes，再从 /nodes 登录、刷新、进各页面
    const adminCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
    const adminPage = await adminCtx.newPage()
    adminPage.on('pageerror', (e) => issues.push(`admin(/nodes) pageerror: ${e.message}`))
    try {
      await adminPage.goto(`${BASE_URL}/my-admin1`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(adminPage)
      await adminPage.locator('input[type="text"], input:not([type])').first().fill(ADMIN_USER)
      await adminPage.locator('input[type="password"]').first().fill(ADMIN_PASS)
      await adminPage.locator('button[type="submit"]').first().click()
      await adminPage.getByRole('link', { name: '服务器' }).first().waitFor({ state: 'visible', timeout: 10000 })

      const toNodes = await adminPage.evaluate(async () => {
        const r = await fetch('/my-admin1/api/settings', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ admin_path: '/nodes' }),
        })
        return { ok: r.ok, status: r.status }
      })
      if (!toNodes.ok) {
        throw new Error(`switch admin_path to /nodes failed: ${toNodes.status}`)
      }

      await adminPage.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(adminPage)
      await adminPage.locator('input[type="text"], input:not([type])').first().fill(ADMIN_USER)
      await adminPage.locator('input[type="password"]').first().fill(ADMIN_PASS)
      await adminPage.locator('button[type="submit"]').first().click()
      await adminPage.getByRole('link', { name: '服务器' }).first().waitFor({ state: 'visible', timeout: 10000 })

      await adminPage.reload({ waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(adminPage)
      await adminPage.getByRole('link', { name: '用户' }).first().click()
      await adminPage.getByText('ui-user-1').first().waitFor({ state: 'visible', timeout: 10000 })

      // 恢复默认路径与状态页关闭
      await adminPage.evaluate(async () => {
        await fetch('/nodes/api/settings', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            status_page_enabled: false,
            admin_path: '/',
            portal_path: '/',
          }),
        })
      })
    } finally {
      await adminCtx.close()
    }
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    // 清理测试数据
    try {
      await page.evaluate(
        async ({ blockId, listId }) => {
          if (listId) {
            await fetch(`/api/ip-lists/${listId}`, {
              method: 'DELETE',
              headers: { 'Content-Type': 'application/json' },
            })
          }
          if (blockId) {
            await fetch(`/api/ip-blocks/${blockId}`, {
              method: 'DELETE',
              headers: { 'Content-Type': 'application/json' },
            })
          }
          await fetch('/api/sub-security/bans?ip=1.1.1.42', {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
          }).catch(() => {})
        },
        { blockId: createdBlockId, listId: createdListId },
      )
    } catch {
      // ignore cleanup error
    }
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionPG1PortGuard(context) {
  const name = 'interaction:pg1-port-guard'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const nid = SEED_IDS.node_id ?? 1

  const waitNoToast = async () => {
    await page
      .locator('[data-sonner-toast]')
      .first()
      .waitFor({ state: 'hidden', timeout: 8000 })
      .catch(() => {})
    await page.waitForTimeout(250)
  }

  const snapPair = async (prefix, scrollTarget) => {
    await waitNoToast()
    if (scrollTarget) {
      await scrollTarget.scrollIntoViewIfNeeded().catch(() => {})
      await page.waitForTimeout(200)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, `${prefix}-1440.png`), fullPage: false })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    if (scrollTarget) {
      await scrollTarget.scrollIntoViewIfNeeded().catch(() => {})
      await page.waitForTimeout(200)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, `${prefix}-390.png`), fullPage: false })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)
  }

  try {
    // 1. 真实后端进入节点设置页，验证端口防护卡片与急救命令
    await page.goto(`${BASE_URL}/nodes/${nid}?tab=settings`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const card = page.locator('#node-port-guard')
    await card.waitFor({ state: 'visible', timeout: 8000 })
    await card.getByText('zproxy-agent -portguard-off').first().waitFor({ state: 'visible', timeout: 5000 })

    // 2. 真实后端扫描（NET_ADMIN 容器含真实 dropbear:22、ZProxy 入站、other:8080/9090）
    const scanRespP = page.waitForResponse(
      (r) => r.url().includes(`/api/nodes/${nid}/port-guard/scan`) && r.request().method() === 'POST',
      { timeout: 15000 },
    )
    await card.getByRole('button', { name: '开启端口防护' }).click()
    const scanResp = await scanRespP
    if (scanResp.status() !== 200) {
      issues.push(`real scan failed: HTTP ${scanResp.status()}`)
    } else {
      const scanBody = await scanResp.json()
      const kinds = new Set((scanBody.listeners ?? []).map((l) => l.kind))
      if (!scanBody.available || !(scanBody.ssh_ports ?? []).includes(22)) {
        issues.push(`real scan missing available/ssh_ports=22: ${JSON.stringify(scanBody)}`)
      }
      if (!kinds.has('ssh') || !kinds.has('other')) {
        issues.push(`real scan missing expected listener kinds (ssh/other): ${JSON.stringify([...kinds])}`)
      }
    }

    const dlg = page.getByRole('dialog')
    await dlg.getByText('TCP 22 · SSH').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText(/TCP 9090/).first().waitFor({ state: 'visible', timeout: 5000 })
    await snapPair('pg1-scan')

    // 校验非必填手填 SSH 端口格式错误会拦住
    const sshInput = dlg.locator('#pg-manual-ssh')
    await sshInput.fill('abc')
    await dlg.getByText(/格式无效/).first().waitFor({ state: 'visible', timeout: 5000 })
    if (!(await dlg.getByRole('button', { name: '下一步：确认关闭项' }).isDisabled())) {
      issues.push('next button should be disabled when optional SSH port input is invalid')
    }
    await sshInput.fill('')

    // 取消勾选 9090，手动添加自定义端口 8443
    await dlg.locator('label', { hasText: 'TCP 9090' }).click()
    await dlg.getByRole('button', { name: '添加端口' }).click()
    await dlg.getByLabel('起始端口').first().fill('8443')

    // 3. 确认页：校验将被关闭端口 + 云安全组提示，截 1440 & 390
    await dlg.getByRole('button', { name: '下一步：确认关闭项' }).click()
    await dlg.getByText('以下当前监听端口将被关闭').first().waitFor({ state: 'visible', timeout: 5000 })
    await dlg.getByText(/TCP 9090/).first().waitFor({ state: 'visible', timeout: 5000 })
    await dlg.getByText(/云服务商安全组/).first().waitFor({ state: 'visible', timeout: 5000 })
    await snapPair('pg1-wizard')

    // 4. 真实 PUT 下发进入 pending：核对 revision / deadline_in / effective，以及重复 PUT 返回 409
    const putRespP = page.waitForResponse(
      (r) => r.url().endsWith(`/api/nodes/${nid}/port-guard`) && r.request().method() === 'PUT',
      { timeout: 15000 },
    )
    await dlg.getByRole('button', { name: '下发并进入 120 秒确认' }).click()
    const putResp = await putRespP
    const putBody = await putResp.json()
    if (
      putResp.status() !== 200 ||
      !(putBody.revision >= 1) ||
      putBody.status?.state !== 'pending' ||
      !(putBody.status?.deadline_in > 0) ||
      putBody.status?.effective !== true
    ) {
      issues.push(`unexpected real PUT pending response: HTTP ${putResp.status()} ${JSON.stringify(putBody)}`)
    }

    // 验证 pending 期间重复 PUT 返回真实 409 pending
    const conflictCheck = await page.evaluate(async (nodeId) => {
      const r = await fetch(`/api/nodes/${nodeId}/port-guard`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({ enabled: true, ports: [], ssh_ports: [] }),
      })
      return { status: r.status, body: await r.text() }
    }, nid)
    if (conflictCheck.status !== 409 || !conflictCheck.body.includes('pending')) {
      issues.push(`expected 409 pending on duplicate PUT, got ${JSON.stringify(conflictCheck)}`)
    }

    await dlg.getByText('请新开一个 SSH 窗口测试能否登录').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByRole('button', { name: '能登录，确认保留' }).waitFor({ state: 'visible', timeout: 5000 })
    await dlg.getByRole('button', { name: '立即恢复' }).waitFor({ state: 'visible', timeout: 5000 })
    await snapPair('pg1-countdown')

    // 5. 关闭弹窗后，详情页顶部显示真实倒计时条，截 1440 & 390，再点确认保留
    await dlg.getByRole('button', { name: '关闭' }).first().click()
    const banner = page.locator('[data-testid="port-guard-pending-banner"]')
    await banner.waitFor({ state: 'visible', timeout: 8000 })
    await snapPair('pg1-pending-banner', banner)

    const confRespP = page.waitForResponse(
      (r) => r.url().includes(`/api/nodes/${nid}/port-guard/confirm`) && r.request().method() === 'POST',
      { timeout: 15000 },
    )
    await banner.getByRole('button', { name: '能登录，确认保留' }).click()
    const confResp = await confRespP
    const confBody = await confResp.json()
    if (
      confResp.status() !== 200 ||
      confBody.status?.state !== 'active' ||
      confBody.status?.effective !== true ||
      confBody.status?.deadline_in !== 0 ||
      confBody.status?.active_revision !== putBody.revision
    ) {
      issues.push(`unexpected real confirm response: HTTP ${confResp.status()} ${JSON.stringify(confBody)}`)
    }

    // 6. 真实防护中卡片（含真实放行端口与拦截记录），截 1440 & 390 并检查 390 无横向溢出
    await card.getByText('防护中').first().waitFor({ state: 'visible', timeout: 8000 })
    await card.getByText('203.0.113.88').first().waitFor({ state: 'visible', timeout: 5000 })
    await snapPair('pg1-card', card)

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    )
    if (overflow > 2) {
      issues.push(`mobile 390px horizontal overflow on PortGuard card: +${overflow}px`)
    }
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)

    // 7. 真实编辑状态：点击「编辑端口」，验证 9090 标「当前已关闭」，校验手动添加行各控件 boundingBox 互不重叠（1440 & 390）
    await card.getByRole('button', { name: '编辑端口' }).click()
    await dlg.getByText('当前已关闭').first().waitFor({ state: 'visible', timeout: 8000 })
    const customRow = dlg.locator('[data-testid="pg-custom-row"]').first()
    await customRow.waitFor({ state: 'visible', timeout: 5000 })

    const checkCustomRowNoOverlap = async (vpLabel) => {
      await customRow.scrollIntoViewIfNeeded()
      await page.waitForTimeout(200)
      const selectors = [
        ['proto', customRow.locator('button[aria-label="协议"]')],
        ['port', customRow.locator('input[aria-label="起始端口"]')],
        ['end', customRow.locator('input[aria-label="范围终点"]')],
        ['cidrs', customRow.locator('input[aria-label="来源 CIDR"]')],
        ['del', customRow.locator('button[aria-label="删除自定义端口"]')],
      ]
      const boxes = []
      for (const [label, loc] of selectors) {
        const b = await loc.boundingBox()
        if (!b || b.width <= 0 || b.height <= 0) {
          issues.push(`${vpLabel} pg-custom-row control ${label} missing boundingBox`)
          continue
        }
        boxes.push({ label, ...b })
      }
      for (let i = 0; i < boxes.length; i += 1) {
        for (let j = i + 1; j < boxes.length; j += 1) {
          const a = boxes[i]
          const b = boxes[j]
          const overlapX = Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x)
          const overlapY = Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y)
          if (overlapX > 1 && overlapY > 1) {
            issues.push(
              `${vpLabel} pg-custom-row controls ${a.label} and ${b.label} overlap (${overlapX.toFixed(1)}x${overlapY.toFixed(1)}px)`,
            )
          }
        }
      }
    }

    await waitNoToast()
    await checkCustomRowNoOverlap('1440')
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'pg1-edit-scan-1440.png'), fullPage: false })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    await checkCustomRowNoOverlap('390')
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'pg1-edit-scan-390.png'), fullPage: false })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)

    await dlg.getByRole('button', { name: '下一步：确认关闭项' }).click()
    await dlg.getByText('没有端口会被关闭').first().waitFor({ state: 'visible', timeout: 5000 })
    await dlg.getByRole('button', { name: '上一步' }).click()
    await dlg.getByRole('button', { name: '取消' }).click()

    // 8. 真实节点列表徽标（/nodes 桌面表格 + 390 手机卡片均显示「端口防护中」），截 1440 & 390
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('table').getByText('端口防护中').first().waitFor({ state: 'visible', timeout: 8000 })
    await waitNoToast()
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'pg1-nodes-badge-1440.png'), fullPage: false })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    await page.getByText('端口防护中').locator('visible=true').first().waitFor({ state: 'visible', timeout: 8000 })
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'pg1-nodes-badge-390.png'), fullPage: false })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)

    // 9. 回到节点设置页，保留最小 mock 覆盖难构造状态（reverted 仍防护 + ssh_unknown）
    await page.goto(`${BASE_URL}/nodes/${nid}?tab=settings`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await card.waitFor({ state: 'visible', timeout: 8000 })

    // 9a. reverted 但 effective=true（仍在防护中，mock 单次 GET）
    const revertedHandler = async (route) => {
      const resp = await route.fetch()
      const data = await resp.json()
      data.status.state = 'reverted'
      data.status.effective = true
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(data) })
    }
    await page.route(`**/api/nodes/${nid}/port-guard`, revertedHandler)
    await card.getByRole('button', { name: '刷新' }).click()
    await card.getByText(/已恢复到上一份规则，仍在防护中/).first().waitFor({ state: 'visible', timeout: 8000 })
    await card.getByRole('button', { name: '编辑端口' }).waitFor({ state: 'visible', timeout: 5000 })
    await card.getByRole('button', { name: '关闭' }).waitFor({ state: 'visible', timeout: 5000 })
    await snapPair('pg1-reverted-effective', card)
    await page.unroute(`**/api/nodes/${nid}/port-guard`, revertedHandler)

    // 10. 真实关闭端口防护清理状态（使后续测试环境干净），并验证 ssh_unknown 弹窗（mock scan）
    await page.evaluate(async (nodeId) => {
      await fetch(`/api/nodes/${nodeId}/port-guard`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({ enabled: false, ports: [], ssh_ports: [] }),
      })
    }, nid)
    await card.getByRole('button', { name: '刷新' }).click()
    await card.getByRole('button', { name: '开启端口防护' }).waitFor({ state: 'visible', timeout: 8000 })

    const sshUnknownHandler = async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          available: true,
          reason: 'ssh_unknown',
          ssh_ports: [],
          listeners: [
            { proto: 'tcp', port: 443, process: 'zproxy-agent', kind: 'zproxy', uncontrolled: false },
            { proto: 'tcp', port: 8080, process: 'python3', kind: 'other', uncontrolled: false },
          ],
        }),
      })
    }
    await page.route(`**/api/nodes/${nid}/port-guard/scan`, sshUnknownHandler)
    await card.getByRole('button', { name: '开启端口防护' }).click()
    await dlg.getByText(/ssh_unknown/).first().waitFor({ state: 'visible', timeout: 8000 })
    await snapPair('pg1-ssh-unknown')
    await dlg.getByRole('button', { name: '取消' }).click()
    await page.unroute(`**/api/nodes/${nid}/port-guard/scan`, sshUnknownHandler)
  } catch (e) {
    issues.push(`exception: ${e.message}`)
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionUIPolish1(context) {
  const name = 'interaction:uipolish1-dirty-dialog-and-tabs'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    // 1. 脏表单弹窗二次确认：确认框内再按 Esc = 继续编辑（不丢数据）；点「取消」也触发确认；点「放弃修改」才关闭
    await page.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '新建用户' }).first().click()
    const nameInput = page.locator('#uf-name')
    await nameInput.waitFor({ state: 'visible', timeout: 8000 })
    await nameInput.fill('dirty-test-user')
    // 1a. 第一次 Esc 弹出确认框，第二次 Esc 等同于「继续编辑」，绝不丢数据
    await page.keyboard.press('Escape')
    await page.getByText('放弃未保存的修改？').waitFor({ state: 'visible', timeout: 5000 })
    await page.keyboard.press('Escape')
    await page.waitForTimeout(150)
    if ((await page.getByText('放弃未保存的修改？').count()) !== 0) {
      issues.push('expected second Escape to dismiss discard confirm (continue editing)')
    }
    if ((await nameInput.inputValue()) !== 'dirty-test-user') {
      issues.push('expected input value preserved after second Escape')
    }
    // 1b. 点击 footer「取消」按钮同样触发二次确认，不绕过
    await page.getByRole('button', { name: '取消', exact: true }).click()
    await page.getByText('放弃未保存的修改？').waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '放弃修改' }).click()
    await page.waitForTimeout(200)
    if ((await page.locator('[role="dialog"]').count()) !== 0) {
      issues.push('expected dialog closed after clicking 放弃修改')
    }

    // 2. 设置页：卡 A 未保存时保存卡 B 不冲掉卡 A + 切标签拦截 + 旧锚点跳转
    await page.goto(`${BASE_URL}/settings#settings-alerts`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('#settings-alerts').waitFor({ state: 'visible', timeout: 8000 })
    if (!page.url().includes('tab=alerts')) {
      issues.push(`expected #settings-alerts to redirect to ?tab=alerts, got ${page.url()}`)
    }
    await page.getByRole('tab', { name: '基础与访问' }).click()
    await page.locator('#s-panel-url').waitFor({ state: 'visible', timeout: 8000 })
    const origPanelUrl = await page.locator('#s-panel-url').inputValue()
    await page.locator('#s-panel-url').fill('https://dirty-card-a.example.com')
    await page.getByText('有未保存修改').first().waitFor({ state: 'visible', timeout: 5000 })

    // 2a. 保存同页卡 B（首页伪装副标题），验证卡 A 未保存内容不被 settingsQ.data 重拉冲掉
    const spSubtitle = page.locator('#sp-subtitle')
    if ((await spSubtitle.count()) > 0) {
      const origSub = await spSubtitle.inputValue()
      await spSubtitle.fill('smoke-subtitle-check')
      await page.locator('#settings-status-page').getByRole('button', { name: '保存', exact: true }).click()
      await page.waitForTimeout(600)
      const afterCardB = await page.locator('#s-panel-url').inputValue()
      if (afterCardB !== 'https://dirty-card-a.example.com') {
        issues.push(`expected card A draft preserved after saving card B, got "${afterCardB}"`)
      }
      // 恢复副标题
      await spSubtitle.fill(origSub)
      await page.locator('#settings-status-page').getByRole('button', { name: '保存', exact: true }).click()
      await page.waitForTimeout(400)
    }

    // 2b. 卡 A 仍有未保存修改时切换设置页标签，应弹出站内确认弹窗
    await page.getByRole('tab', { name: '订阅' }).click()
    await page.getByText('放弃未保存的修改？').waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '继续编辑' }).click()
    await page.waitForTimeout(150)
    if ((await page.locator('#s-panel-url').inputValue()) !== 'https://dirty-card-a.example.com') {
      issues.push('expected tab switch cancel to keep card A draft')
    }
    await page.getByRole('tab', { name: '订阅' }).click()
    await page.getByText('放弃未保存的修改？').waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '放弃并离开' }).click()
    await page.waitForTimeout(250)
    if (!page.url().includes('tab=subscription')) {
      issues.push(`expected tab=subscription after confirming leave, got ${page.url()}`)
    }
    // 确认未保存的 panel_url 未写入服务端
    await page.getByRole('tab', { name: '基础与访问' }).click()
    await page.locator('#s-panel-url').waitFor({ state: 'visible', timeout: 8000 })
    if ((await page.locator('#s-panel-url').inputValue()) !== origPanelUrl) {
      issues.push('expected panel_url unchanged after discarding')
    }

    // 3. 列表筛选写入 URL，进入详情后返回恢复筛选状态
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: /^在线 \(/ }).first().click()
    await page.waitForTimeout(150)
    if (!page.url().includes('status=online')) {
      issues.push(`expected /nodes URL to include status=online, got ${page.url()}`)
    }
    const nid = SEED_IDS.node_id ?? 1
    await page.goto(`${BASE_URL}/nodes/${nid}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('系统信息').first().waitFor({ state: 'visible', timeout: 8000 })
    await page.goBack({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    if (!page.url().includes('status=online')) {
      issues.push(`expected /nodes URL to restore status=online after goBack, got ${page.url()}`)
    }

    // 4. 用户详情 4 个标签页切换与「复制订阅」快捷按钮（无「← 用户」多余链接，概览含套餐卡）
    const uid = SEED_IDS.user_id ?? SEED_IDS.userId ?? 1
    await page.goto(`${BASE_URL}/users/${uid}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '复制订阅' }).first().waitFor({ state: 'visible', timeout: 8000 })
    for (const [tabLabel, tabKey] of [
      ['订阅与凭据', 'credentials'],
      ['限制与规则', 'limits'],
      ['访问记录', 'access'],
      ['概览', 'overview'],
    ]) {
      await page.getByRole('tab', { name: tabLabel }).click()
      await page.waitForTimeout(150)
      if (tabKey !== 'overview' && !page.url().includes(`tab=${tabKey}`)) {
        issues.push(`expected user detail URL to contain tab=${tabKey}, got ${page.url()}`)
      }
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionPortalUI1(browser, authCtx) {
  const name = 'interaction:portalui1-redesign'
  const issues = []
  const adminPage = await authCtx.newPage()
  const portalCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const page = await portalCtx.newPage()
  page.on('pageerror', (e) => issues.push(`portal pageerror: ${e.message}`))
  const snapBoth = async (p, baseName, fullPage = false) => {
    await p.setViewportSize({ width: 1440, height: 900 })
    await p.waitForTimeout(300)
    await p.screenshot({ path: path.join(SCREENSHOT_DIR, `${baseName}-1440.png`), fullPage })
    await p.setViewportSize({ width: 390, height: 844 })
    await p.waitForTimeout(300)
    await p.screenshot({ path: path.join(SCREENSHOT_DIR, `${baseName}-390.png`), fullPage })
    const overflow = await p.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    )
    if (overflow > 2) {
      issues.push(`mobile 390px horizontal overflow on ${baseName}: +${overflow}px`)
    }
  }
  try {
    // Ensure ui-user-1 has portal password enabled via admin API
    const uid = SEED_IDS.user_id ?? SEED_IDS.userId ?? 1
    await adminPage.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await adminPage.evaluate(async (userId) => {
      await fetch(`/api/users/${userId}/portal`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ login_enabled: true, password: 'uiuserpass123' }),
      })
    }, uid)

    // 0. M4.1: /api/portal/me non-401 error shows 加载失败 + 重试, NOT login page
    const meErrHandler = async (route) => {
      await route.fulfill({
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ error: { code: 'internal_error', message: '服务暂时不可用' } }),
      })
    }
    await page.route('**/api/portal/me', meErrHandler)
    await page.goto(`${BASE_URL}/portal`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('加载失败').first().waitFor({ state: 'visible', timeout: 10000 })
    const retryBtn = page.getByRole('button', { name: '重试' }).first()
    await retryBtn.waitFor({ state: 'visible', timeout: 5000 })
    if (await page.locator('#portal-username').isVisible().catch(() => false)) {
      issues.push('M4.1: /api/portal/me 返回 500 时不应误显示登录页')
    }
    await snapBoth(page, 'm4-portal-error')
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.unroute('**/api/portal/me', meErrHandler)
    await retryBtn.click()
    await page.locator('#portal-username').waitFor({ state: 'visible', timeout: 10000 })

    // 1. Login page: no ZProxy, login failure shows error
    const loginText = await page.locator('body').innerText()
    if (/zproxy/i.test(loginText)) {
      issues.push('登录页不应出现 ZProxy 字样')
    }
    await page.locator('#portal-username').fill('ui-user-1')
    await page.locator('#portal-password').fill('wrong-password-123')
    await page.locator('button[type="submit"]').click()
    await page.getByText(/账号或密码不正确|登录失败|错误/).first().waitFor({ state: 'visible', timeout: 8000 })

    // 2. Two-factor login UI flow (mock totp_required once)
    const loginRouteHandler = async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ totp_required: true, pending_token: 'smoke-totp-token' }),
      })
    }
    await page.route('**/api/portal/auth/login', loginRouteHandler)
    await page.locator('#portal-password').fill('uiuserpass123')
    await page.locator('button[type="submit"]').click()
    await page.locator('#portal-totp-code').waitFor({ state: 'visible', timeout: 8000 })
    await page.getByRole('button', { name: '使用一次性恢复码' }).click()
    await page.getByText('恢复码').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByRole('button', { name: '返回重新登录' }).click()
    await page.unroute('**/api/portal/auth/login', loginRouteHandler)

    // 3. Real login
    await page.locator('#portal-username').fill('ui-user-1')
    await page.locator('#portal-password').fill('uiuserpass123')
    await page.locator('button[type="submit"]').click()
    await page.getByRole('heading', { name: '概览', exact: true }).waitFor({ state: 'visible', timeout: 10000 })

    // 4. Navigate all 4 pages + verify URL persistence across reload
    for (const [label, tabKey, heading] of [
      ['订阅', 'subscription', '订阅'],
      ['用量与设备', 'usage', '用量与设备'],
      ['账号安全', 'security', '账号安全'],
    ]) {
      await page.locator('aside').getByRole('button', { name: label, exact: true }).click()
      await page.getByRole('heading', { name: heading, exact: true }).waitFor({ state: 'visible', timeout: 8000 })
      if (!page.url().includes(`tab=${tabKey}`)) {
        issues.push(`切换到「${label}」后 URL 应包含 tab=${tabKey}，实际为 ${page.url()}`)
      }
      await page.reload({ waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(page)
      await page.getByRole('heading', { name: heading, exact: true }).waitFor({ state: 'visible', timeout: 8000 })
    }

    // 5. Reset subscription link on 订阅 page
    await page.locator('aside').getByRole('button', { name: '订阅', exact: true }).click()
    await page.getByRole('heading', { name: '订阅', exact: true }).waitFor({ state: 'visible', timeout: 8000 })
    const oldSubUrl = await page.locator('code').first().innerText()
    await page.getByRole('button', { name: '更换订阅链接' }).click()
    await page.locator('#p-reset-sub-pwd').waitFor({ state: 'visible', timeout: 8000 })
    await page.locator('#p-reset-sub-pwd').fill('uiuserpass123')
    await page.getByRole('button', { name: '确认更换' }).click()
    await page.locator('#p-reset-sub-pwd').waitFor({ state: 'hidden', timeout: 8000 })
    await page.waitForTimeout(400)
    const newSubUrl = await page.locator('code').first().innerText()
    if (!newSubUrl || newSubUrl === oldSubUrl) {
      issues.push('更换订阅链接后页面上的订阅地址未更新')
    }

    // 6. 390px mobile zero horizontal overflow across all 4 tabs
    await page.setViewportSize({ width: 390, height: 844 })
    for (const tabKey of ['overview', 'subscription', 'usage', 'security']) {
      await page.goto(`${BASE_URL}/portal${tabKey === 'overview' ? '' : `?tab=${tabKey}`}`, {
        waitUntil: 'load',
        timeout: 25000,
      })
      await waitForPageReady(page)
      const ov = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
      if (ov > 1) {
        issues.push(`门户 390px (${tabKey}) 存在横向溢出: ${ov}px`)
      }
    }

    // 6.5 M4.2/M4.3/M4.4: 多套餐含过期 + period_kind=days 中文 + 30天补齐截图
    const nowSec = Math.floor(Date.now() / 1000)
    const GiB = 1024 * 1024 * 1024
    const daily30d = Array.from({ length: 30 }, (_, idx) => {
      const ts = nowSec - (29 - idx) * 86400
      const activeDay = idx >= 23
      return {
        ts,
        up: activeDay ? Math.round(0.4 * GiB) : 0,
        down: activeDay ? Math.round(2.1 * GiB) : 0,
      }
    })
    const multiPlanHandler = async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          user: { id: uid, name: 'ui-user-1', enabled: true, totp_enabled: false, last_active_at: nowSec },
          plans: [
            {
              id: 101,
              plan_name: '高速年付 100G',
              status: 'active',
              quota_bytes: 100 * GiB,
              used_bytes: 25 * GiB,
              remaining_bytes: 75 * GiB,
              expires_at: nowSec + 180 * 86400,
              period_kind: 'days',
              period_start: nowSec - 10 * 86400,
              next_reset_at: nowSec + 20 * 86400,
              rate_mbps: 500,
            },
            {
              id: 102,
              plan_name: '历史不限量体验包',
              status: 'expired',
              quota_bytes: 0,
              used_bytes: 300 * GiB,
              remaining_bytes: -1,
              expires_at: nowSec - 12 * 86400,
              period_kind: 'none',
              period_start: nowSec - 42 * 86400,
              next_reset_at: 0,
              rate_mbps: 0,
            },
          ],
          total_quota: 100 * GiB,
          total_used: 25 * GiB,
          unlimited: false,
          total_up: 45 * GiB,
          total_down: 280 * GiB,
          daily_30d: daily30d,
        }),
      })
    }
    await page.route('**/api/portal/overview', multiPlanHandler)
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(`${BASE_URL}/portal`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('高速年付 100G').first().waitFor({ state: 'visible', timeout: 8000 })
    const multiText = await page.locator('body').innerText()
    if (!multiText.includes('按固定天数重置')) {
      issues.push('M4.4: period_kind=days 应显示「按固定天数重置」')
    }
    if (!multiText.includes('已到期') || !multiText.includes('生效中')) {
      issues.push('M4.2: 多套餐含过期页面应同时显示「生效中」和「已到期」套餐')
    }
    await snapBoth(page, 'm4-portal-multi-expired', true)
    await page.unroute('**/api/portal/overview', multiPlanHandler)

    // 7. M4.5: Logout failure keeps user on page + shows toast, then real logout succeeds
    await page.setViewportSize({ width: 1440, height: 900 })
    const logoutErrHandler = async (route) => {
      await route.fulfill({
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ error: { code: 'internal_error', message: 'simulated logout failure' } }),
      })
    }
    await page.route('**/api/portal/auth/logout', logoutErrHandler)
    await page.getByRole('button', { name: /退出/ }).first().click()
    await page.getByText(/退出登录失败/).first().waitFor({ state: 'visible', timeout: 8000 })
    if (await page.locator('#portal-password').isVisible().catch(() => false)) {
      issues.push('M4.5: 退出接口失败时不应清空登录态跳回登录页')
    }
    await page.unroute('**/api/portal/auth/logout', logoutErrHandler)
    // 移开鼠标并等待右上角错误 toast 消失，避免遮挡「退出」按钮
    await page.mouse.move(10, 10)
    await page.locator('[data-sonner-toast]').first().waitFor({ state: 'hidden', timeout: 8000 }).catch(() => {})
    await page.getByRole('button', { name: /退出/ }).first().click({ force: true })
    await page.locator('#portal-password').waitFor({ state: 'visible', timeout: 10000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await portalCtx.close()
    await adminPage.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionUB1UserBatch(context) {
  const name = 'interaction:ub1-user-batch'
  const issues = []
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  let createdPlanId = 0
  const createdUserIds = []

  try {
    // 1. 通过真实 API 准备 2 个临时用户与 1 个临时套餐（只给第 1 个用户开通套餐，验证预览中的「将执行」+「跳过」）
    await page.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const prep = await page.evaluate(async () => {
      const post = async (url, body) => {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          body: JSON.stringify(body),
        })
        if (!res.ok) throw new Error(`POST ${url} -> ${res.status}: ${await res.text()}`)
        return res.json()
      }
      const plan = await post('/api/plans', {
        name: 'ub1-smoke-plan',
        quota_bytes: 10 * 1024 * 1024 * 1024,
        period_kind: 'monthly',
        reset_day: 0,
        count_mode: 'both',
        multiplier: 1.0,
        duration_days: 30,
        sub_node_ids: [],
      })
      const u1 = await post('/api/users', { name: 'ub1-smoke-a', note: 'batch smoke A' })
      const u2 = await post('/api/users', { name: 'ub1-smoke-b', note: 'batch smoke B' })
      await post(`/api/users/${u1.id}/plans`, { plan_id: plan.id, priority: 1 })
      return { planId: plan.id, u1Id: u1.id, u2Id: u2.id }
    })
    createdPlanId = prep.planId
    createdUserIds.push(prep.u1Id, prep.u2Id)

    // 刷新列表并选中两个临时用户（1440px）
    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('tbody').getByLabel('选择用户 ub1-smoke-a').click()
    await page.locator('tbody').getByLabel('选择用户 ub1-smoke-b').click()
    await page.getByText('已选 2 人').waitFor({ state: 'visible', timeout: 8000 })
    await page.waitForTimeout(300)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ub1-selected-1440.png') })

    // 2. 批量续期：预览影响（应显示「将执行」而非「成功」+「跳过」）-> 验证 504 + 409 batch_in_progress 锁定同一 ID -> 确认续期 -> 查看结果汇总
    await page.getByRole('button', { name: '续期', exact: true }).click()
    const dlg = page.locator('[role="dialog"]').last()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.locator('#ub-days').fill('15')
    await dlg.getByRole('button', { name: '预览影响' }).click()
    await dlg.getByText('预览影响汇总（尚未写入）').waitFor({ state: 'visible', timeout: 10000 })
    await dlg.locator('tbody').getByText('将执行', { exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    if ((await dlg.locator('tbody').getByText('成功', { exact: true }).count()) > 0) {
      issues.push('预览表格状态徽章不应显示「成功」，应显示「将执行」')
    }
    await dlg.locator('tbody').getByText('跳过', { exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ub1-renew-preview-1440.png') })

    // 模拟 504 网关超时（真实后端已执行但响应丢失）-> 409 batch_in_progress -> lookup_only=true 命中真实后端缓存，
    // 校验始终复用同一 request_id、查结果携带 lookup_only=true 且锁定参数/隐藏确认按钮（R2-19 路径 A：查结果）
    const seenReqIds = []
    const seenLookupFlags = []
    let interceptStep = 0
    const batchRouteHandler = async (route) => {
      const req = route.request()
      if (req.method() !== 'POST') return route.continue()
      let body = {}
      try {
        body = JSON.parse(req.postData() || '{}')
      } catch {}
      if (body.dry_run) return route.continue()
      seenReqIds.push(body.request_id)
      seenLookupFlags.push(Boolean(body.lookup_only))
      interceptStep++
      if (interceptStep === 1) {
        // 先让真实后端完成执行并持久化幂等记录，再向浏览器返回 504 模拟网关超时丢响应
        const realResp = await route.fetch()
        if (!realResp.ok()) {
          issues.push(`首次真实批量执行失败: HTTP ${realResp.status()}`)
        }
        return route.fulfill({
          status: 504,
          contentType: 'application/json',
          body: JSON.stringify({ error: { code: 'gateway_timeout', message: 'Gateway Timeout' } }),
        })
      }
      if (interceptStep === 2) {
        return route.fulfill({
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({ error: { code: 'batch_in_progress', message: '仍在执行中' } }),
        })
      }
      return route.continue()
    }
    await page.route('**/api/users/batch', batchRouteHandler)

    await dlg.getByRole('button', { name: /确认续期/ }).click()
    await dlg.getByRole('button', { name: '查询执行结果' }).waitFor({ state: 'visible', timeout: 8000 })
    if ((await dlg.getByRole('button', { name: /确认续期/ }).count()) > 0) {
      issues.push('结果未知期间应隐藏「确认续期」主按钮，防止换新 ID 重复执行')
    }
    if (!(await dlg.locator('#ub-days').isDisabled())) {
      issues.push('结果未知期间参数输入框应禁用')
    }

    // 第一次只读查结果收到 409 batch_in_progress -> 保留 ID，仍提示仍在服务端执行中并允许继续「查询执行结果」
    await dlg.getByRole('button', { name: '查询执行结果' }).click()
    await dlg.getByText(/仍在服务端执行中/).waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByRole('button', { name: '查询执行结果' }).waitFor({ state: 'visible', timeout: 5000 })

    // 第二次只读查结果放行至真实后端，命中持久化的幂等缓存返回 200（不重复执行）
    await dlg.getByRole('button', { name: '查询执行结果' }).click()
    await dlg.getByText('执行结果汇总').waitFor({ state: 'visible', timeout: 10000 })
    await page.unroute('**/api/users/batch', batchRouteHandler)

    if (seenReqIds.length !== 3 || new Set(seenReqIds).size !== 1 || !seenReqIds[0]) {
      issues.push(`查结果期间 request_id 未保持一致: ${JSON.stringify(seenReqIds)}`)
    }
    if (seenLookupFlags[0] !== false || seenLookupFlags[1] !== true || seenLookupFlags[2] !== true) {
      issues.push(`查结果期间 lookup_only 标志异常: ${JSON.stringify(seenLookupFlags)}`)
    }
    await dlg.locator('tbody').getByText('成功', { exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ub1-renew-result-1440.png') })
    await dlg.getByRole('button', { name: '完成' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 5000 })

    // 2b. R2-19 路径 B：幂等凭据过期/服务端未找到记录时，只读查结果收到真实后端 410 batch_request_expired，
    // 禁止自动重跑，提示人工核账并仅提供「关闭并人工核账」按钮
    await page.getByRole('button', { name: '续期', exact: true }).click()
    const dlgExp = page.locator('[role="dialog"]').last()
    await dlgExp.waitFor({ state: 'visible', timeout: 8000 })
    await dlgExp.locator('#ub-days').fill('7')
    await dlgExp.getByRole('button', { name: '预览影响' }).click()
    await dlgExp.getByText('预览影响汇总（尚未写入）').waitFor({ state: 'visible', timeout: 10000 })

    let expStep = 0
    const expRouteHandler = async (route) => {
      const req = route.request()
      if (req.method() !== 'POST') return route.continue()
      let body = {}
      try {
        body = JSON.parse(req.postData() || '{}')
      } catch {}
      if (body.dry_run) return route.continue()
      expStep++
      if (expStep === 1) {
        // 不转发到后端直接 504，使后续 lookup_only=true 在真实后端命中 410 batch_request_expired
        return route.fulfill({
          status: 504,
          contentType: 'application/json',
          body: JSON.stringify({ error: { code: 'gateway_timeout', message: 'Gateway Timeout' } }),
        })
      }
      return route.continue()
    }
    await page.route('**/api/users/batch', expRouteHandler)
    await dlgExp.getByRole('button', { name: /确认续期/ }).click()
    await dlgExp.getByRole('button', { name: '查询执行结果' }).waitFor({ state: 'visible', timeout: 8000 })
    await dlgExp.getByRole('button', { name: '查询执行结果' }).click()
    await dlgExp.getByText(/人工核账/).first().waitFor({ state: 'visible', timeout: 8000 })
    await dlgExp.getByRole('button', { name: '关闭并人工核账' }).waitFor({ state: 'visible', timeout: 5000 })
    if ((await dlgExp.getByRole('button', { name: '查询执行结果' }).count()) > 0) {
      issues.push('幂等凭据过期后应隐藏「查询执行结果」按钮，防止误重试')
    }
    await page.unroute('**/api/users/batch', expRouteHandler)
    await dlgExp.getByRole('button', { name: '关闭并人工核账' }).click()
    await dlgExp.waitFor({ state: 'hidden', timeout: 5000 })

    // 3. 390px 移动端多选模式与预览弹窗（确认无横向溢出且不遮挡底栏）
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByRole('button', { name: '选择', exact: true }).click()
    await page.getByLabel('选择用户 ub1-smoke-a').last().click()
    await page.getByLabel('选择用户 ub1-smoke-b').last().click()
    await page.getByText('已选 2 人').waitFor({ state: 'visible', timeout: 8000 })
    await page.waitForTimeout(250)
    const ovSel390 = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    )
    if (ovSel390 > 1) {
      issues.push(`UB1 390px 多选栏存在横向溢出: ${ovSel390}px`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ub1-selected-390.png') })

    await page.getByRole('button', { name: '续期', exact: true }).click()
    const dlg390 = page.locator('[role="dialog"]').last()
    await dlg390.waitFor({ state: 'visible', timeout: 8000 })
    await dlg390.locator('#ub-days').fill('10')
    await dlg390.getByRole('button', { name: '预览影响' }).click()
    await dlg390.getByText('预览影响汇总（尚未写入）').waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(200)
    const ovDlg390 = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    )
    if (ovDlg390 > 1) {
      issues.push(`UB1 390px 预览弹窗存在横向溢出: ${ovDlg390}px`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ub1-renew-preview-390.png') })
    await dlg390.getByRole('button', { name: '取消' }).click()
    // 有未保存预览改动，点放弃修改关闭
    const discardBtn = page.getByRole('button', { name: '放弃修改' })
    if (await discardBtn.isVisible().catch(() => false)) {
      await discardBtn.click()
    }
    await dlg390.waitFor({ state: 'hidden', timeout: 5000 })

    // 4. 切回 1440px，通过「更多 → 删除」二次确认并删除两个临时用户
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(200)
    await page.getByRole('button', { name: /更多/ }).click()
    await page.getByRole('menuitem', { name: '删除', exact: true }).click()
    const delDlg = page.locator('[role="dialog"]').last()
    await delDlg.waitFor({ state: 'visible', timeout: 8000 })
    await delDlg.locator('#ub-confirm-count').fill('2')
    await delDlg.getByRole('button', { name: '预览影响' }).click()
    await delDlg.getByText('预览影响汇总（尚未写入）').waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'ub1-delete-confirm-1440.png') })

    await delDlg.getByRole('button', { name: '永久删除' }).click()
    await delDlg.getByText('执行结果汇总').waitFor({ state: 'visible', timeout: 10000 })
    await delDlg.getByRole('button', { name: '完成' }).click()
    await delDlg.waitFor({ state: 'hidden', timeout: 5000 })
    await page.waitForTimeout(400)
    if ((await page.getByText('ub1-smoke-a').count()) > 0 || (await page.getByText('ub1-smoke-b').count()) > 0) {
      issues.push('批量删除后临时用户仍留在列表中')
    }
    createdUserIds.length = 0
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    // 清理可能残留的临时用户和套餐
    await page
      .evaluate(
        async ({ planId, userIds }) => {
          for (const uid of userIds) {
            await fetch(`/api/users/${uid}`, {
              method: 'DELETE',
              headers: { 'X-ZProxy-Request': '1' },
            }).catch(() => {})
          }
          if (planId > 0) {
            await fetch(`/api/plans/${planId}`, {
              method: 'DELETE',
              headers: { 'X-ZProxy-Request': '1' },
            }).catch(() => {})
          }
        },
        { planId: createdPlanId, userIds: createdUserIds },
      )
      .catch(() => {})
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionDashboardEmptyCreateNode(context) {
  const name = 'FIX-101 首页空状态创建第一个节点：保留弹窗并展示安装命令'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  let createdNodeId = 0
  let createdNodeObj = null

  try {
    // 拦截 GET /api/nodes 模拟空库（0 节点 -> 创建后变为 1 节点），POST /api/nodes 走真实后端
    await page.route('**/api/nodes', async (route) => {
      const req = route.request()
      const url = new URL(req.url())
      if (url.pathname !== '/api/nodes') {
        await route.continue()
        return
      }
      if (req.method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ nodes: createdNodeObj ? [createdNodeObj] : [] }),
        })
        return
      }
      if (req.method() === 'POST') {
        const resp = await route.fetch()
        const text = await resp.text()
        try {
          const parsed = JSON.parse(text)
          if (parsed?.node?.id) {
            createdNodeId = parsed.node.id
            createdNodeObj = parsed.node
          }
        } catch {}
        await route.fulfill({ response: resp, body: text })
        return
      }
      await route.continue()
    })

    await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    await page.getByText('还没有接入任何服务器').waitFor({ state: 'visible', timeout: 10000 })
    await page.getByRole('button', { name: '新建第一台服务器' }).click()

    const dlg = page.locator('[role="dialog"]').last()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.locator('#node-name').fill('fix101-first-node')
    await dlg.getByRole('button', { name: '创建并生成令牌' }).click()

    // 创建成功后节点数从 0 变为 1，弹窗必须保留并展示凭据与安装命令
    await dlg.getByText('服务器「fix101-first-node」凭据已生成').waitFor({ state: 'visible', timeout: 10000 })
    await dlg.getByText(/install-agent\.sh/).first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText(/--token/).first().waitFor({ state: 'visible', timeout: 8000 })

    // 关闭弹窗后停留在首页，且首页已切换到正常概览（展示 1 台节点）
    await dlg.getByRole('button', { name: '完成，关闭' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 5000 })
    await page.getByText(/1 台服务器/).first().waitFor({ state: 'visible', timeout: 8000 })
    if ((await page.getByText('还没有接入任何服务器').count()) > 0) {
      issues.push('关闭弹窗后首页仍停留在空状态')
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.unroute('**/api/nodes').catch(() => {})
    if (createdNodeId > 0) {
      await page
        .evaluate(async (nid) => {
          await fetch(`/api/nodes/${nid}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, createdNodeId)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionSubNodesAndPlans(context) {
  const name = 'interaction:sub-nodes-and-plan-selection'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  let createdPlanId = 0
  const createdNodeIds = []

  try {
    // 0. 准备跨服务器测试数据（Demo HK 2 个入站，其中 1 个隐藏；Demo JP 1 个入站）
    await page.goto(`${BASE_URL}/sub-nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      window.localStorage.removeItem('zproxy.sub_nodes.view_mode')
    })

    const prep = await page.evaluate(async () => {
      const api = async (method, url, body) => {
        const res = await fetch(url, {
          method,
          headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          body: body !== undefined ? JSON.stringify(body) : undefined,
        })
        if (!res.ok) throw new Error(`${method} ${url} -> ${res.status}: ${await res.text()}`)
        return res.json()
      }
      const hk = await api('POST', '/api/nodes', { name: 'Demo HK', address: '198.51.100.11' })
      const jp = await api('POST', '/api/nodes', { name: 'Demo JP', address: '198.51.100.12' })
      const hkInb1 = await api('POST', `/api/nodes/${hk.node.id}/inbounds`, {
        tag: 'smoke-hk-1', name: 'HK Direct 1', protocol: 'socks5', listen: '::', port: 19501, settings: {}, enabled: true,
      })
      const hkInb2 = await api('POST', `/api/nodes/${hk.node.id}/inbounds`, {
        tag: 'smoke-hk-2', name: 'HK Hidden 2', protocol: 'socks5', listen: '::', port: 19502, settings: {}, enabled: true,
      })
      const jpInb1 = await api('POST', `/api/nodes/${jp.node.id}/inbounds`, {
        tag: 'smoke-jp-1', name: 'JP Direct 1', protocol: 'socks5', listen: '::', port: 19601, settings: {}, enabled: true,
      })
      const snList = await api('GET', '/api/sub-nodes')
      const items = snList.sub_nodes || []
      const hkHiddenSN = items.find((x) => x.inbound_id === hkInb2.id)
      const jpSN = items.find((x) => x.inbound_id === jpInb1.id)
      const hkVisSN = items.find((x) => x.inbound_id === hkInb1.id)
      if (!hkHiddenSN || !jpSN || !hkVisSN) throw new Error('failed to locate seeded sub_nodes')
      await api('PUT', `/api/sub-nodes/${hkHiddenSN.id}`, { visible: false })
      return {
        hkNodeId: hk.node.id,
        jpNodeId: jp.node.id,
        hkVisSNId: hkVisSN.id,
        hkHiddenSNId: hkHiddenSN.id,
        jpSNId: jpSN.id,
      }
    })
    createdNodeIds.push(prep.hkNodeId, prep.jpNodeId)

    // 1. 访问 /sub-nodes：默认全局顺序视图，将 Demo JP 移到最前，刷新后保持
    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.getByRole('heading', { name: '订阅节点' }).waitFor({ state: 'visible', timeout: 8000 })
    await page.getByText('全局订阅顺序').waitFor({ state: 'visible', timeout: 8000 })

    const jpRow = page.locator(`[data-subnode-row][data-subnode-id="${prep.jpSNId}"]`)
    await jpRow.waitFor({ state: 'visible', timeout: 8000 })
    await Promise.all([
      page.waitForResponse((r) => r.url().includes('/api/sub-nodes/reorder') && r.status() === 200, { timeout: 8000 }),
      jpRow.getByRole('button', { name: '移到顶部' }).click(),
    ])
    await page.waitForTimeout(300)

    // 刷新页面确认顺序持久化
    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    const firstRowId = await page.locator('[data-subnode-row]').first().getAttribute('data-subnode-id')
    if (Number(firstRowId) !== prep.jpSNId) {
      issues.push(`移到顶部并刷新后首位订阅节点应为 Demo JP (${prep.jpSNId})，实际为 ${firstRowId}`)
    }
    // 校验前 5 行名称元素左边缘严格对齐（left 差值 ≤ 1px）
    const nameLefts = await page.locator('[data-subnode-row] [data-subnode-name-btn]').evaluateAll((els) =>
      els.slice(0, 5).map((el) => Math.round(el.getBoundingClientRect().left * 10) / 10),
    )
    if (nameLefts.length >= 2) {
      const spread = Math.max(...nameLefts) - Math.min(...nameLefts)
      if (spread > 1) {
        issues.push(`全局顺序前 5 行名称列左边缘未对齐（lefts=${JSON.stringify(nameLefts)}, spread=${spread}px > 1px）`)
      }
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'subsort-global-1440.png') })

    // 筛选时禁用拖拽并显示提示
    const searchInput = page.getByPlaceholder(/搜索服务器/)
    await searchInput.fill('Demo JP')
    await page.getByText('清除筛选后可拖拽排序').waitFor({ state: 'visible', timeout: 5000 })
    const dragAttr = await page.locator('[data-subnode-row]').first().getAttribute('draggable')
    if (dragAttr !== 'false') {
      issues.push(`有筛选时 draggable 应为 false，实际为 ${dragAttr}`)
    }
    await page.getByRole('button', { name: '清空筛选' }).click()
    await page.waitForTimeout(200)

    // 验证显示开关切换与 HIDBOTTOM 分段重排：隐藏第一个节点后落到底部「已隐藏」段，重新显示后回到第一位
    const firstRowBeforeHide = await page.locator('[data-subnode-row]').first().getAttribute('data-subnode-id')
    if (Number(firstRowBeforeHide) !== prep.jpSNId) {
      issues.push(`HIDBOTTOM: 隐藏前首位应为 Demo JP (${prep.jpSNId})，实际为 ${firstRowBeforeHide}`)
    }
    const hiddenDivider = page.locator('[data-subnode-hidden-divider]').first()
    await hiddenDivider.waitFor({ state: 'visible', timeout: 5000 })
    const initialHiddenRank = (
      await page
        .locator(`[data-subnode-row][data-subnode-id="${prep.hkHiddenSNId}"] [data-subnode-rank]`)
        .textContent()
    )?.trim()
    if (initialHiddenRank !== '—') {
      issues.push(`HIDBOTTOM: 隐藏节点序号应为「—」，实际为 ${JSON.stringify(initialHiddenRank)}`)
    }
    // 校验最后一个显示节点下移/置底置灰，第一个隐藏节点上移/置顶置灰
    const lastVisibleRow = page.locator('[data-subnode-row][data-subnode-visible="true"]').last()
    const firstHiddenRow = page.locator('[data-subnode-row][data-subnode-visible="false"]').first()
    if (!(await lastVisibleRow.getByRole('button', { name: '下移' }).isDisabled())) {
      issues.push('HIDBOTTOM: 最后一个显示节点的「下移」按钮应置灰')
    }
    if (!(await lastVisibleRow.getByRole('button', { name: '移到底部' }).isDisabled())) {
      issues.push('HIDBOTTOM: 最后一个显示节点的「移到底部」按钮应置灰')
    }
    if (!(await firstHiddenRow.getByRole('button', { name: '上移' }).isDisabled())) {
      issues.push('HIDBOTTOM: 第一个隐藏节点的「上移」按钮应置灰')
    }
    if (!(await firstHiddenRow.getByRole('button', { name: '移到顶部' }).isDisabled())) {
      issues.push('HIDBOTTOM: 第一个隐藏节点的「移到顶部」按钮应置灰')
    }

    const jpSwitch = page.locator(`[data-subnode-row][data-subnode-id="${prep.jpSNId}"] button[role="switch"]`)
    await jpSwitch.waitFor({ state: 'visible', timeout: 8000 })
    const beforeChecked = await jpSwitch.getAttribute('aria-checked')
    await Promise.all([
      page.waitForResponse((r) => r.url().includes(`/api/sub-nodes/${prep.jpSNId}`) && r.status() === 200, { timeout: 8000 }),
      jpSwitch.click(),
    ])
    await page.waitForTimeout(500)
    const afterChecked = await jpSwitch.getAttribute('aria-checked')
    if (afterChecked === beforeChecked) {
      issues.push('切换订阅节点显示开关后状态未变化')
    }
    // 隐藏第一个节点后，它必须出现在隐藏段（底部），且不再是第一行
    const rowsAfterHide = await page.locator('[data-subnode-row]').evaluateAll((els) =>
      els.map((el) => ({
        id: Number(el.getAttribute('data-subnode-id')),
        visible: el.getAttribute('data-subnode-visible') === 'true',
      })),
    )
    const jpHiddenIdx = rowsAfterHide.findIndex((r) => r.id === prep.jpSNId)
    const firstHiddenIdx = rowsAfterHide.findIndex((r) => !r.visible)
    if (jpHiddenIdx <= 0 || firstHiddenIdx < 0 || jpHiddenIdx < firstHiddenIdx) {
      issues.push(`HIDBOTTOM: 隐藏第一个节点(${prep.jpSNId})后应出现在底部隐藏段，实际列表=${JSON.stringify(rowsAfterHide)}`)
    }

    // 重新显示后，未调整顺序的情况下必须立刻回到第一位
    await Promise.all([
      page.waitForResponse((r) => r.url().includes(`/api/sub-nodes/${prep.jpSNId}`) && r.status() === 200, { timeout: 8000 }),
      jpSwitch.click(),
    ])
    await page.waitForTimeout(500)
    const firstRowAfterReshow = await page.locator('[data-subnode-row]').first().getAttribute('data-subnode-id')
    if (Number(firstRowAfterReshow) !== prep.jpSNId) {
      issues.push(`HIDBOTTOM: 重新显示后 Demo JP (${prep.jpSNId}) 应回到第一位，实际首位为 ${firstRowAfterReshow}`)
    }

    // 截取 HIDBOTTOM 4 张验收截图（等待 toast 消失，保证画面干净）
    await page.locator('[data-sonner-toast]').first().waitFor({ state: 'hidden', timeout: 6000 }).catch(() => {})
    await page.waitForTimeout(200)
    // 1) 全局顺序（亮色 1440）
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'hidbottom-global-light-1440.png') })
    // 2) 全局顺序（暗色 1440）
    await page.evaluate(() => document.documentElement.classList.add('dark'))
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'hidbottom-global-dark-1440.png') })
    // 3) 分组视图（亮色 1440）
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.getByRole('button', { name: '按服务器分组' }).click()
    await page.waitForTimeout(250)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'hidbottom-grouped-light-1440.png') })
    // 4) 全局顺序（移动端 390px）
    await page.getByRole('button', { name: '全局顺序' }).click()
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'hidbottom-global-390.png') })
    // 恢复桌面视口继续后续套餐断言
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    // 2. 访问 /plans，打开新建套餐弹窗：验证全局顺序一致、隐藏节点复选框禁用且全选跳过隐藏节点
    await page.goto(`${BASE_URL}/plans`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.getByRole('button', { name: '新建套餐' }).first().click()
    const dlg = page.locator('[role="dialog"]').last()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText(/包含的订阅节点/).waitFor({ state: 'visible', timeout: 8000 })

    const groupNames = await dlg.locator('[data-plan-subnode-group]').evaluateAll((els) =>
      els.map((el) => el.getAttribute('data-plan-subnode-group')),
    )
    const jpGroupIdx = groupNames.indexOf('Demo JP')
    const hkGroupIdx = groupNames.indexOf('Demo HK')
    if (jpGroupIdx < 0 || hkGroupIdx < 0 || jpGroupIdx > hkGroupIdx) {
      issues.push(`套餐表单分组顺序应与全局顺序一致（Demo JP 在 Demo HK 前），实际分组顺序：${JSON.stringify(groupNames)}`)
    }

    const hiddenItem = dlg.locator(`[data-plan-subnode-item][data-plan-subnode-id="${prep.hkHiddenSNId}"]`)
    await hiddenItem.waitFor({ state: 'visible', timeout: 8000 })
    const hiddenCheckbox = hiddenItem.locator('input[type="checkbox"]')
    if (!(await hiddenCheckbox.isDisabled())) {
      issues.push('套餐表单中隐藏节点的复选框应为禁用状态')
    }
    const hiddenBadgeVisible = await hiddenItem.getByText('已隐藏').isVisible().catch(() => false)
    if (!hiddenBadgeVisible) {
      issues.push('套餐表单中隐藏节点应显示「已隐藏」标记')
    }

    // 对 Demo HK 点「全选本节点」：可见节点应被勾选，隐藏节点应跳过仍未勾选
    const hkGroup = dlg.locator('[data-plan-subnode-group="Demo HK"]')
    await hkGroup.getByRole('button', { name: '全选本服务器' }).click()
    await page.waitForTimeout(200)
    const hkVisChecked = await dlg
      .locator(`[data-plan-subnode-item][data-plan-subnode-id="${prep.hkVisSNId}"] input[type="checkbox"]`)
      .isChecked()
    const hkHiddenChecked = await hiddenCheckbox.isChecked()
    if (!hkVisChecked || hkHiddenChecked) {
      issues.push(`全选本节点应仅勾选可见节点并跳过隐藏节点（visible=${hkVisChecked}, hidden=${hkHiddenChecked}）`)
    }

    await dlg.locator('#plan-name').fill('smoke-subn-plan')
    await hiddenItem.scrollIntoViewIfNeeded()
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'subsort-plan-dialog-1440.png') })

    await dlg.getByRole('button', { name: '创建', exact: true }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 10000 })
    await page.getByText('smoke-subn-plan').first().waitFor({ state: 'visible', timeout: 8000 })
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'sub-nodes-plan-1440.png') })

    // 查询刚创建的套餐 ID 便于清理
    createdPlanId = await page.evaluate(async () => {
      const r = await fetch('/api/plans')
      if (!r.ok) return 0
      const d = await r.json()
      const hit = (d.plans || []).find((p) => p.name === 'smoke-subn-plan')
      return hit ? hit.id : 0
    })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (createdPlanId > 0) {
      await page
        .evaluate(async (pid) => {
          await fetch(`/api/plans/${pid}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, createdPlanId)
        .catch(() => {})
    }
    for (const nid of createdNodeIds) {
      await page
        .evaluate(async (id) => {
          await fetch(`/api/nodes/${id}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, nid)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionDiscardConfirmFix(context) {
  const name = 'DISCARDFIX 新建出站切类型不误判脏状态 + 放弃确认二次模态无模糊'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  try {
    await page.goto(`${BASE_URL}/routing`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    // 1. 打开新建出站 → 切换到「节点链式转发」→ 点 × 应直接关闭，不弹确认框
    await page.getByRole('button', { name: '新建出站' }).first().click()
    const dlg = page.locator('[role="dialog"]').last()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByRole('button', { name: /服务器链式转发/ }).click()
    await dlg.locator('button[aria-label="关闭"]').click()
    await dlg.waitFor({ state: 'hidden', timeout: 5000 })
    if ((await page.locator('[role="alertdialog"]').count()) > 0) {
      issues.push('仅切换为「节点链式转发」点关闭时误弹了放弃确认框')
    }

    // 2. 再次打开 → 切换到「节点链式转发」→ 填写名称 → 点 × 应弹出二级确认框且父弹窗/确认遮罩无 blur
    await page.getByRole('button', { name: '新建出站' }).first().click()
    const dlg2 = page.locator('[role="dialog"]').last()
    await dlg2.waitFor({ state: 'visible', timeout: 8000 })
    await dlg2.getByRole('button', { name: /服务器链式转发/ }).click()
    await dlg2.locator('#ob-name').fill('discard-test')
    await dlg2.locator('button[aria-label="关闭"]').click()

    const confirmBox = page.locator('[role="alertdialog"]').first()
    await confirmBox.waitFor({ state: 'visible', timeout: 5000 })
    const styleCheck = await page.evaluate(() => {
      const backdrop = document.querySelector('[data-discard-confirm-backdrop]')
      const dialog = document.querySelector('[role="dialog"]')
      if (!backdrop || !dialog) {
        return { ok: false, reason: 'missing backdrop or dialog' }
      }
      const bcs = window.getComputedStyle(backdrop)
      const dcs = window.getComputedStyle(dialog)
      return {
        ok: true,
        inBody: backdrop.parentElement === document.body,
        position: bcs.position,
        zIndex: Number(bcs.zIndex) || 0,
        backdropFilter: bcs.backdropFilter || 'none',
        dialogFilter: dcs.filter || 'none',
        dialogBackdropFilter: dcs.backdropFilter || 'none',
      }
    })
    if (!styleCheck.ok) {
      issues.push(`confirm style check failed: ${styleCheck.reason}`)
    } else {
      if (!styleCheck.inBody) issues.push('DiscardConfirmOverlay 未通过 portal 挂载到 document.body')
      if (styleCheck.position !== 'fixed') issues.push(`确认框遮罩 position 应为 fixed，实际为 ${styleCheck.position}`)
      if (styleCheck.zIndex < 60) issues.push(`确认框遮罩 z-index 应 >= 60，实际为 ${styleCheck.zIndex}`)
      if (styleCheck.backdropFilter !== 'none') {
        issues.push(`确认框遮罩不应带 backdrop-filter，实际为 ${styleCheck.backdropFilter}`)
      }
      if (styleCheck.dialogFilter !== 'none' || styleCheck.dialogBackdropFilter !== 'none') {
        issues.push(`父弹窗不应被模糊，实际 filter=${styleCheck.dialogFilter}, backdropFilter=${styleCheck.dialogBackdropFilter}`)
      }
    }

    // 亮色截图
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'discardfix-confirm-light.png'), fullPage: false })

    // 暗色截图
    await page.evaluate(() => {
      document.documentElement.classList.add('dark')
    })
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'discardfix-confirm-dark.png'), fullPage: false })
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    // 3. 按 Esc 等同于「继续编辑」，确认框关闭且父弹窗与已填值保留
    await page.keyboard.press('Escape')
    await confirmBox.waitFor({ state: 'hidden', timeout: 5000 })
    const keptName = await dlg2.locator('#ob-name').inputValue()
    if (keptName !== 'discard-test') {
      issues.push(`按 Esc 继续编辑后名称丢失，实际为 ${JSON.stringify(keptName)}`)
    }

    // 4. 再次点 × 并点击「放弃修改」，确认框与父弹窗一并关闭
    await dlg2.locator('button[aria-label="关闭"]').click()
    await confirmBox.waitFor({ state: 'visible', timeout: 5000 })
    await confirmBox.getByRole('button', { name: '放弃修改' }).click()
    await confirmBox.waitFor({ state: 'hidden', timeout: 5000 })
    await dlg2.waitFor({ state: 'hidden', timeout: 5000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    }).catch(() => {})
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionSubNodeCustomName(context) {
  const name = 'SUBNAME 订阅节点行内改名与恢复默认（含订阅输出验证与截图）'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  let targetSnId = 0
  let origName = ''

  try {
    await page.goto(`${BASE_URL}/sub-nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    // 查出种子用户的 sub_token 及一个归属于其 active 套餐的可见订阅节点
    const info = await page.evaluate(async (userId) => {
      const [uRes, usnRes] = await Promise.all([
        fetch(`/api/users/${userId}`),
        fetch(`/api/users/${userId}/sub-nodes`),
      ])
      if (!uRes.ok || !usnRes.ok) return null
      const u = await uRes.json()
      const usn = await usnRes.json()
      const hit = (usn.sub_nodes || []).find((x) => x.visible)
      if (!hit || !u.sub_token) return null
      return {
        subToken: u.sub_token,
        snId: hit.id,
        origName: hit.name || '',
        defaultName: hit.default_name || '',
      }
    }, SEED_IDS.user_id || 1)

    if (!info) {
      throw new Error('未找到可用于验证改名的可见用户订阅节点')
    }
    targetSnId = info.snId
    origName = info.origName

    // 点击该节点名称按钮进入行内编辑
    const nameBtn = page.locator(`button[data-subnode-name-btn]`, {
      hasText: info.defaultName,
    }).first()
    await nameBtn.waitFor({ state: 'visible', timeout: 8000 })
    await nameBtn.click()

    const editInput = page.locator(`input[aria-label="编辑订阅节点 ${targetSnId} 名称"]`)
    await editInput.waitFor({ state: 'visible', timeout: 5000 })
    const placeholder = await editInput.getAttribute('placeholder')
    if (info.defaultName && placeholder !== info.defaultName) {
      issues.push(`输入框占位符应为 default_name(${info.defaultName})，实际为 ${placeholder}`)
    }

    // 亮色截图 1：行内编辑状态
    await editInput.fill('自定义专线-{protocol}')
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'subname-inline-edit-light.png'), fullPage: false })

    // Enter 保存并确认显示渲染后的名称（不含原始 {protocol}）、「已自定义」与「恢复默认」
    await editInput.press('Enter')
    await editInput.waitFor({ state: 'hidden', timeout: 8000 })
    await page.getByText('已自定义', { exact: true }).first().waitFor({ state: 'visible', timeout: 8000 })
    const resetBtn = page.getByRole('button', { name: '恢复默认' }).first()
    await resetBtn.waitFor({ state: 'visible', timeout: 5000 })

    // 校验列表展示的是渲染后的名称而非原始 {protocol}，且 title 悬停提示包含原始模板
    const renderedBtn = page.locator('button[data-subnode-name-btn]', { hasText: '自定义专线-' }).first()
    await renderedBtn.waitFor({ state: 'visible', timeout: 5000 })
    const renderedText = (await renderedBtn.innerText()).trim()
    if (renderedText.includes('{protocol}')) {
      issues.push(`已自定义节点列表应展示渲染后的名称，实际仍显示原始占位符：${renderedText}`)
    }
    const renderedTitle = (await renderedBtn.getAttribute('title')) || ''
    if (!renderedTitle.includes('自定义专线-{protocol}')) {
      issues.push(`含占位符的自定义节点 title 应提示原始模板，实际为 ${JSON.stringify(renderedTitle)}`)
    }

    // 等待 sonner 400ms 入场动画完成，校验保存成功 toast 位于顶栏下方，不遮挡顶栏
    await page.waitForTimeout(450)
    const toastCheck = await page.evaluate(() => {
      const header = document.querySelector('header')
      const toastEl = document.querySelector('[data-sonner-toast]')
      if (!header || !toastEl) return { ok: true, missing: true }
      const hr = header.getBoundingClientRect()
      const tr = toastEl.getBoundingClientRect()
      return { ok: tr.top >= hr.bottom - 1, headerBottom: hr.bottom, toastTop: tr.top }
    })
    if (!toastCheck.ok) {
      issues.push(`toast(top=${toastCheck.toastTop}) 遮挡了顶栏(bottom=${toastCheck.headerBottom})`)
    }

    // 亮色截图 2：已自定义状态（含位于顶栏下方的保存成功 toast）
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'subname-customized-light.png'), fullPage: false })

    // 验证真实订阅输出包含新自定义名（占位符已渲染）
    const subRenamed = await page.evaluate(async (tok) => {
      const r = await fetch(`/sub/${tok}?target=clash`)
      return r.ok ? r.text() : ''
    }, info.subToken)
    if (!subRenamed.includes('自定义专线-')) {
      issues.push('改名后 Clash 订阅输出未包含「自定义专线-」')
    }

    // 点击「恢复默认」后确认「已自定义」消失且订阅恢复为模板名
    await resetBtn.click()
    await page.getByText('已自定义', { exact: true }).waitFor({ state: 'hidden', timeout: 8000 })
    const subReset = await page.evaluate(async (tok) => {
      const r = await fetch(`/sub/${tok}?target=clash`)
      return r.ok ? r.text() : ''
    }, info.subToken)
    if (subReset.includes('自定义专线-')) {
      issues.push('恢复默认后 Clash 订阅输出仍残留旧自定义名')
    }
    const subResetDecoded = subReset.replace(/\\U([0-9a-fA-F]{8})/g, (_, hex) =>
      String.fromCodePoint(parseInt(hex, 16)),
    )
    if (info.defaultName && !subResetDecoded.includes(info.defaultName)) {
      issues.push(`恢复默认后 Clash 订阅输出未恢复为默认模板名 ${info.defaultName}`)
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (targetSnId > 0) {
      await page
        .evaluate(
          async ({ id, nameVal }) => {
            await fetch(`/api/sub-nodes/${id}`, {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
              body: JSON.stringify({ name: nameVal }),
            }).catch(() => {})
          },
          { id: targetSnId, nameVal: origName },
        )
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionTlsDomainWildcard(context) {
  const name = 'TLSDOMAIN 通配符证书填写节点域名、校验报错与订阅输出验证'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  let createdCertId = 0
  let createdInboundId = 0

  try {
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    // 1. 创建一个通配符证书 example.net (*.example.net, example.net)
    createdCertId = await page.evaluate(async () => {
      const r = await fetch('/api/certificates/selfsigned', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({
          name: 'example.net',
          domains: ['*.example.net', 'example.net'],
          days: 365,
        }),
      })
      if (!r.ok) return 0
      const d = await r.json()
      return d.id || 0
    })
    if (!createdCertId) {
      throw new Error('创建测试通配符证书失败')
    }

    // 刷新页面使证书列表最新
    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 2. 打开「新建入站」，选择 VLESS + TLS + 从证书库选择 example.net
    await page.getByRole('button', { name: '新建入站' }).first().click()
    const dlg = page.locator('[role="dialog"]').last()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.locator('#ib-port').fill('18499')
    // 切换安全层（Select）为 TLS
    await dlg.locator('button', { hasText: /^REALITY$/ }).first().click()
    await page.getByRole('option', { name: /^TLS$/ }).first().click()
    await dlg.getByRole('button', { name: '从证书库选择' }).click()
    // 选中通配符证书 example.net
    const certTrigger = dlg.locator('button', { hasText: /请选择证书/ }).first()
    await certTrigger.waitFor({ state: 'visible', timeout: 5000 })
    await certTrigger.click()
    await page.getByRole('option', { name: /example\.net/ }).first().click()

    const domainInput = dlg.locator('#ib-tls-server-name')
    await domainInput.waitFor({ state: 'visible', timeout: 5000 })

    // 3. 填写不匹配的多级子域 a.b.example.net，应立即显示校验错误并阻止提交
    await domainInput.fill('a.b.example.net')
    await dlg.getByText(/未被当前证书覆盖/).first().waitFor({ state: 'visible', timeout: 5000 })
    await domainInput.scrollIntoViewIfNeeded()
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'tlsdomain-error-light.png'), fullPage: false })

    // 4. 改填合法一级子域 hk.example.net，错误消失并截图
    await domainInput.fill('hk.example.net')
    await dlg.getByText(/未被当前证书覆盖/).waitFor({ state: 'hidden', timeout: 5000 })
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'tlsdomain-form-light.png'), fullPage: false })

    // 5. 提交保存并验证订阅输出包含 hk.example.net
    await dlg.getByRole('button', { name: '创建并下发' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 15000 })

    const subCheck = await page.evaluate(async (userId) => {
      const inbsRes = await fetch('/api/inbounds')
      const inbsData = await inbsRes.json()
      const hit = (inbsData.inbounds || []).find((x) => x.port === 18499)
      if (!hit) return { ok: false, reason: '未找到刚创建的 18499 入站' }

      // 将该入站的直连订阅节点加入种子用户的 active 套餐
      const [uRes, upRes, snRes] = await Promise.all([
        fetch(`/api/users/${userId}`),
        fetch(`/api/users/${userId}/plans`),
        fetch(`/api/sub-nodes`),
      ])
      const u = await uRes.json()
      const up = await upRes.json()
      const sn = await snRes.json()
      const activePlan = (up.user_plans || []).find((p) => p.status === 'active') || (up.user_plans || [])[0]
      if (!activePlan || !u.sub_token) return { ok: false, reason: '缺少用户套餐或 sub_token', inboundId: hit.id }

      const allSubIds = (sn.sub_nodes || []).filter((s) => s.visible !== false).map((s) => s.id)
      await fetch(`/api/plans/${activePlan.plan_id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({ sub_node_ids: allSubIds }),
      })

      const clashRes = await fetch(`/sub/${u.sub_token}?target=clash`)
      const clashTxt = await clashRes.text()
      const hasServer = clashTxt.includes('server: hk.example.net')
      const hasSNI = clashTxt.includes('servername: hk.example.net')
      return {
        ok: hasServer && hasSNI,
        inboundId: hit.id,
        reason: !hasServer || !hasSNI ? `Clash 订阅缺少 hk.example.net (hasServer=${hasServer}, hasSNI=${hasSNI})` : '',
      }
    }, SEED_IDS.user_id || 1)

    if (subCheck.inboundId) createdInboundId = subCheck.inboundId
    if (!subCheck.ok) {
      issues.push(subCheck.reason || '订阅输出校验失败')
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (createdInboundId > 0) {
      await page
        .evaluate(async (id) => {
          await fetch(`/api/inbounds/${id}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, createdInboundId)
        .catch(() => {})
    }
    if (createdCertId > 0) {
      await page
        .evaluate(async (id) => {
          await fetch(`/api/certificates/${id}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, createdCertId)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionFwdTargetMultiHop(context) {
  const name = 'FWDTARGET 端口转发多跳链路完整展示（1440/1280/390 无截断与截图）'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  const createdForwardIds = []
  const createdNodeIds = []

  try {
    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    // 通过真实 API 创建 3 个中转节点并串联出 1 跳、2 跳、3 跳链路（指向种子入站 ui-snell）
    const setup = await page.evaluate(async () => {
      const api = async (method, url, body) => {
        const r = await fetch(url, {
          method,
          headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          body: body ? JSON.stringify(body) : undefined,
        })
        if (!r.ok) {
          throw new Error(`${method} ${url} -> ${r.status}: ${await r.text()}`)
        }
        return r.json()
      }

      const inbsRes = await api('GET', '/api/inbounds')
      const targetInb =
        (inbsRes.inbounds || []).find((i) => i.tag === 'ui-snell') ||
        (inbsRes.inbounds || []).find((i) => i.port > 0)
      if (!targetInb) throw new Error('未找到可用落地入站')

      const n1 = await api('POST', '/api/nodes', { name: 'Demo IX', address: '10.99.10.1' })
      const n2 = await api('POST', '/api/nodes', { name: 'Demo GZ', address: '10.99.10.2' })
      const n3 = await api('POST', '/api/nodes', { name: 'Tokyo Edge', address: '10.99.10.3' })
      const nid1 = n1.node.id
      const nid2 = n2.node.id
      const nid3 = n3.node.id

      const f1 = await api('POST', '/api/forwards', {
        node_id: nid1,
        name: 'Demo IX -> Demo HK',
        port: 34100,
        network: 'tcp',
        relay_inbound_id: targetInb.id,
      })
      const f2 = await api('POST', '/api/forwards', {
        node_id: nid2,
        name: 'Demo GZ -> Demo IX',
        port: 34200,
        network: 'tcp',
        relay_forward_id: f1.id,
      })
      const f3 = await api('POST', '/api/forwards', {
        node_id: nid3,
        name: 'Tokyo Edge -> Demo GZ -> Demo IX',
        port: 34300,
        network: 'tcp',
        relay_forward_id: f2.id,
      })
      const f4 = await api('POST', '/api/forwards', {
        node_id: nid1,
        name: 'Demo IX -> Backup (No Probe)',
        port: 34400,
        network: 'tcp',
        relay_inbound_id: targetInb.id,
      })

      // 为 f1、f2 开启健康检查；f3、f4 显式关闭，用于验证单跳延迟、多跳估算延迟、部分未探测与未开启状态
      await api('PUT', `/api/forwards/${f1.id}`, { health_check: true })
      await api('PUT', `/api/forwards/${f2.id}`, { health_check: true })
      await api('PUT', `/api/forwards/${f3.id}`, { health_check: false })
      await api('PUT', `/api/forwards/${f4.id}`, { health_check: false })

      const prStart = targetInb.port_range_start || targetInb.settings?.port_range_start || 0
      const expectedLandingPort = `:${prStart > 0 ? prStart : targetInb.port}`

      return {
        nodeIds: [nid3, nid2, nid1],
        nid2,
        forwardIds: [f4.id, f3.id, f2.id, f1.id],
        f1Id: f1.id,
        f2Id: f2.id,
        f3Id: f3.id,
        f4Id: f4.id,
        expectedLandingPort,
        expectedProto: targetInb.protocol === 'snell' ? 'Snell' : targetInb.protocol.toUpperCase(),
      }
    })

    createdForwardIds.push(...setup.forwardIds)
    createdNodeIds.push(...setup.nodeIds)

    // 拦截 GET /api/forwards，为已开启健康检查的 f1/f2 注入实时探测延迟快照，并附带纯 UDP 单跳/多跳样例（B10）
    let mockUdpSingle = null
    await page.route('**/api/forwards', async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      const upstream = await route.fetch()
      const data = await upstream.json()
      const nowSec = Math.floor(Date.now() / 1000)
      if (Array.isArray(data.forwards)) {
        for (const fwd of data.forwards) {
          const targetAddr = (fwd.targets && fwd.targets[0]?.addr) || '10.99.10.1:30000'
          if (fwd.id === setup.f1Id) {
            fwd.health = [{ addr: targetAddr, ok: true, latency_ms: 38, error: '', checked_at: nowSec - 12 }]
          } else if (fwd.id === setup.f2Id) {
            fwd.health = [{ addr: targetAddr, ok: true, latency_ms: 46, error: '', checked_at: nowSec - 8 }]
          }
        }
        const f1Obj = data.forwards.find((x) => x.id === setup.f1Id)
        if (f1Obj) {
          mockUdpSingle = {
            ...f1Obj,
            id: 9901,
            tag: 'fwd-9901',
            name: 'UDP Single (DNS Only)',
            port: 34500,
            port_end: 0,
            network: 'udp',
            health_check: true,
            status: 'ok',
            targets: [{ addr: '10.99.10.1:34500', weight: 1 }],
            health: [{ addr: '10.99.10.1:34500', ok: true, latency_ms: 0, error: '', checked_at: nowSec - 6 }],
          }
          const mockUdpTwoHop = {
            ...mockUdpSingle,
            id: 9902,
            node_id: setup.nid2,
            node_name: 'Demo GZ',
            tag: 'fwd-9902',
            name: 'UDP 2-Hop Chain',
            port: 34600,
            relay_inbound_id: null,
            relay_forward_id: 9901,
            chain: {
              hops: [
                { forward_id: 9902, node_id: setup.nid2, node_name: 'Demo GZ', port: 34600 },
                { forward_id: 9901, node_id: f1Obj.node_id, node_name: f1Obj.node_name, port: 34500 },
              ],
              inbound: f1Obj.relay_inbound || f1Obj.chain?.inbound || null,
            },
            targets: [{ addr: '10.99.10.2:34500', weight: 1 }],
            health: [{ addr: '10.99.10.2:34500', ok: true, latency_ms: 0, error: '', checked_at: nowSec - 5 }],
          }
          data.forwards.push(mockUdpSingle, mockUdpTwoHop)
        }
      }
      await route.fulfill({
        status: upstream.status(),
        contentType: 'application/json',
        body: JSON.stringify(data),
      })
    })
    await page.route('**/api/forwards/9901', async (route) => {
      if (route.request().method() === 'GET' && mockUdpSingle) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(mockUdpSingle),
        })
        return
      }
      await route.continue()
    })

    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 1. 1440px 亮色截图（含延迟列：单跳 38ms、2 跳 84ms 估算、3 跳部分未探测、未开启 —）
    await page.getByText('Tokyo Edge -> Demo GZ -> Demo IX').first().waitFor({ state: 'visible', timeout: 10000 })
    const checkLatency1440 = await page.evaluate(() => {
      const problems = []
      const rows = Array.from(document.querySelectorAll('tbody tr'))
      const findRow = (name) => rows.find((r) => (r.innerText || '').includes(name))

      const r1 = findRow('Demo IX -> Demo HK')
      const l1 = r1?.querySelector('[data-forward-latency-cell]')?.innerText?.trim() || ''
      if (!l1.includes('38ms')) {
        problems.push(`单跳开启健康检查延迟列期望含 38ms，实际：${l1}`)
      }

      const r2 = findRow('Demo GZ -> Demo IX')
      const l2 = r2?.querySelector('[data-forward-latency-cell]')?.innerText?.trim() || ''
      if (!l2.includes('84ms') || !l2.includes('估算')) {
        problems.push(`2 跳延迟列期望含 84ms 与「估算」，实际：${l2}`)
      }
      const c2 = r2?.querySelector('[data-forward-target-chain]')?.innerText || ''
      if (!c2.includes('46ms') || !c2.includes('38ms')) {
        problems.push(`2 跳目标列期望每跳旁标出 46ms 和 38ms，实际：${c2}`)
      }

      const r3 = findRow('Tokyo Edge -> Demo GZ -> Demo IX')
      const l3 = r3?.querySelector('[data-forward-latency-cell]')?.innerText?.trim() || ''
      if (!l3.includes('部分未探测')) {
        problems.push(`3 跳部分开启健康检查期望显示「部分未探测」，实际：${l3}`)
      }

      const r4 = findRow('Demo IX -> Backup (No Probe)')
      const l4 = r4?.querySelector('[data-forward-latency-cell]')?.innerText?.trim() || ''
      if (!l4.includes('—')) {
        problems.push(`未开启健康检查期望显示「—」，实际：${l4}`)
      }

      // B10：纯 UDP 单跳与多跳不得显示绿色 ms 或参与求和
      const rUdp1 = findRow('UDP Single (DNS Only)')
      const lUdp1El = rUdp1?.querySelector('[data-forward-latency-cell]')
      const lUdp1 = lUdp1El?.innerText?.trim() || ''
      if (!lUdp1.includes('仅 DNS 检查') || lUdp1.includes('ms')) {
        problems.push(`B10 纯 UDP 单跳期望显示「仅 DNS 检查」且不含 ms，实际：${lUdp1}`)
      }
      if (lUdp1El?.querySelector('.text-success')) {
        problems.push('B10 纯 UDP 单跳不得使用绿色 text-success 样式')
      }

      const rUdp2 = findRow('UDP 2-Hop Chain')
      const lUdp2 = rUdp2?.querySelector('[data-forward-latency-cell]')?.innerText?.trim() || ''
      if (!lUdp2.includes('仅 DNS 检查') || lUdp2.includes('估算') || lUdp2.includes('ms')) {
        problems.push(`B10 纯 UDP 多跳期望显示「仅 DNS 检查」且不参与求和，实际：${lUdp2}`)
      }
      const cUdp2 = rUdp2?.querySelector('[data-forward-target-chain]')?.innerText || ''
      if (cUdp2.includes('0ms')) {
        problems.push(`B10 纯 UDP 多跳目标列不应显示 0ms，实际：${cUdp2}`)
      }
      return problems
    })
    for (const p of checkLatency1440) issues.push(p)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'fwdtarget-1440-light.png'), fullPage: false })
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'fwdtarget-latency-light.png'), fullPage: false })

    // 2. 1280px 窄屏桌面断言与截图：2 跳和 3 跳目标列必须完整包含最终落地协议与端口且不被 text-overflow 截断
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.waitForTimeout(200)
    const check1280 = await page.evaluate(
      ({ expectedProto, expectedLandingPort }) => {
        const problems = []
        const rows = Array.from(document.querySelectorAll('tbody tr'))
        for (const rowName of ['Demo GZ -> Demo IX', 'Tokyo Edge -> Demo GZ -> Demo IX']) {
          const tr = rows.find((r) => (r.innerText || '').includes(rowName))
          if (!tr) {
            problems.push(`1280px 未找到行：${rowName}`)
            continue
          }
          const chainEl = tr.querySelector('[data-forward-target-chain]')
          if (!chainEl) {
            problems.push(`1280px 行缺少 [data-forward-target-chain]：${rowName}`)
            continue
          }
          const txt = (chainEl.innerText || '').replace(/\s+/g, ' ').trim()
          if (!txt.includes(expectedProto) || !txt.includes(expectedLandingPort)) {
            problems.push(`1280px 目标列缺少协议/端口(${expectedProto} / ${expectedLandingPort})，实际：${txt}`)
          }
          const cs = window.getComputedStyle(chainEl)
          if (cs.textOverflow === 'ellipsis') {
            problems.push(`1280px 目标列仍存在 text-overflow: ellipsis：${rowName}`)
          }
          const td = chainEl.closest('td')
          if (td && td.scrollWidth > td.clientWidth + 2) {
            problems.push(`1280px 目标列单元格溢出 (${td.scrollWidth} > ${td.clientWidth})：${rowName}`)
          }
        }
        return problems
      },
      { expectedProto: setup.expectedProto, expectedLandingPort: setup.expectedLandingPort },
    )
    for (const p of check1280) issues.push(p)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'fwdtarget-1280-light.png'), fullPage: false })

    // T01-a：1280px 下验证最后一行延迟 Portal Tooltip 不被裁切、不产生额外滚动条
    const verifyPortalTooltip = async (label, triggerLocator) => {
      const beforeScroll = await page.evaluate(() => {
        const w = document.querySelector('[data-allow-h-scroll]')
        return w ? { sw: w.scrollWidth, sh: w.scrollHeight } : null
      })
      await triggerLocator.hover()
      const tip = page.locator('[role="tooltip"]').last()
      await tip.waitFor({ state: 'visible', timeout: 5000 })
      const check = await page.evaluate((before) => {
        const errs = []
        const tips = Array.from(document.querySelectorAll('[role="tooltip"]'))
        const t = tips[tips.length - 1]
        if (!t) return ['未找到 [role="tooltip"]']
        if (t.parentElement !== document.body) {
          errs.push('Tooltip 未通过 Portal 挂载到 document.body')
        }
        const r = t.getBoundingClientRect()
        if (r.top < 0 || r.bottom > window.innerHeight + 1 || r.left < 0 || r.right > window.innerWidth + 1) {
          errs.push(`Tooltip 超出视口 (${Math.round(r.left)},${Math.round(r.top)} -> ${Math.round(r.right)},${Math.round(r.bottom)} vs ${window.innerWidth}x${window.innerHeight})`)
        }
        const w = document.querySelector('[data-allow-h-scroll]')
        if (before && w && (w.scrollWidth > before.sw + 2 || w.scrollHeight > before.sh + 2)) {
          errs.push(`Tooltip 触发了表格容器额外滚动 (${w.scrollWidth}x${w.scrollHeight} > ${before.sw}x${before.sh})`)
        }
        return errs
      }, beforeScroll)
      for (const e of check) issues.push(`T01(${label}): ${e}`)
      await page.mouse.move(4, 4)
      await tip.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
    }

    const lastRowTrigger = page.locator('tbody tr').last().locator('[data-forward-latency-cell] [tabindex="0"], [data-forward-latency-cell] button').first()
    await verifyPortalTooltip('1280-last-row', lastRowTrigger)

    // T01-b：仅有一条转发时（通过搜索筛选为 1 行）验证 Portal Tooltip 不被 overflow-x-auto 裁切
    const searchInput = page.getByPlaceholder('搜索名称、端口或转发链路…').first()
    await searchInput.fill('Demo GZ -> Demo IX')
    await page.waitForTimeout(200)
    const singleRowTrigger = page.locator('tbody tr').first().locator('[data-forward-latency-cell] [tabindex="0"]').first()
    await verifyPortalTooltip('1280-single-row', singleRowTrigger)
    await searchInput.fill('')
    await page.waitForTimeout(200)

    // 3. 390px 移动端卡片展示校验与截图
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    const check390 = await page.evaluate(
      ({ expectedProto, expectedLandingPort }) => {
        const problems = []
        if (document.documentElement.scrollWidth > window.innerWidth + 2) {
          problems.push(`390px 存在横向溢出 (${document.documentElement.scrollWidth} > ${window.innerWidth})`)
        }
        const chains = Array.from(document.querySelectorAll('.md\\:hidden [data-forward-target-chain]'))
        const matched = chains.filter((el) => {
          const txt = (el.innerText || '').replace(/\s+/g, ' ')
          return txt.includes(expectedProto) && txt.includes(expectedLandingPort)
        })
        if (matched.length < 2) {
          problems.push(`390px 移动端卡片中完整展示协议/端口的链路数不足，实际=${matched.length}`)
        }
        return problems
      },
      { expectedProto: setup.expectedProto, expectedLandingPort: setup.expectedLandingPort },
    )
    for (const p of check390) issues.push(p)
    // T01-c：390px 移动端延迟 Tooltip 校验
    const mobileTrigger = page.locator('.md\\:hidden [data-forward-latency-cell] [tabindex="0"]').first()
    if (await mobileTrigger.count()) {
      await mobileTrigger.scrollIntoViewIfNeeded()
      await mobileTrigger.focus()
      const mTip = page.locator('[role="tooltip"]').last()
      await mTip.waitFor({ state: 'visible', timeout: 5000 })
      const mCheck = await page.evaluate(() => {
        const t = document.querySelector('[role="tooltip"]')
        if (!t) return '390px 未显示 Tooltip'
        const r = t.getBoundingClientRect()
        if (r.left < 0 || r.right > window.innerWidth + 1) {
          return `390px Tooltip 水平超出视口 (${Math.round(r.left)}..${Math.round(r.right)} vs ${window.innerWidth})`
        }
        return ''
      })
      if (mCheck) issues.push(`T01(390-mobile): ${mCheck}`)
      await page.evaluate(() => {
        if (document.activeElement instanceof HTMLElement) document.activeElement.blur()
      })
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'fwdtarget-390-light.png'), fullPage: false })

    // B10 详情页：纯 UDP 转发详情页显示「仅 DNS 检查」而非绿色 0 ms
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.goto(`${BASE_URL}/forwards/9901`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('UDP Single (DNS Only)').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('仅 DNS 检查').first().waitFor({ state: 'visible', timeout: 10000 }).catch(() => {})
    const udpDetailText = await page.locator('main').first().innerText()
    const zeroMs = udpDetailText.match(/.{0,40}(?<![\d.])0 ms.{0,20}/)
    const hasDnsOnly = udpDetailText.includes('仅 DNS 检查')
    if (!hasDnsOnly || zeroMs) {
      issues.push(`B10 纯 UDP 转发详情页应显示「仅 DNS 检查」且不得显示「0 ms」：hasDnsOnly=${hasDnsOnly} zeroMs=${zeroMs ? zeroMs[0] : '无'} text=${udpDetailText.slice(0, 600).replace(/\n+/g, ' | ')}`)
    }

    // B15 节点详情页：复用完整 forwardMap，托管的 2 跳转发显示每跳延迟（46ms / 38ms）
    await page.goto(`${BASE_URL}/nodes/${setup.nid2}?tab=inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('Demo GZ -> Demo IX').first().waitFor({ state: 'visible', timeout: 10000 })
    const nodeDetailChain = await page.locator('[data-forward-target-chain]').first().innerText()
    if (!nodeDetailChain.includes('46ms') || !nodeDetailChain.includes('38ms')) {
      issues.push(`B15 节点详情页 2 跳转发期望显示逐跳延迟 46ms 和 38ms，实际：${nodeDetailChain}`)
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page
      .evaluate(
        async ({ forwardIds, nodeIds }) => {
          for (const fid of forwardIds) {
            await fetch(`/api/forwards/${fid}`, {
              method: 'DELETE',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
            }).catch(() => {})
          }
          for (const nid of nodeIds) {
            await fetch(`/api/nodes/${nid}`, {
              method: 'DELETE',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
            }).catch(() => {})
          }
        },
        { forwardIds: createdForwardIds, nodeIds: createdNodeIds },
      )
      .catch(() => {})
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionAgentLogsTab(context) {
  const name = 'interaction:agentlogs-tab-and-sse-cleanup'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []

  // Track EventSource creation & close counts to verify zero SSE leaks on switch/unmount
  await page.addInitScript(() => {
    const NativeES = window.EventSource
    const stats = { active: 0, created: 0, closed: 0, urls: [] }
    window.__esStats = stats
    window.EventSource = class TrackedEventSource extends NativeES {
      constructor(url, init) {
        super(url, init)
        this.__closed = false
        stats.active += 1
        stats.created += 1
        stats.urls.push(String(url))
        window.__lastES = this
      }
      close() {
        if (!this.__closed) {
          this.__closed = true
          stats.active = Math.max(0, stats.active - 1)
          stats.closed += 1
        }
        return super.close()
      }
    }
  })

  try {
    // 1. 打开日志中心 ?tab=agent（默认选中首个在线节点并自动连接 Agent 日志流）
    await page.goto(`${BASE_URL}/logs?tab=agent`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })

    const nodeSelect = page.getByRole('button', { name: '选择服务器' })
    await nodeSelect.waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('实时连接中').waitFor({ state: 'visible', timeout: 15000 })

    // 等待收到至少 1 行真实 Agent 日志（不用 waitForFunction，避免受 CSP default-src 'self' 限制）
    await page.getByText(/显示\s+[1-9]\d*\s*\/\s*[1-9]\d*\s*行/).waitFor({ state: 'visible', timeout: 15000 })
    await page.waitForTimeout(300)

    // 亮色截图（日志中心节点日志标签，含真实 Agent 日志内容）
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'agent-logs-light.png'), fullPage: false })
    // 级别与行数两个下拉框之间必须留有间距（按钮不得撑出外框）
    const levelBox = await page.getByRole('button', { name: '日志级别筛选' }).first().boundingBox()
    const linesBox = await page.getByRole('button', { name: '历史行数' }).first().boundingBox()
    if (!levelBox || !linesBox) {
      issues.push('未找到日志级别或历史行数下拉框')
    } else if (Math.abs(levelBox.y - linesBox.y) < 4 && linesBox.x - (levelBox.x + levelBox.width) < 4) {
      issues.push(`日志级别与历史行数下拉框重叠：间距 ${linesBox.x - (levelBox.x + levelBox.width)}px`)
    }

    const statsAfterOpen = await page.evaluate(() => window.__esStats)
    if (!statsAfterOpen || statsAfterOpen.active !== 1 || statsAfterOpen.created < 1) {
      issues.push(`打开 ?tab=agent 后期望 active EventSource=1，实际: ${JSON.stringify(statsAfterOpen)}`)
    }

    // 2. 切换到「访问日志」，验证 URL 更新且旧 SSE 连接已关闭
    await page.getByRole('tab', { name: '访问日志' }).click()
    await page.waitForURL((u) => u.searchParams.get('source') === 'access', { timeout: 8000 })
    await page.waitForTimeout(300)
    const statsAfterAccess = await page.evaluate(() => window.__esStats)
    if (!statsAfterAccess || statsAfterAccess.active !== 1 || statsAfterAccess.closed < 1) {
      issues.push(`切换访问日志后期望旧 SSE 关闭且 active=1，实际: ${JSON.stringify(statsAfterAccess)}`)
    }

    // 3. 切离到「主控日志」标签，验证所有节点 SSE 连接已彻底关闭（0 泄漏）
    await page.getByRole('tab', { name: '主控日志' }).click()
    await page.waitForURL((u) => u.searchParams.get('tab') === 'master', { timeout: 8000 })
    await page.waitForTimeout(300)
    const statsAfterMaster = await page.evaluate(() => window.__esStats)
    if (!statsAfterMaster || statsAfterMaster.active !== 0) {
      issues.push(`切离节点日志标签后期望 active EventSource=0，实际: ${JSON.stringify(statsAfterMaster)}`)
    }

    // 4. 在节点详情页日志标签点击「在日志中心打开」，验证正确跳回深链
    const nodeId = SEED_IDS.node_id || 1
    await page.goto(`${BASE_URL}/nodes/${nodeId}?tab=logs`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const openLink = page.getByRole('link', { name: '在日志中心打开' })
    await openLink.waitFor({ state: 'visible', timeout: 10000 })
    await openLink.click()
    await page.waitForURL(
      (u) =>
        u.pathname.endsWith('/logs') &&
        u.searchParams.get('tab') === 'agent' &&
        u.searchParams.get('node') === String(nodeId) &&
        u.searchParams.get('source') === 'agent',
      { timeout: 10000 },
    )
    await page.getByText('实时连接中').waitFor({ state: 'visible', timeout: 15000 })
    const statsAfterJump = await page.evaluate(() => window.__esStats)
    if (!statsAfterJump || statsAfterJump.active !== 1) {
      issues.push(`从节点详情跳转日志中心后期望 active EventSource=1，实际: ${JSON.stringify(statsAfterJump)}`)
    }

    // 4b. B08：模拟服务端下发 event: close 断线后，前端按退避策略主动重连并恢复「实时连接中」
    const createdBeforeDrop = statsAfterJump ? statsAfterJump.created : 0
    await page.evaluate(() => {
      const es = window.__lastES
      if (es) {
        es.dispatchEvent(new MessageEvent('close', { data: '{"reason":"node_disconnected"}' }))
      }
    })
    await page.getByText(/断线重连中/).first().waitFor({ state: 'visible', timeout: 4000 })
    await page.getByText('实时连接中').waitFor({ state: 'visible', timeout: 8000 })
    const statsAfterReconnect = await page.evaluate(() => window.__esStats)
    if (!statsAfterReconnect || statsAfterReconnect.created <= createdBeforeDrop || statsAfterReconnect.active !== 1) {
      issues.push(`B08 模拟断线后未按退避自动重连: before=${createdBeforeDrop} after=${JSON.stringify(statsAfterReconnect)}`)
    }

    // 4c. B09：首次连接失败（429 并发上限）时，错误探测不被 effect cleanup 取消且明确展示具体原因
    const logsRoutePattern = '**/api/nodes/*/logs*'
    await page.route(logsRoutePattern, async (route) => {
      await route.fulfill({
        status: 429,
        contentType: 'application/json',
        body: JSON.stringify({ error: { code: 'sse_limit_exceeded', message: 'too many concurrent log streams' } }),
      })
    })
    try {
      await page.getByRole('button', { name: '断开' }).first().click()
      await page.getByRole('button', { name: '开始查看实时日志' }).first().click()
      await page.getByText('连接失败').first().waitFor({ state: 'visible', timeout: 8000 })
      await page.getByText(/当前并发日志流已达上限/).first().waitFor({ state: 'visible', timeout: 8000 })
    } finally {
      await page.unroute(logsRoutePattern).catch(() => {})
    }

    // 5. 触发一次诊断包导出，打开「操作记录」标签，断言中文动作名「导出诊断包」且无任何单元格/徽标溢出，并截亮色图
    await page.evaluate(async () => {
      await fetch('/api/system/diagnostics.zip', { credentials: 'include' }).then((r) => r.arrayBuffer()).catch(() => {})
    })
    await page.goto(`${BASE_URL}/logs?tab=audit`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })
    await page.locator('table tbody tr').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('导出诊断包').first().waitFor({ state: 'visible', timeout: 8000 })
    const auditBodyText = await page.locator('table tbody').innerText()
    if (auditBodyText.includes('system.diagnostics_export')) {
      issues.push('操作记录表不应显示未翻译的原始英文 key system.diagnostics_export')
    }
    const overflowViolations = await page.evaluate(() => {
      const bad = []
      const cells = document.querySelectorAll('table tbody td')
      for (const td of cells) {
        const tdRect = td.getBoundingClientRect()
        if (td.scrollWidth > td.clientWidth + 1) {
          bad.push(`td scrollWidth(${td.scrollWidth}) > clientWidth(${td.clientWidth}): ${td.innerText.slice(0, 40)}`)
        }
        const badge = td.querySelector('span[title]')
        if (badge) {
          const br = badge.getBoundingClientRect()
          if (br.right > tdRect.right + 1 || br.left < tdRect.left - 1) {
            bad.push(`badge rect [${br.left.toFixed(1)}, ${br.right.toFixed(1)}] overflows td [${tdRect.left.toFixed(1)}, ${tdRect.right.toFixed(1)}]: ${badge.textContent}`)
          }
        }
      }
      return bad
    })
    if (overflowViolations.length > 0) {
      issues.push(`操作记录表存在单元格/徽标溢出: ${overflowViolations.slice(0, 3).join('; ')}`)
    }
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'audit-logs-light.png'), fullPage: false })

    // 6. 诊断包导出下拉：测试「脱敏导出（mode=redacted）」与「完整导出（mode=full，需二级确认）」并截亮色图
    const diagTrigger = page.getByRole('button', { name: '下载诊断包' })
    await diagTrigger.waitFor({ state: 'visible', timeout: 8000 })
    await diagTrigger.click()
    const redactedOpt = page.getByRole('menuitem', { name: /脱敏导出/ })
    const fullOpt = page.getByRole('menuitem', { name: /完整导出/ })
    await redactedOpt.waitFor({ state: 'visible', timeout: 5000 })
    await fullOpt.waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'diag-export-light.png'), fullPage: false })

    const redactedRespPromise = page.waitForResponse(
      (r) => r.url().includes('/api/system/diagnostics.zip') && r.url().includes('mode=redacted'),
      { timeout: 15000 },
    )
    await redactedOpt.click()
    const redactedResp = await redactedRespPromise
    if (redactedResp.status() !== 200) {
      issues.push(`脱敏诊断包导出期望 HTTP 200，实际 ${redactedResp.status()}`)
    }
    await page.getByText('脱敏诊断包已开始下载').waitFor({ state: 'visible', timeout: 8000 })

    // 完整导出必须先经过二级确认弹窗（点击菜单项时不得直接发起请求）
    let fullRequestedBeforeConfirm = false
    const onReq = (req) => {
      if (req.url().includes('/api/system/diagnostics.zip') && req.url().includes('mode=full')) {
        fullRequestedBeforeConfirm = true
      }
    }
    page.on('request', onReq)
    await diagTrigger.click()
    await fullOpt.waitFor({ state: 'visible', timeout: 5000 })
    await fullOpt.click()
    const confirmDlg = page.locator('[role="dialog"]').last()
    await confirmDlg.waitFor({ state: 'visible', timeout: 5000 })
    await confirmDlg.getByText(/真实 IP/).waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(200)
    page.off('request', onReq)
    if (fullRequestedBeforeConfirm) {
      issues.push('点击「完整导出」菜单项后未经二级确认就直接发起了 mode=full 请求')
    }

    const fullRespPromise = page.waitForResponse(
      (r) => r.url().includes('/api/system/diagnostics.zip') && r.url().includes('mode=full'),
      { timeout: 15000 },
    )
    await confirmDlg.getByRole('button', { name: '确认完整导出' }).click()
    const fullResp = await fullRespPromise
    if (fullResp.status() !== 200) {
      issues.push(`完整诊断包导出期望 HTTP 200，实际 ${fullResp.status()}`)
    }
    await confirmDlg.waitFor({ state: 'hidden', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionSelectPopInDialog(context) {
  const name = 'interaction:selectpop-portal-flip-and-esc'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  const tempNodeIds = []

  try {
    await page.goto(`${BASE_URL}/routing`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    // 临时创建 6 个节点，确保「适用节点范围」选项数量超过面板高度，覆盖滚动与向上翻转
    for (let i = 1; i <= 6; i += 1) {
      const nid = await page.evaluate(async (idx) => {
        const r = await fetch('/api/nodes', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          body: JSON.stringify({ name: `selectpop-node-${idx}`, address: `10.98.0.${idx}` }),
        })
        if (!r.ok) return 0
        const d = await r.json()
        return d?.node?.id || 0
      }, i)
      if (nid > 0) tempNodeIds.push(nid)
    }

    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const newBtn = page.getByRole('button', { name: '新建出站' }).first()
    await newBtn.waitFor({ state: 'visible', timeout: 10000 })
    await newBtn.click()

    const dialog = page.locator('[role="dialog"]').first()
    await dialog.waitFor({ state: 'visible', timeout: 8000 })
    await dialog.getByRole('button', { name: /自定义直连/ }).first().click()

    const scopeTrigger = dialog
      .locator('label', { hasText: '适用服务器范围' })
      .locator('xpath=following-sibling::div[1]//button[@aria-haspopup="listbox"]')
      .first()
    await scopeTrigger.waitFor({ state: 'visible', timeout: 8000 })

    // 1. 1440x900 视口：打开下拉框，断言 Portal 挂在 body、完全在视口内、宽度 >= 触发器宽度、无障碍属性完整
    await scopeTrigger.click()
    const listbox = page.locator('body > [role="listbox"]').first()
    try {
      await listbox.waitFor({ state: 'visible', timeout: 5000 })
    } catch (waitErr) {
      const dbg = await page.evaluate(() => {
        const dlg = document.querySelector('[role="dialog"]')
        const lbs = Array.from(document.querySelectorAll('[role="listbox"]')).map((el) => ({
          parent: el.parentElement?.tagName,
          id: el.id,
          style: el.getAttribute('style'),
          vis: getComputedStyle(el).visibility,
          disp: getComputedStyle(el).display,
          rect: el.getBoundingClientRect(),
        }))
        const btns = dlg
          ? Array.from(dlg.querySelectorAll('button[aria-haspopup="listbox"]')).map((b) => ({
              text: (b.textContent || '').trim(),
              expanded: b.getAttribute('aria-expanded'),
              controls: b.getAttribute('aria-controls'),
              disabled: b.hasAttribute('disabled'),
            }))
          : []
        return { lbs, btns }
      })
      throw new Error(`${waitErr.message} | dbg=${JSON.stringify(dbg)}`)
    }
    await page.waitForTimeout(100)

    const downCheck = await page.evaluate(() => {
      const lb = document.querySelector('body > [role="listbox"]')
      const dlg = document.querySelector('[role="dialog"]')
      if (!lb || !dlg) return { ok: false, reason: 'missing listbox or dialog' }
      const ctrlId = lb.id
      const trig = dlg.querySelector(`button[aria-controls="${ctrlId}"]`)
      if (!trig) return { ok: false, reason: `missing trigger with aria-controls=${ctrlId}` }
      const lr = lb.getBoundingClientRect()
      const tr = trig.getBoundingClientRect()
      const inVp =
        lr.top >= 0 && lr.bottom <= window.innerHeight && lr.left >= 0 && lr.right <= window.innerWidth
      const widthOk = lr.width >= tr.width - 1
      const expanded = trig.getAttribute('aria-expanded') === 'true'
      return {
        ok: inVp && widthOk && expanded,
        side: lb.getAttribute('data-side'),
        inVp,
        widthOk,
        expanded,
        lr: { top: lr.top, bottom: lr.bottom, left: lr.left, right: lr.right, width: lr.width, height: lr.height },
        tr: { top: tr.top, bottom: tr.bottom, width: tr.width },
        vh: window.innerHeight,
      }
    })
    if (!downCheck.ok) {
      issues.push(`向下展开几何/无障碍校验失败: ${JSON.stringify(downCheck)}`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'selectpop-down-light.png'), fullPage: false })

    // 2. 滚动到最后一项并点击选中，随后重新打开断言当前选中项已滚动到可见位置
    const lastOpt = listbox.locator('[role="option"]').last()
    const lastOptText = ((await lastOpt.innerText()) || '').trim().split('\n')[0].trim()
    await lastOpt.scrollIntoViewIfNeeded()
    await lastOpt.click()
    await listbox.waitFor({ state: 'hidden', timeout: 5000 })

    const triggerTextAfter = ((await scopeTrigger.innerText()) || '').trim()
    if (!triggerTextAfter.includes(lastOptText)) {
      issues.push(`点击末尾选项后触发器未更新：got=${JSON.stringify(triggerTextAfter)} want含=${JSON.stringify(lastOptText)}`)
    }

    await scopeTrigger.click()
    await listbox.waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(100)
    const selVisible = await page.evaluate(() => {
      const lb = document.querySelector('body > [role="listbox"]')
      const sel = lb?.querySelector('[role="option"][aria-selected="true"]')
      if (!lb || !sel) return false
      const lr = lb.getBoundingClientRect()
      const sr = sel.getBoundingClientRect()
      return sr.top >= lr.top - 2 && sr.bottom <= lr.bottom + 2
    })
    if (!selVisible) {
      issues.push('重新打开多选项下拉框后，当前选中项未滚动到可见区域')
    }

    // 3. 在 Dialog 内按 Escape，只关下拉框，不关弹窗
    await page.keyboard.press('Escape')
    await listbox.waitFor({ state: 'hidden', timeout: 5000 })
    if ((await dialog.count()) === 0 || !(await dialog.isVisible())) {
      issues.push('Dialog 内按 Escape 后误关闭了弹窗')
    }

    // 4. 较矮视口（1280x720）且触发器靠下时，断言面板向上翻转展开且完全在视口内
    await page.setViewportSize({ width: 1280, height: 720 })
    await page.evaluate(() => {
      // 在弹窗内容滚动区底部留出定位空间，并将触发器定位到下半屏
      const dlg = document.querySelector('[role="dialog"]')
      if (!dlg) return
      const body = dlg.querySelector('.overflow-y-auto')
      if (body) body.scrollTop = 0
    })
    // 若 1280x720 下触发器上方空间仍小于下方空间，微调视口高度至 1280x620 模拟靠下触发器
    const trigPos720 = await scopeTrigger.boundingBox()
    if (trigPos720 && 720 - (trigPos720.y + trigPos720.height) >= 260) {
      await page.setViewportSize({ width: 1280, height: Math.max(520, Math.ceil(trigPos720.y + trigPos720.height + 110)) })
    }
    await scopeTrigger.click()
    await listbox.waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(120)

    const upCheck = await page.evaluate(() => {
      const lb = document.querySelector('body > [role="listbox"]')
      const dlg = document.querySelector('[role="dialog"]')
      if (!lb || !dlg) return { ok: false, reason: 'missing listbox or dialog' }
      const trig = dlg.querySelector(`button[aria-controls="${lb.id}"]`)
      if (!trig) return { ok: false, reason: 'missing trigger' }
      const lr = lb.getBoundingClientRect()
      const tr = trig.getBoundingClientRect()
      const side = lb.getAttribute('data-side')
      const inVp = lr.top >= 0 && lr.bottom <= window.innerHeight && lr.left >= 0 && lr.right <= window.innerWidth
      const aboveTrigger = lr.bottom <= tr.top + 1
      return { ok: side === 'top' && inVp && aboveTrigger, side, inVp, aboveTrigger, lr, tr, vh: window.innerHeight }
    })
    if (!upCheck.ok) {
      issues.push(`较矮视口向上翻转校验失败: ${JSON.stringify(upCheck)}`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'selectpop-up-light.png'), fullPage: false })

    // 5. 暗色模式截图
    await page.evaluate(() => {
      document.documentElement.classList.add('dark')
    })
    await page.waitForTimeout(100)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'selectpop-dark.png'), fullPage: false })
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    await page.keyboard.press('Escape')
    await page.keyboard.press('Escape')

    // 5b. 带搜索的下拉框（弹窗内）：/nodes -> 添加节点 -> 地区选择器，验证 Portal、搜索框自动聚焦、过滤、Esc 只关下拉不关弹窗
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const addNodeBtn = page.getByRole('button', { name: /新建服务器/ }).first()
    if ((await addNodeBtn.count()) > 0) {
      await addNodeBtn.click()
      const nodeDlg = page.locator('[role="dialog"]').first()
      await nodeDlg.waitFor({ state: 'visible', timeout: 8000 })
      const regionTrigger = nodeDlg.locator('button[aria-haspopup="listbox"]').first()
      await regionTrigger.waitFor({ state: 'visible', timeout: 5000 })
      await regionTrigger.click()
      const regionMenu = page.locator('body > [role="listbox"], body > div:has(> [role="listbox"])').last()
      await regionMenu.waitFor({ state: 'visible', timeout: 5000 })
      await page.waitForTimeout(100)
      const searchCheck = await regionMenu.evaluate((el) => {
        const inp = el.querySelector('input[type="text"]')
        if (!inp) return { ok: false, reason: 'missing search input in portal' }
        const focused = document.activeElement === inp
        const r = inp.getBoundingClientRect()
        const inVp = r.top >= 0 && r.bottom <= window.innerHeight && r.left >= 0 && r.right <= window.innerWidth
        return { ok: focused && inVp, focused, inVp }
      })
      if (!searchCheck.ok) {
        issues.push(`弹窗内可搜索下拉框校验失败: ${JSON.stringify(searchCheck)}`)
      }
      await page.keyboard.type('日本')
      await page.waitForTimeout(100)
      const jpOpt = page.locator('body [role="option"]', { hasText: '日本' }).first()
      if ((await jpOpt.count()) === 0) {
        issues.push('弹窗内可搜索下拉框输入「日本」后未出现匹配项')
      }
      await page.keyboard.press('Escape')
      await page.waitForTimeout(100)
      if ((await nodeDlg.count()) === 0 || !(await nodeDlg.isVisible())) {
        issues.push('弹窗内可搜索下拉框按 Escape 后误关闭了弹窗')
      }
      // 再次打开并选中日本
      await regionTrigger.click()
      await page.waitForTimeout(100)
      await page.keyboard.type('JP')
      await page.waitForTimeout(100)
      const jpOpt2 = page.locator('body [role="option"]', { hasText: 'JP' }).first()
      if ((await jpOpt2.count()) > 0) {
        await jpOpt2.click()
        const txt = ((await regionTrigger.innerText()) || '').trim()
        if (!txt.includes('JP') && !txt.includes('日本')) {
          issues.push(`可搜索下拉框点击「JP」后触发器未更新: got=${JSON.stringify(txt)}`)
        }
      }
      await page.keyboard.press('Escape')
    }

    // 6. 流量明细 -> 网速峰值页：1280px 下截图并校验「入站 / 节点」等列为单行不换行（whitespace-nowrap）
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.goto(`${BASE_URL}/traffic`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const peaksTab = page.getByRole('tab', { name: /网速峰值/ }).first()
    await peaksTab.waitFor({ state: 'visible', timeout: 10000 })
    await peaksTab.click()
    await page.waitForTimeout(500)
    const wrapIssues = await page.evaluate(() => {
      const bad = []
      document.querySelectorAll('table tbody tr').forEach((tr) => {
        const cells = tr.querySelectorAll('td')
        if (cells.length < 4) return
        const cell = cells[1]
        const cs = window.getComputedStyle(cell)
        if (cs.whiteSpace !== 'nowrap') {
          bad.push(`td[1] whiteSpace=${cs.whiteSpace} text=${(cell.textContent || '').trim()}`)
        }
      })
      return bad
    })
    if (wrapIssues.length > 0) {
      issues.push(`网速峰值表格存在非 nowrap 单元格: ${wrapIssues.join('; ')}`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'traffic-peaks-1280.png'), fullPage: false })

    // 7. 证书库域名列首个域名显示 + 操作列不溢出卡片（1440 & 1280 截图）+ 全站列表页 1440/1280/1024 表格溢出巡检
    let tempCertId = 0
    try {
      tempCertId = await page.evaluate(async () => {
        const r = await fetch('/api/certificates/selfsigned', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          body: JSON.stringify({
            name: 'example.net',
            domains: ['*.example.net', 'example.net'],
            days: 365,
          }),
        })
        if (!r.ok) return 0
        const d = await r.json()
        return d?.id || d?.certificate?.id || 0
      })

      await page.setViewportSize({ width: 1440, height: 900 })
      await page.goto(`${BASE_URL}/certificates`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(page)
      await page.locator('table tbody tr', { hasText: 'example.net' }).first().waitFor({ state: 'visible', timeout: 10000 })
      await page.waitForTimeout(150)

      const certCheck = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('table tbody tr'))
        const target = rows.find((tr) => (tr.textContent || '').includes('example.net'))
        if (!target) return { ok: false, reason: '未找到 example.net 证书行' }
        const cells = target.querySelectorAll('td')
        if (cells.length < 7) return { ok: false, reason: `列数不足: ${cells.length}` }
        const domainCell = cells[1]
        const domainSpan = domainCell.querySelector('span')
        const domainText = (domainSpan?.textContent || '').trim()
        const domainW = domainSpan ? domainSpan.getBoundingClientRect().width : 0
        const hasPlus = (domainCell.textContent || '').includes('+1')
        const card = target.closest('[class*="rounded-"]')
        const cardRight = card ? card.getBoundingClientRect().right : window.innerWidth
        const btns = Array.from(cells[cells.length - 1].querySelectorAll('button'))
        const overflowBtns = btns.filter((b) => b.getBoundingClientRect().right > cardRight + 1.5)
        return {
          ok: domainText === '*.example.net' && domainW > 40 && hasPlus && overflowBtns.length === 0,
          domainText,
          domainW,
          hasPlus,
          overflowBtnCount: overflowBtns.length,
          cardRight,
        }
      })
      if (!certCheck.ok) {
        issues.push(`证书库域名列/操作列校验失败: ${JSON.stringify(certCheck)}`)
      }
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'certificates-1440.png'), fullPage: false })

      await page.setViewportSize({ width: 1280, height: 800 })
      await page.waitForTimeout(200)
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'certificates-1280.png'), fullPage: false })

      // 全站列表页在 1440 / 1280 / 1024 下校验表格内容不溢出所属卡片
      const tableRoutes = [
        '/nodes',
        '/users',
        '/plans',
        '/sub-nodes',
        '/inbounds',
        '/forwards',
        '/certificates',
        '/routing',
        '/access-rules',
      ]
      for (const route of tableRoutes) {
        await page.goto(`${BASE_URL}${route}`, { waitUntil: 'load', timeout: 25000 })
        await waitForPageReady(page)
        for (const w of [1440, 1280, 1024]) {
          await page.setViewportSize({ width: w, height: 800 })
          await page.waitForTimeout(80)
          const ov = await page.evaluate(() => {
            const errs = []
            document.querySelectorAll('table').forEach((tbl) => {
              const rect = tbl.getBoundingClientRect()
              if (rect.width === 0 || rect.height === 0) return
              const scrollWrap = tbl.closest('[data-allow-h-scroll], .overflow-x-auto')
              const card = (scrollWrap || tbl).closest('.rounded-\\[12px\\], .rounded-\\[14px\\], .border.bg-card')
              if (!card) return
              const cardRect = card.getBoundingClientRect()
              const boundRight = scrollWrap ? Math.min(scrollWrap.getBoundingClientRect().right, cardRect.right) : cardRect.right
              if (scrollWrap && scrollWrap.getBoundingClientRect().right > cardRect.right + 2) {
                errs.push(`scrollWrap overflows card (${scrollWrap.getBoundingClientRect().right} > ${cardRect.right})`)
              }
              // 若未发生内部横向滚动（整表可见），所有可见单元格及按钮不得超出卡片右边界
              if (!scrollWrap || tbl.scrollWidth <= scrollWrap.clientWidth + 1) {
                tbl.querySelectorAll('tbody td button').forEach((btn) => {
                  const br = btn.getBoundingClientRect()
                  if (br.width > 0 && br.right > boundRight + 2) {
                    errs.push(`button "${(btn.textContent || btn.getAttribute('aria-label') || '').trim()}" right=${Math.round(br.right)} > cardRight=${Math.round(boundRight)}`)
                  }
                })
              }
            })
            return errs
          })
          if (ov.length > 0) {
            issues.push(`${route}@${w}px 表格溢出卡片: ${ov.slice(0, 3).join('; ')}`)
          }
        }
      }
    } finally {
      if (tempCertId > 0) {
        await page
          .evaluate(async (id) => {
            await fetch(`/api/certificates/${id}`, {
              method: 'DELETE',
              headers: { 'X-ZProxy-Request': '1' },
            }).catch(() => {})
          }, tempCertId)
          .catch(() => {})
      }
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    for (const nid of tempNodeIds) {
      await page
        .evaluate(async (id) => {
          await fetch(`/api/nodes/${id}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, nid)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionCFIPsSettings(authCtx) {
  const name = 'interaction:cfips-settings'
  const issues = []
  const page = await authCtx.newPage()
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('zproxy-theme', 'light')
      } catch {
        // ignore
      }
    })
    await page.goto(`${BASE_URL}/settings`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const cfSection = page.locator('[data-testid="cloudflare-trusted-proxies-section"]')
    await cfSection.waitFor({ state: 'visible', timeout: 8000 })
    await cfSection.scrollIntoViewIfNeeded()

    const beforeText = await cfSection.innerText()
    if (!beforeText.includes('信任 Cloudflare 回源')) {
      issues.push('missing Cloudflare section heading')
    }
    if (!beforeText.includes('内置列表') && !beforeText.includes('在线更新')) {
      issues.push(`missing Cloudflare source badge: ${beforeText}`)
    }
    if (!/共 \d+ 段/.test(beforeText)) {
      issues.push(`missing Cloudflare CIDR count: ${beforeText}`)
    }
    if (!beforeText.includes('上次检查：') || !beforeText.includes('上次变更：')) {
      issues.push(`missing last_checked / last_changed labels: ${beforeText}`)
    }

    const updateBtn = cfSection.getByRole('button', { name: '立即更新' })
    await updateBtn.waitFor({ state: 'visible', timeout: 5000 })
    const [updResp] = await Promise.all([
      page.waitForResponse(
        (res) => res.url().includes('/api/settings/cloudflare-ips/update') && res.request().method() === 'POST',
        { timeout: 25000 },
      ),
      updateBtn.click(),
    ])
    if (updResp.status() !== 200) {
      const body = await updResp.text().catch(() => '')
      issues.push(`POST /api/settings/cloudflare-ips/update returned HTTP ${updResp.status()}: ${body}`)
    } else {
      await cfSection.getByText('在线更新', { exact: true }).waitFor({ state: 'visible', timeout: 8000 })
      const afterText = await cfSection.innerText()
      if (afterText.includes('上次检查：未检查')) {
        issues.push('expected 上次检查 to be populated after manual update')
      }
    }

    await cfSection.getByRole('button', { name: /查看 Cloudflare 官方回源网段/ }).click()
    await cfSection.getByText('104.16.0.0/13').waitFor({ state: 'visible', timeout: 5000 })
    await cfSection.getByText('2400:cb00::/32').waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(250)
    await cfSection.screenshot({ path: path.join(SCREENSHOT_DIR, 'cfips-settings-light.png') })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionExtSub(browser, authCtx) {
  const name = 'interaction:extsub-portal-and-admin'
  const issues = []
  const adminPage = await authCtx.newPage()
  const portalCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const portalPage = await portalCtx.newPage()
  adminPage.on('pageerror', (e) => issues.push(`admin pageerror: ${e.message}`))
  portalPage.on('pageerror', (e) => issues.push(`portal pageerror: ${e.message}`))

  const uid = SEED_IDS.user_id ?? SEED_IDS.userId ?? 1
  const setGlobalExtSub = async (enabled) => {
    await adminPage.evaluate(async (flag) => {
      await fetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({ portal_ext_sources_enabled: flag }),
      })
    }, enabled)
  }

  try {
    // 0. 准备：确保 ui-user-1 开启门户登录且全局开关先处于默认关闭状态
    await adminPage.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(adminPage)
    await adminPage.evaluate(async (userId) => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
      await fetch(`/api/users/${userId}/portal`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({ login_enabled: true, password: 'uiuserpass123' }),
      })
      await fetch(`/api/users/${userId}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({ ext_sources_allowed: 'inherit' }),
      })
    }, uid)
    await setGlobalExtSub(false)

    // 1. 登录门户，进入「外部订阅」标签，验证功能未开启提示与 390px 无溢出
    await portalPage.goto(`${BASE_URL}/portal`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(portalPage)
    await portalPage.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })
    if (await portalPage.locator('#portal-username').isVisible().catch(() => false)) {
      await portalPage.locator('#portal-username').fill('ui-user-1')
      await portalPage.locator('#portal-password').fill('uiuserpass123')
      await portalPage.locator('button[type="submit"]').click()
    }
    await portalPage.getByRole('button', { name: '外部订阅' }).first().waitFor({ state: 'visible', timeout: 12000 })
    await portalPage.getByRole('button', { name: '外部订阅' }).first().click()
    await portalPage.getByText('外部订阅合并功能未开启').first().waitFor({ state: 'visible', timeout: 10000 })
    await portalPage.waitForTimeout(200)
    await portalPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'extsub-disabled-light.png'), fullPage: false })

    // 2. 管理端设置「订阅」页开启全局开关并保存
    await adminPage.goto(`${BASE_URL}/settings?tab=subscription`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(adminPage)
    await adminPage.getByText('门户外部订阅合并').first().waitFor({ state: 'visible', timeout: 10000 })
    const globalSwitch = adminPage.getByRole('switch', { name: '开启门户外部订阅合并' }).first()
    if ((await globalSwitch.getAttribute('aria-checked')) !== 'true') {
      await globalSwitch.click()
    }
    await adminPage.getByRole('button', { name: '保存外部订阅设置' }).click()
    await adminPage.getByText('已全局开启').first().waitFor({ state: 'visible', timeout: 8000 })
    await adminPage.waitForTimeout(250)
    await adminPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'extsub-admin-settings-light.png'), fullPage: false })

    // 3. 门户刷新外部订阅页：打开添加弹窗 -> 手动粘贴节点 -> 高级选项 -> 预览解析结果 -> 保存
    await portalPage.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(portalPage)
    await portalPage.getByRole('button', { name: /添加外部来源|添加第一个外部来源/ }).first().waitFor({ state: 'visible', timeout: 10000 })
    await portalPage.getByRole('button', { name: /添加外部来源|添加第一个外部来源/ }).first().click()

    const dlg = portalPage.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    // 校验「来源名称」输入框与右侧「状态」行内开关顶底严格对齐（亮色 + 暗色）
    const alignCreate = await portalPage.evaluate(() => {
      const inp = document.querySelector('#ext-src-name')
      const box = document.querySelector('[data-ext-toggle-box="enabled"]')
      if (!inp || !box) return { ok: false, reason: 'missing input or toggle box' }
      const ir = inp.getBoundingClientRect()
      const br = box.getBoundingClientRect()
      return {
        ok: Math.abs(ir.top - br.top) <= 1.5 && Math.abs(ir.bottom - br.bottom) <= 1.5,
        topDiff: Math.abs(ir.top - br.top),
        bottomDiff: Math.abs(ir.bottom - br.bottom),
        ir: { top: ir.top, bottom: ir.bottom, height: ir.height },
        br: { top: br.top, bottom: br.bottom, height: br.height },
      }
    })
    if (!alignCreate.ok) {
      issues.push(`添加外部来源弹窗「来源名称」与「状态」开关未对齐: ${JSON.stringify(alignCreate)}`)
    }
    await portalPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'extsub-form-align-light.png'), fullPage: false })
    await portalPage.evaluate(() => document.documentElement.classList.add('dark'))
    await portalPage.waitForTimeout(100)
    await portalPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'extsub-form-align-dark.png'), fullPage: false })
    await portalPage.evaluate(() => document.documentElement.classList.remove('dark'))

    await dlg.getByRole('button', { name: '手动粘贴节点' }).click()
    await dlg.locator('#ext-src-name').fill('我的备用节点')
    const sampleNodes = [
      '// 混合 Surge 与 URI 示例',
      '🇲🇴 Demo GZ -> Demo MO | Snell = snell, 203.0.113.9, 50004, psk = 0123456789abcdef0123456789abcdef, version = 5',
      'ss://YWVzLTI1Ni1nY206dGVzdHBhc3N3b3Jk@198.51.100.1:8388#HK-SS-01',
      'trojan://secretpass@198.51.100.2:443?sni=example.com#JP-Trojan-02',
      'tuic://uuid:pass@198.51.100.3:443#Unsupported-TUIC',
    ].join('\n')
    await dlg.locator('#ext-src-content').fill(sampleNodes)

    // 展开高级处理选项，填写前缀
    await dlg.getByRole('button', { name: /高级处理选项/ }).click()
    await dlg.locator('#ext-opt-prefix').fill('[EXT] ')

    // 预览解析结果
    await dlg.getByRole('button', { name: '预览解析结果' }).click()
    await dlg.getByText('识别 3 个，跳过 1 行').first().waitFor({ state: 'visible', timeout: 10000 })
    await dlg.getByText('[EXT] 🇲🇴 Demo GZ -> Demo MO | Snell').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText('[EXT] HK-SS-01').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText('[EXT] JP-Trojan-02').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText(/跳过\s*1/).first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText('解析预览结果').first().scrollIntoViewIfNeeded()
    await portalPage.waitForTimeout(200)
    await portalPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'extsub-edit-preview-light.png'), fullPage: false })

    // 保存添加
    await dlg.getByRole('button', { name: '添加来源' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 4. 验证门户列表展示 + 开启「合并到我的订阅」+ 截图 + 390px 移动端无溢出
    await portalPage.getByText('我的备用节点').first().waitFor({ state: 'visible', timeout: 10000 })
    const mergeSwitch = portalPage.getByRole('switch', { name: '合并到我的订阅' }).first()
    if ((await mergeSwitch.getAttribute('aria-checked')) !== 'true') {
      await mergeSwitch.click()
      await portalPage.getByText('已开启合并').first().waitFor({ state: 'visible', timeout: 8000 })
    }
    await portalPage.waitForTimeout(250)
    await portalPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'extsub-portal-list-light.png'), fullPage: false })

    // 检查 390px 移动端无横向溢出
    await portalPage.setViewportSize({ width: 390, height: 844 })
    await portalPage.waitForTimeout(250)
    const mobOverflow = await portalPage.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (mobOverflow > 2) {
      issues.push(`extsub 门户 390px 存在横向溢出: +${mobOverflow}px`)
    }
    await portalPage.setViewportSize({ width: 1440, height: 900 })

    // 4b. 编辑模式校验「来源名称」与「状态」开关对齐 + 390px 移动端弹窗无溢出
    await portalPage.getByRole('button', { name: '编辑' }).first().click()
    const editExtDlg = portalPage.locator('[role="dialog"]').first()
    await editExtDlg.waitFor({ state: 'visible', timeout: 8000 })
    await editExtDlg.locator('#ext-src-name').waitFor({ state: 'visible', timeout: 8000 })
    const alignEdit = await portalPage.evaluate(() => {
      const inp = document.querySelector('#ext-src-name')
      const box = document.querySelector('[data-ext-toggle-box="enabled"]')
      if (!inp || !box) return { ok: false, reason: 'missing input or toggle box in edit mode' }
      const ir = inp.getBoundingClientRect()
      const br = box.getBoundingClientRect()
      return {
        ok: Math.abs(ir.top - br.top) <= 1.5 && Math.abs(ir.bottom - br.bottom) <= 1.5,
        topDiff: Math.abs(ir.top - br.top),
        bottomDiff: Math.abs(ir.bottom - br.bottom),
      }
    })
    if (!alignEdit.ok) {
      issues.push(`编辑外部来源弹窗「来源名称」与「状态」开关未对齐: ${JSON.stringify(alignEdit)}`)
    }
    await portalPage.setViewportSize({ width: 390, height: 844 })
    await portalPage.waitForTimeout(200)
    const editMobOverflow = await portalPage.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (editMobOverflow > 2) {
      issues.push(`编辑外部来源弹窗 390px 存在横向溢出: +${editMobOverflow}px`)
    }
    await portalPage.setViewportSize({ width: 1440, height: 900 })
    await editExtDlg.getByRole('button', { name: '取消' }).click()
    await editExtDlg.waitFor({ state: 'hidden', timeout: 5000 })

    // 4.5 SUBORDER：在门户「订阅」页打开节点排序弹窗 -> 调整顺序 -> 1440/390 亮色截图 -> 保存 -> 重开校验 -> 恢复默认
    await portalPage.getByRole('button', { name: '订阅', exact: true }).first().click()
    await portalPage.getByRole('button', { name: '节点排序' }).first().waitFor({ state: 'visible', timeout: 10000 })
    await portalPage.getByRole('button', { name: '节点排序' }).first().click()
    const orderDlg = portalPage.locator('[role="dialog"]').last()
    await orderDlg.getByText('调整订阅节点顺序').first().waitFor({ state: 'visible', timeout: 10000 })
    await orderDlg.getByTestId('sub-order-list').waitFor({ state: 'visible', timeout: 10000 })
    // 通过搜索定位外部节点 [EXT] JP-Trojan-02（同时验证搜索过滤与大列表虚拟滚动），置顶后清空搜索查看混排效果
    const searchInput = orderDlg.getByLabel('搜索订阅节点')
    await searchInput.fill('JP-Trojan-02')
    const topBtn = orderDlg.getByRole('button', { name: '置顶 [EXT] JP-Trojan-02' }).first()
    await topBtn.waitFor({ state: 'visible', timeout: 8000 })
    await topBtn.click()
    await orderDlg.getByRole('button', { name: '清除搜索' }).click()
    await portalPage.waitForTimeout(250)
    await portalPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'suborder-dialog-light.png'), fullPage: false })

    // 390px 移动端截图与无横向溢出校验
    await portalPage.setViewportSize({ width: 390, height: 844 })
    await portalPage.waitForTimeout(250)
    const ordMobOverflow = await portalPage.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (ordMobOverflow > 2) {
      issues.push(`suborder 排序弹窗 390px 存在横向溢出: +${ordMobOverflow}px`)
    }
    await portalPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'suborder-dialog-390-light.png'), fullPage: false })
    await portalPage.setViewportSize({ width: 1440, height: 900 })
    await portalPage.waitForTimeout(150)

    // 保存并重开验证顺序保持
    await orderDlg.getByRole('button', { name: '保存顺序' }).click()
    await orderDlg.waitFor({ state: 'hidden', timeout: 10000 })
    await portalPage.getByText('已自定义顺序').first().waitFor({ state: 'visible', timeout: 8000 })
    await portalPage.getByRole('button', { name: '节点排序' }).first().click()
    const orderDlg2 = portalPage.locator('[role="dialog"]').last()
    await orderDlg2.getByTestId('sub-order-list').waitFor({ state: 'visible', timeout: 10000 })
    const firstRowText = await orderDlg2.getByTestId('sub-order-list').locator('span.truncate.font-medium').first().textContent()
    if (!firstRowText || !firstRowText.includes('[EXT] JP-Trojan-02')) {
      issues.push(`suborder 重开后首位节点不正确: ${firstRowText}`)
    }
    // 恢复默认顺序
    await orderDlg2.getByRole('button', { name: '恢复默认' }).click()
    const resetConfirm = portalPage.getByRole('dialog', { name: '恢复默认节点顺序' })
    await resetConfirm.waitFor({ state: 'visible', timeout: 5000 })
    await resetConfirm.getByRole('button', { name: '确认恢复默认' }).click()
    await resetConfirm.waitFor({ state: 'hidden', timeout: 8000 })
    await orderDlg2.getByRole('button', { name: '取消' }).click()
    await orderDlg2.waitFor({ state: 'hidden', timeout: 8000 })
    await portalPage.getByRole('button', { name: '外部订阅' }).first().click()
    await portalPage.getByText('我的备用节点').first().waitFor({ state: 'visible', timeout: 10000 })

    // EXTNODE：真实删除一个节点，再从已移除列表恢复，来源本身始终保留。
    await portalPage.getByRole('button', { name: '节点', exact: true }).first().click()
    const extNodes = portalPage.getByRole('dialog', { name: /解析节点预览/ })
    await extNodes.getByRole('button', { name: '删除', exact: true }).first().click({ timeout: 10000 })
    await portalPage.getByRole('dialog', { name: /删除 1 个节点/ }).getByRole('button', { name: '确认删除' }).click()
    await extNodes.getByRole('button', { name: /已移除 1 个/ }).click({ timeout: 10000 })
    await extNodes.getByRole('button', { name: '恢复', exact: true }).click()
    await extNodes.getByRole('button', { name: /已移除 0 个/ }).waitFor({ timeout: 10000 })
    await extNodes.getByText(/有效 3 个/).first().waitFor({ timeout: 10000 })
    await extNodes.getByRole('button', { name: '关闭', exact: true }).last().click()
    await extNodes.waitFor({ state: 'hidden', timeout: 8000 })

    // 5. 管理端用户详情「订阅与凭据」页查看「外部订阅（只读）」卡片并测试权限切换
    await adminPage.goto(`${BASE_URL}/users/${uid}?tab=credentials`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(adminPage)
    await adminPage.getByText('外部订阅（只读）').first().waitFor({ state: 'visible', timeout: 10000 })
    await adminPage.getByText('我的备用节点').first().waitFor({ state: 'visible', timeout: 10000 })
    const extCard = adminPage.locator('div', { hasText: '外部订阅（只读）' }).filter({ hasText: '我的备用节点' }).last()
    await extCard.scrollIntoViewIfNeeded()
    await adminPage.waitForTimeout(200)
    await adminPage.screenshot({ path: path.join(SCREENSHOT_DIR, 'extsub-admin-user-light.png'), fullPage: false })

    // 6. 清理：门户删除测试来源
    await portalPage.getByRole('button', { name: '删除来源 我的备用节点' }).first().click()
    const confirmDlg = portalPage.locator('[role="dialog"]').last()
    await confirmDlg.waitFor({ state: 'visible', timeout: 5000 })
    await confirmDlg.getByRole('button', { name: '确认删除' }).click()
    await confirmDlg.waitFor({ state: 'hidden', timeout: 8000 })
    await portalPage.getByText('还没有外部订阅来源').first().waitFor({ state: 'visible', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await setGlobalExtSub(false).catch(() => {})
    await portalCtx.close().catch(() => {})
    await adminPage.close().catch(() => {})
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionUserAssignedSubNodes(context) {
  const name = 'interaction:usernodes-assigned-subnodes-layout'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const uid = SEED_IDS.user_id ?? SEED_IDS.userId ?? 1
  let origPlanId = 0
  let origPlanSubNodeIDs = null
  try {
    await page.goto(`${BASE_URL}/users/${uid}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 确保该用户同时有直连和中转订阅节点（若当前套餐仅勾选直连，则临时勾选一个现有中转订阅节点并在 finally 还原）
    const prep = await page.evaluate(async (userId) => {
      const uRes = await fetch(`/api/users/${userId}/sub-nodes`).then((r) => r.json())
      let userSNs = uRes.sub_nodes || []
      const hasDirect = userSNs.some((x) => x.kind === 'direct')
      let hasRelay = userSNs.some((x) => x.kind === 'relay')
      let patchedPlanId = 0
      let prevSubNodeIDs = null
      if (!hasRelay) {
        const allRes = await fetch('/api/sub-nodes').then((r) => r.json())
        const relaySN = (allRes.sub_nodes || []).find((x) => x.kind === 'relay' && x.visible)
        const plansRes = await fetch(`/api/users/${userId}`).then((r) => r.json())
        const activePlan = (plansRes.plans || []).find((p) => p.status === 'active')
        if (relaySN && activePlan) {
          const pDetail = await fetch(`/api/plans/${activePlan.plan_id}`).then((r) => r.json())
          prevSubNodeIDs = Array.isArray(pDetail.sub_node_ids) ? pDetail.sub_node_ids : []
          if (!prevSubNodeIDs.includes(relaySN.id)) {
            const nextIDs = [...prevSubNodeIDs, relaySN.id]
            const putResp = await fetch(`/api/plans/${activePlan.plan_id}`, {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
              body: JSON.stringify({ sub_node_ids: nextIDs }),
            })
            if (putResp.ok) {
              patchedPlanId = activePlan.plan_id
              const uRes2 = await fetch(`/api/users/${userId}/sub-nodes`).then((r) => r.json())
              userSNs = uRes2.sub_nodes || []
              hasRelay = userSNs.some((x) => x.kind === 'relay')
            }
          }
        }
      }
      const relaySample = userSNs.find((x) => x.kind === 'relay') || null
      return { hasDirect, hasRelay, relaySample, patchedPlanId, prevSubNodeIDs }
    }, uid)

    origPlanId = prep.patchedPlanId || 0
    origPlanSubNodeIDs = prep.prevSubNodeIDs || null

    if (origPlanId) {
      await page.reload({ waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(page)
    }

    // 1. 亮色 1440px
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })
    const list = page.getByTestId('user-assigned-sub-nodes')
    await list.waitFor({ state: 'visible', timeout: 10000 })

    const directCount = await list.locator('[data-kind="direct"]').count()
    const relayCount = await list.locator('[data-kind="relay"]').count()
    if (directCount === 0) issues.push('未找到直连订阅节点行')
    if (relayCount === 0) issues.push('未找到中转订阅节点行')

    // 断言中转行显示 display_name，且不含旧文案「经 」「转发端口：」「（独占）」
    if (prep.relaySample) {
      const expectedName = prep.relaySample.display_name || prep.relaySample.default_name
      const relayRow = list.locator(`[data-testid="user-sub-node-row-${prep.relaySample.id}"]`)
      const relayText = (await relayRow.textContent()) || ''
      if (expectedName && !relayText.includes(expectedName)) {
        issues.push(`中转行未显示 display_name(${expectedName})，实际文本: ${relayText}`)
      }
      if (relayText.includes('转发端口：') || relayText.includes('（独占）')) {
        issues.push(`中转行仍包含旧格式文案: ${relayText}`)
      }
    }

    // 滚动到首个中转行居中位置，确保直连与中转行同时出现在视口内
    const scrollAnchor = relayCount > 0 ? list.locator('[data-kind="relay"]').first() : list
    await scrollAnchor.evaluate((el) => el.scrollIntoView({ block: 'center', behavior: 'instant' }))
    await page.waitForTimeout(200)

    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'usernodes-light-1440.png'), fullPage: false })

    // 2. 暗色 1440px
    await page.evaluate(() => {
      document.documentElement.classList.add('dark')
      localStorage.setItem('zproxy-theme', 'dark')
    })
    await scrollAnchor.evaluate((el) => el.scrollIntoView({ block: 'center', behavior: 'instant' }))
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'usernodes-dark-1440.png'), fullPage: false })

    // 3. 窄屏 390px（亮色，校验无横向溢出，并同时展示直连与中转）
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    await scrollAnchor.evaluate((el) => el.scrollIntoView({ block: 'center', behavior: 'instant' }))
    await page.waitForTimeout(150)
    const mobOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (mobOverflow > 2) {
      issues.push(`usernodes 390px 存在横向溢出: +${mobOverflow}px`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'usernodes-light-390.png'), fullPage: false })

    // 点复制按钮不应触发跳转到入站详情页
    const firstCopyBtn = list.getByRole('button', { name: /复制 .* 地址/ }).first()
    if (await firstCopyBtn.isVisible().catch(() => false)) {
      const urlBefore = page.url()
      await firstCopyBtn.click()
      await page.waitForTimeout(200)
      if (page.url() !== urlBefore) {
        issues.push(`点击复制按钮意外触发了路由跳转: ${urlBefore} -> ${page.url()}`)
      }
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (origPlanId && Array.isArray(origPlanSubNodeIDs)) {
      await page
        .evaluate(
          async ({ pid, ids }) => {
            await fetch(`/api/plans/${pid}`, {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
              body: JSON.stringify({ sub_node_ids: ids }),
            })
          },
          { pid: origPlanId, ids: origPlanSubNodeIDs },
        )
        .catch(() => {})
    }
    await page.close().catch(() => {})
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionProtoSel(authCtx) {
  const name = 'interaction:protosel-protocol-dropdown'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  const ruleName = 'protosel-quic-test'

  try {
    await page.goto(`${BASE_URL}/access-rules`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })

    // 1. 新建规则 -> 选协议嗅探 -> 默认选中 BitTorrent -> 展开 Portal 下拉选 QUIC
    await page.getByRole('button', { name: '新建规则' }).first().click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })

    await dlg.locator('#ar-name').fill(ruleName)
    await dlg.locator('button[aria-haspopup="listbox"]').first().click()
    const typeListbox = page.locator('body > [role="listbox"]').first()
    await typeListbox.waitFor({ state: 'visible', timeout: 5000 })
    await typeListbox.getByRole('option', { name: /协议嗅探/ }).click()

    const protoTrigger = dlg.locator('#ar-match-val')
    await protoTrigger.waitFor({ state: 'visible', timeout: 5000 })
    const defaultLabel = ((await protoTrigger.innerText()) || '').trim()
    if (!defaultLabel.includes('BitTorrent')) {
      issues.push(`切换到协议嗅探后期望默认选中 BitTorrent，实际为 ${JSON.stringify(defaultLabel)}`)
    }

    // 展开协议下拉，校验 4 个选项与说明文字且 Portal 面板不被裁切
    await protoTrigger.click()
    const protoListbox = page.locator('body > [role="listbox"]').first()
    await protoListbox.waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(120)

    const listboxText = (await protoListbox.innerText()) || ''
    for (const expected of ['BitTorrent', 'TLS', 'HTTP', 'QUIC', 'HTTP/3']) {
      if (!listboxText.includes(expected)) {
        issues.push(`协议下拉缺少选项或说明「${expected}」`)
      }
    }
    const lbInVp = await page.evaluate(() => {
      const lb = document.querySelector('body > [role="listbox"]')
      if (!lb) return false
      const r = lb.getBoundingClientRect()
      return r.top >= 0 && r.bottom <= window.innerHeight && r.left >= 0 && r.right <= window.innerWidth
    })
    if (!lbInVp) {
      issues.push('协议下拉 Portal 面板超出视口边界')
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'protosel-dropdown-light.png'), fullPage: false })

    // 选中 QUIC 并保存
    await protoListbox.getByRole('option', { name: /QUIC/ }).click()
    await protoListbox.waitFor({ state: 'hidden', timeout: 5000 })
    await dlg.getByRole('button', { name: '保存' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 2. 验证列表显示中文名「QUIC」且悬停 title 为原始值 quic
    const row = page.locator('table tbody tr', { hasText: ruleName }).first()
    await row.waitFor({ state: 'visible', timeout: 10000 })
    const patternCell = row.locator('td').nth(4)
    const cellText = ((await patternCell.innerText()) || '').trim()
    const cellTitle = (await patternCell.getAttribute('title')) || ''
    if (cellText !== 'QUIC' || cellTitle !== 'quic') {
      issues.push(`规则列表协议列展示不符：text=${JSON.stringify(cellText)} title=${JSON.stringify(cellTitle)}`)
    }

    // 3. 点击编辑，断言回显 QUIC
    await row.getByRole('button', { name: '编辑' }).click()
    const editDlg = page.locator('[role="dialog"]').first()
    await editDlg.waitFor({ state: 'visible', timeout: 8000 })
    const editVal = ((await editDlg.locator('#ar-match-val').innerText()) || '').trim()
    if (!editVal.includes('QUIC')) {
      issues.push(`编辑协议规则时回显错误：got=${JSON.stringify(editVal)} want=QUIC`)
    }
    await editDlg.getByRole('button', { name: '取消' }).click()
    await editDlg.waitFor({ state: 'hidden', timeout: 5000 })

    // 4. 清理测试规则
    await row.getByRole('button', { name: '删除' }).click()
    const confirmDlg = page.locator('[role="dialog"]').last()
    await confirmDlg.waitFor({ state: 'visible', timeout: 5000 })
    await confirmDlg.getByRole('button', { name: '删除规则' }).click()
    await confirmDlg.waitFor({ state: 'hidden', timeout: 8000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionFwdIP(authCtx) {
  const name = 'interaction:fwdip-listen-egress-selectors'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const nodeId = SEED_IDS.node_id || 1
  let origFwdId = 0
  let origListen = '::'
  let origSendThrough = ''
  let origNodeEgress = ''

  try {
    // 1. 转发表单：选择入口 IP 与出口 IP，保存后回显正确
    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })

    const fwdInfo = await page.evaluate(async () => {
      const r = await fetch('/api/forwards')
      if (!r.ok) return null
      const d = await r.json()
      const list = d.forwards || []
      return list[0] || null
    })
    if (fwdInfo) {
      origFwdId = fwdInfo.id
      origListen = fwdInfo.listen || '::'
      origSendThrough = fwdInfo.send_through || ''
    }

    const editBtn = page.getByRole('button', { name: '编辑转发' }).first()
    await editBtn.waitFor({ state: 'visible', timeout: 10000 })
    await editBtn.click()

    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })

    // 选择入口 IP：仅 IPv4 全部（0.0.0.0）
    const listenTrigger = dlg.locator('#ff-listen')
    await listenTrigger.waitFor({ state: 'visible', timeout: 5000 })
    await listenTrigger.click()
    const listenMenu = page.locator('body > [role="listbox"]').first()
    await listenMenu.waitFor({ state: 'visible', timeout: 5000 })
    await listenMenu.getByRole('option', { name: /0\.0\.0\.0/ }).click()
    await listenMenu.waitFor({ state: 'hidden', timeout: 5000 })

    // 选择出口 IP（若节点支持能力则填自定义 IP，否则验证禁用提示）
    const stTrigger = dlg.locator('#ff-send-through')
    await stTrigger.waitFor({ state: 'visible', timeout: 5000 })
    const stDisabled = await stTrigger.isDisabled()
    let expectedST = ''
    if (!stDisabled) {
      await stTrigger.click()
      const stMenu = page.locator('body > [role="listbox"]').first()
      await stMenu.waitFor({ state: 'visible', timeout: 5000 })
      await stMenu.getByRole('option', { name: /自定义/ }).click()
      await stMenu.waitFor({ state: 'hidden', timeout: 5000 })
      const stCustom = dlg.locator('#ff-send-through-custom')
      await stCustom.waitFor({ state: 'visible', timeout: 5000 })
      expectedST = '203.0.113.20'
      await stCustom.fill(expectedST)
    }

    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'fwdip-forward-form-light.png'), fullPage: false })

    await dlg.getByRole('button', { name: '保存并下发' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 重新打开编辑，验证回显正确
    await editBtn.click()
    const dlg2 = page.locator('[role="dialog"]').first()
    await dlg2.waitFor({ state: 'visible', timeout: 8000 })
    const listenAfter = ((await dlg2.locator('#ff-listen').innerText()) || '').trim()
    if (!listenAfter.includes('0.0.0.0')) {
      issues.push(`转发入口 IP 保存后未回显 0.0.0.0: got=${JSON.stringify(listenAfter)}`)
    }
    if (expectedST) {
      const stCustomAfter = await dlg2.locator('#ff-send-through-custom').inputValue().catch(() => '')
      if (stCustomAfter.trim() !== expectedST) {
        issues.push(`转发出口 IP 保存后未回显 ${expectedST}: got=${JSON.stringify(stCustomAfter)}`)
      }
    }
    await dlg2.getByRole('button', { name: '取消' }).click()
    await dlg2.waitFor({ state: 'hidden', timeout: 5000 })

    // 2. 节点编辑：勾选出口 IP 候选芯片 + 添加自定义 IP，保存后回显正确
    await page.goto(`${BASE_URL}/nodes/${nodeId}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    origNodeEgress = await page.evaluate(async (nid) => {
      const r = await fetch(`/api/nodes/${nid}`)
      if (!r.ok) return ''
      const d = await r.json()
      return d.egress_ips || ''
    }, nodeId)

    await page.getByRole('button', { name: '编辑' }).first().click()
    const nodeDlg = page.locator('[role="dialog"]').first()
    await nodeDlg.waitFor({ state: 'visible', timeout: 8000 })

    const egressInput = nodeDlg.locator('#edit-node-egress-ips')
    await egressInput.scrollIntoViewIfNeeded()
    await egressInput.waitFor({ state: 'visible', timeout: 5000 })

    // 若存在候选芯片，勾选第一个
    const firstCand = nodeDlg.locator('[role="checkbox"]').first()
    if ((await firstCand.count()) > 0 && (await firstCand.getAttribute('aria-checked')) !== 'true') {
      await firstCand.click()
    }
    // 添加自定义出口 IP
    await egressInput.fill('203.0.113.88')
    await egressInput.press('Enter')
    await nodeDlg.getByText('203.0.113.88').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'fwdip-node-edit-light.png'), fullPage: false })

    await nodeDlg.getByRole('button', { name: '保存' }).click()
    await nodeDlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 重新打开编辑，验证 203.0.113.88 芯片回显正确
    await page.getByRole('button', { name: '编辑' }).first().click()
    const nodeDlg2 = page.locator('[role="dialog"]').first()
    await nodeDlg2.waitFor({ state: 'visible', timeout: 8000 })
    await nodeDlg2.locator('#edit-node-egress-ips').scrollIntoViewIfNeeded()
    await nodeDlg2.getByText('203.0.113.88').first().waitFor({ state: 'visible', timeout: 5000 })
    await nodeDlg2.getByRole('button', { name: '取消' }).click()
    await nodeDlg2.waitFor({ state: 'hidden', timeout: 5000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (origFwdId > 0) {
      await page
        .evaluate(
          async ({ id, listen, send_through }) => {
            await fetch(`/api/forwards/${id}`, {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
              body: JSON.stringify({ listen, send_through }),
            }).catch(() => {})
          },
          { id: origFwdId, listen: origListen, send_through: origSendThrough },
        )
        .catch(() => {})
    }
    await page
      .evaluate(
        async ({ nid, egress_ips }) => {
          await fetch(`/api/nodes/${nid}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
            body: JSON.stringify({ egress_ips }),
          }).catch(() => {})
        },
        { nid: nodeId, egress_ips: origNodeEgress },
      )
      .catch(() => {})
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionUIPolish20261215(authCtx) {
  const name = 'interaction:uipolish-20261215'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  try {
    // 1. 亮色主题：节点列表应将从未接入节点显示为「等待接入」并提示「尚未安装 Agent」
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      localStorage.setItem('zproxy-theme', 'light')
      document.documentElement.classList.remove('dark')
    })
    await page.getByText('等待接入').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('尚未安装 Agent').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'uipolish-nodes-light.png'), fullPage: false })

    // 暗色主题节点列表截图 + 无横向溢出
    await page.evaluate(() => {
      localStorage.setItem('zproxy-theme', 'dark')
      document.documentElement.classList.add('dark')
    })
    await page.waitForTimeout(200)
    const darkOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1)
    if (darkOverflow) issues.push('暗色主题 /nodes 1440px 出现横向溢出')
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'uipolish-nodes-dark.png'), fullPage: false })

    // 恢复亮色主题，检查概览页待接入节点入口与 24h 流量图
    await page.evaluate(() => {
      localStorage.setItem('zproxy-theme', 'light')
      document.documentElement.classList.remove('dark')
    })
    await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('等待接入').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'uipolish-dashboard-light.png'), fullPage: false })

    // 2. 日志中心亮色截图 + 移动端 390px 无横向溢出
    await page.goto(`${BASE_URL}/logs`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.waitForTimeout(500)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'uipolish-logs-light.png'), fullPage: false })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('等待接入').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(200)
    const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1)
    if (mobileOverflow) issues.push('移动端 /nodes 390px 出现横向溢出')
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'uipolish-nodes-mobile-390.png'), fullPage: false })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}
async function runInteractionAddFwd(authCtx) {
  const name = 'interaction:addfwd-align-with-edit'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const createdName = 'ADDFWD-Smoke-Relay'
  let createdForwardId = 0

  try {
    // 1. 转发页打开「新建转发」，断言所有与编辑转发对齐的字段存在且出口 IP 非空
    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })

    await page.getByRole('button', { name: '新建转发' }).click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })

    // 校验所有核心字段存在
    await dlg.locator('#rp-name').waitFor({ state: 'visible', timeout: 5000 })
    await dlg.locator('#rp-listen').waitFor({ state: 'visible', timeout: 5000 })
    await dlg.locator('#rp-port').waitFor({ state: 'visible', timeout: 5000 })
    await dlg.locator('#rp-send-through').waitFor({ state: 'visible', timeout: 5000 })
    await dlg.locator('#rp-remark').waitFor({ state: 'visible', timeout: 5000 })

    const stInitialText = ((await dlg.locator('#rp-send-through').innerText()) || '').trim()
    if (!stInitialText) {
      issues.push('新建转发弹窗的出口 IP 下拉框显示为空白')
    }

    for (const swLabel of ['启用该转发', '启用健康检查', '记录连接日志']) {
      const sw = dlg.getByRole('switch', { name: swLabel })
      if ((await sw.count()) === 0) {
        issues.push(`新建转发弹窗缺少开关：${swLabel}`)
      }
    }
    if ((await dlg.getByText('高级选项（对外端口映射）').count()) === 0) {
      issues.push('新建转发弹窗缺少「高级选项（对外端口映射）」')
    }

    // 亮色 1440px 截图
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'addfwd-standalone-1440-light.png'), fullPage: false })

    // 390px 移动端宽度检查无横向溢出、底部提交按钮可见并截图
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(150)
    const overflow390 = await dlg.evaluate((el) => el.scrollWidth > el.clientWidth + 2)
    if (overflow390) {
      issues.push('新建转发弹窗在 390px 宽下出现横向溢出')
    }
    const submitBtn390 = dlg.locator('button[type="submit"][form="add-relay-form"]')
    const submitBox = await submitBtn390.boundingBox()
    if (!submitBox || submitBox.y + submitBox.height > 845) {
      issues.push('新建转发弹窗在 390px 下底部提交按钮不可见')
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'addfwd-standalone-390-light.png'), fullPage: false })

    // 端口被占用时：长说明放在输入框下方，不挤压标题、不引起下方内容跳动
    const longOccupied = '30101–30201 已被转发「Demo JP -> demo-landing-snell-30000:30101-30201」占用（TCP）'
    await page.route('**/api/nodes/*/check-port*', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ available: false, checked: 'db', message: longOccupied, conflicts: [] }),
      }),
    )
    for (const vw of [390, 1440]) {
      await page.setViewportSize({ width: vw, height: vw === 390 ? 844 : 900 })
      await dlg.locator('#rp-port').fill('')
      await dlg.locator('[data-port-check]').first().waitFor({ state: 'hidden', timeout: 5000 })
      const measure = () =>
        dlg.evaluate((el) => {
          const port = el.querySelector('#rp-port').getBoundingClientRect()
          return {
            label: el.querySelector('label[for="rp-port"]').getBoundingClientRect().height,
            gap: el.querySelector('#rp-send-through').getBoundingClientRect().top - port.top,
          }
        })
      const before = await measure()
      await dlg.locator('#rp-port').fill('30101')
      const msg = dlg.locator('[data-port-check-message]').first()
      await msg.waitFor({ state: 'visible', timeout: 5000 })
      const after = await measure()
      if (Math.abs(after.label - before.label) > 1) {
        issues.push(`${vw}px 端口占用提示挤压标题：高度 ${before.label} -> ${after.label}`)
      }
      // PortCheckMessage 预留一行（17px），原因较长时最多扩展到两行（+17px）
      if (after.gap - before.gap < -2 || after.gap - before.gap > 20) {
        issues.push(`${vw}px 端口占用提示引起下方内容异常跳动：${before.gap} -> ${after.gap}`)
      }
      if (vw === 1440) {
        const dy = await dlg.evaluate(
          (el) =>
            el.querySelector('#rp-port').getBoundingClientRect().top -
            el.querySelector('#rp-listen').getBoundingClientRect().top,
        )
        if (Math.abs(dy) > 1) issues.push(`端口与入口 IP 输入框未对齐，相差 ${dy}px`)
      }
      if (!((await msg.textContent()) || '').includes('已被转发「Demo JP')) {
        issues.push(`${vw}px 端口占用说明缺失`)
      }
      await dlg.locator('#rp-port').scrollIntoViewIfNeeded()
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, `portmsg-occupied-${vw}.png`) })
    }
    await page.unroute('**/api/nodes/*/check-port*')
    await dlg.locator('#rp-port').fill('')

    // 恢复 1440px 并填写所有字段创建
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    await dlg.locator('#rp-name').fill(createdName)

    // 选择入口 IP：0.0.0.0
    const listenSel = dlg.locator('#rp-listen')
    await listenSel.scrollIntoViewIfNeeded()
    await listenSel.click()
    const listenMenu = page.locator('body > [role="listbox"]').first()
    await listenMenu.waitFor({ state: 'visible', timeout: 5000 })
    await listenMenu.getByRole('option', { name: /0\.0\.0\.0/ }).click()
    await listenMenu.waitFor({ state: 'hidden', timeout: 5000 })

    // 端口
    await dlg.locator('#rp-port').fill('35678')

    // 出口 IP（若支持能力则填自定义 IP）
    const stDisabled = await dlg.locator('#rp-send-through').isDisabled()
    let expectedST = ''
    if (!stDisabled) {
      await dlg.locator('#rp-send-through').click()
      const stMenu = page.locator('body > [role="listbox"]').first()
      await stMenu.waitFor({ state: 'visible', timeout: 5000 })
      await stMenu.getByRole('option', { name: /自定义/ }).click()
      await stMenu.waitFor({ state: 'hidden', timeout: 5000 })
      expectedST = '203.0.113.55'
      await dlg.locator('#rp-send-through-custom').fill(expectedST)
    }

    // 切换开关：停用转发、关闭健康检查、开启连接日志
    const swEnabled = dlg.getByRole('switch', { name: '启用该转发' })
    if ((await swEnabled.getAttribute('aria-checked')) === 'true') await swEnabled.click()
    const swHC = dlg.getByRole('switch', { name: '启用健康检查' })
    if ((await swHC.getAttribute('aria-checked')) === 'true') await swHC.click()
    const swConnLog = dlg.getByRole('switch', { name: '记录连接日志' })
    if ((await swConnLog.getAttribute('aria-checked')) !== 'true') await swConnLog.click()

    // 展开高级选项填写对外端口
    await dlg.getByText('高级选项（对外端口映射）').click()
    await dlg.locator('#rp-relay-public-port').fill('45678')

    // 备注
    await dlg.locator('#rp-remark').fill('addfwd-smoke-remark')

    // 提交创建
    await dlg.locator('button[type="submit"][form="add-relay-form"]').click()
    await dlg.waitFor({ state: 'hidden', timeout: 15000 })

    // 通过 API 查找刚创建的转发 ID 以便后续清理
    createdForwardId = await page.evaluate(async (targetName) => {
      const r = await fetch('/api/forwards')
      if (!r.ok) return 0
      const d = await r.json()
      const found = (d.forwards || []).find((f) => f.name === targetName)
      return found ? found.id : 0
    }, createdName)
    if (!createdForwardId) {
      issues.push(`未在 /api/forwards 中找到刚创建的转发 ${createdName}`)
    }

    // 在列表中找到该转发并打开编辑弹窗，断言所有值一致
    const row = page.locator('tr', { hasText: createdName }).first()
    await row.waitFor({ state: 'visible', timeout: 10000 })
    await row.getByRole('button', { name: '编辑转发' }).click()

    const editDlg = page.locator('[role="dialog"]').first()
    await editDlg.waitFor({ state: 'visible', timeout: 8000 })

    const editName = await editDlg.locator('#ff-name').inputValue()
    if (editName !== createdName) issues.push(`编辑回显名称不一致: ${editName}`)

    const editListen = ((await editDlg.locator('#ff-listen').innerText()) || '').trim()
    if (!editListen.includes('0.0.0.0')) issues.push(`编辑回显入口 IP 不一致: ${editListen}`)

    const editPort = await editDlg.locator('#ff-port').inputValue()
    if (editPort !== '35678') issues.push(`编辑回显端口不一致: ${editPort}`)

    const editSTText = ((await editDlg.locator('#ff-send-through').innerText()) || '').trim()
    if (!editSTText) issues.push('编辑转发弹窗的出口 IP 下拉框显示为空白')
    if (expectedST) {
      const editSTCustom = await editDlg.locator('#ff-send-through-custom').inputValue().catch(() => '')
      if (editSTCustom.trim() !== expectedST) {
        issues.push(`编辑回显出口 IP 不一致: got=${editSTCustom}, want=${expectedST}`)
      }
    }

    if ((await editDlg.getByRole('switch', { name: '启用该转发' }).getAttribute('aria-checked')) !== 'false') {
      issues.push('编辑回显「启用该转发」应为关闭')
    }
    if ((await editDlg.getByRole('switch', { name: '启用健康检查' }).getAttribute('aria-checked')) !== 'false') {
      issues.push('编辑回显「启用健康检查」应为关闭')
    }
    if ((await editDlg.getByRole('switch', { name: '记录连接日志' }).getAttribute('aria-checked')) !== 'true') {
      issues.push('编辑回显「记录连接日志」应为开启')
    }

    const editPublicPort = await editDlg.locator('#ff-relay-public-port').inputValue()
    if (editPublicPort !== '45678') issues.push(`编辑回显对外端口不一致: ${editPublicPort}`)

    const editRemark = await editDlg.locator('#ff-remark').inputValue()
    if (editRemark !== 'addfwd-smoke-remark') issues.push(`编辑回显备注不一致: ${editRemark}`)

    await editDlg.getByRole('button', { name: '取消' }).click()
    await editDlg.waitFor({ state: 'hidden', timeout: 5000 })

    // 2. 入站详情多选节点模式截图与字段验证
    const inboundId = SEED_IDS.inbound_id || 1
    await page.goto(`${BASE_URL}/inbounds/${inboundId}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const addRelayBtn = page.getByRole('button', { name: '添加转发' }).first()
    await addRelayBtn.waitFor({ state: 'visible', timeout: 10000 })
    await addRelayBtn.click()

    const multiDlg = page.locator('[role="dialog"]').first()
    await multiDlg.waitFor({ state: 'visible', timeout: 8000 })
    const nodeIpSummary = multiDlg.getByText('入口 IP / 出口 IP / 对外端口').first()
    await nodeIpSummary.waitFor({ state: 'visible', timeout: 5000 })
    await nodeIpSummary.click()
    await multiDlg.locator('#rp-batch-remark').waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'addfwd-multinode-1440-light.png'), fullPage: false })

    await multiDlg.getByRole('button', { name: '取消' }).click()
    await multiDlg.waitFor({ state: 'hidden', timeout: 5000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (createdForwardId > 0) {
      await page
        .evaluate(async (id) => {
          await fetch(`/api/forwards/${id}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
            body: '{}',
          }).catch(() => {})
        }, createdForwardId)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}
async function runInteractionInbDefault(authCtx) {
  const name = 'interaction:inbdefault-snell-defaults'
  const issues = []
  const page = await authCtx.newPage()
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('zproxy-theme', 'light')
      } catch {
        // ignore
      }
    })
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    await page.getByRole('button', { name: '新建入站' }).click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })

    // 1. 默认协议下「开启访问日志」应默认开启，文案不再写「默认关闭」
    const accessLogSwitch = dlg.getByRole('switch', { name: '开启访问日志' })
    await accessLogSwitch.waitFor({ state: 'visible', timeout: 5000 })
    if ((await accessLogSwitch.getAttribute('aria-checked')) !== 'true') {
      issues.push('expected accessLog switch default checked=true on create dialog')
    }
    const dlgText = await dlg.innerText()
    if (!dlgText.includes('默认开启；在服务器本地记录') || dlgText.includes('默认关闭；')) {
      issues.push('expected accessLog description to say 默认开启 and not 默认关闭')
    }

    // 2. 切换协议到 Snell，两个开关均应默认开启
    const selectProto = async (labelRe) => {
      const protoBtn = dlg
        .locator('div')
        .filter({ has: page.locator('> label', { hasText: /^协议$/ }) })
        .locator('button[aria-haspopup="listbox"]')
        .first()
      await protoBtn.click()
      await page.getByRole('option', { name: labelRe }).first().click()
    }
    await selectProto(/^Snell/i)
    const ipv6Switch = dlg.getByRole('switch', { name: '启用 IPv6 监听' })
    await ipv6Switch.waitFor({ state: 'visible', timeout: 5000 })
    if ((await ipv6Switch.getAttribute('aria-checked')) !== 'true') {
      issues.push('expected Snell ipv6 switch default checked=true on create dialog')
    }
    if ((await accessLogSwitch.getAttribute('aria-checked')) !== 'true') {
      issues.push('expected accessLog switch to stay checked=true after switching to Snell')
    }

    // 亮色截图（新建 Snell 入站弹窗，滚动展示 IPv6 与访问日志两个开关）
    await ipv6Switch.scrollIntoViewIfNeeded()
    await page.waitForTimeout(200)
    await dlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'inbdefault-snell-create-light.png') })

    // 3. 手动关闭两个开关后切换协议再切回 Snell，不得被悄悄重新开启
    await ipv6Switch.click()
    await accessLogSwitch.click()
    if ((await ipv6Switch.getAttribute('aria-checked')) !== 'false') {
      issues.push('failed to toggle Snell ipv6 switch off')
    }
    if ((await accessLogSwitch.getAttribute('aria-checked')) !== 'false') {
      issues.push('failed to toggle accessLog switch off')
    }
    await selectProto(/^VLESS/i)
    await selectProto(/^Snell/i)
    await ipv6Switch.waitFor({ state: 'visible', timeout: 5000 })
    if ((await ipv6Switch.getAttribute('aria-checked')) !== 'false') {
      issues.push('expected Snell ipv6 switch to stay false after protocol round-trip')
    }
    if ((await accessLogSwitch.getAttribute('aria-checked')) !== 'false') {
      issues.push('expected accessLog switch to stay false after protocol round-trip')
    }

    // 取消并放弃草稿
    await dlg.getByRole('button', { name: '取消' }).click()
    const discardBtn = page.getByRole('button', { name: '放弃修改' })
    if (await discardBtn.isVisible({ timeout: 2000 }).catch(() => false)) {
      await discardBtn.click()
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}
async function runInteractionRegenSubNodeNames(authCtx) {
  const name = 'interaction:regenname-sub-node-names'
  const page = await authCtx.newPage()
  const issues = []
  let targetSNId = 0
  let origName = ''
  let expectedDefaultName = ''

  try {
    await page.goto(`${BASE_URL}/sub-nodes`, { waitUntil: 'load', timeout: 25000 })
    await page.waitForSelector('text=全局订阅顺序', { timeout: 10000 })

    // 1. 选一个订阅节点设置自定义名，验证预览与覆盖流程
    const prep = await page.evaluate(async () => {
      const r = await fetch('/api/sub-nodes', { credentials: 'include' })
      if (!r.ok) return null
      const d = await r.json()
      const sn = (d.sub_nodes || [])[0]
      if (!sn) return null
      const orig = sn.name || ''
      const def = sn.default_name || sn.display_name || ''
      const put = await fetch(`/api/sub-nodes/${sn.id}`, {
        method: 'PUT',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
        body: JSON.stringify({ name: '冒烟自定义节点名' }),
      })
      if (!put.ok) return null
      return { id: sn.id, orig, def }
    })
    if (!prep) {
      throw new Error('准备自定义订阅节点名称失败')
    }
    targetSNId = prep.id
    origName = prep.orig
    expectedDefaultName = prep.def

    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await page.getByText('冒烟自定义节点名').first().waitFor({ state: 'visible', timeout: 10000 })

    // 2. 点击「重新生成名称」打开弹窗，验证自定义名在预览列表、默认不勾选
    await page.getByRole('button', { name: '重新生成名称' }).first().click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText('冒烟自定义节点名').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText('自定义', { exact: true }).first().waitFor({ state: 'visible', timeout: 5000 })
    await dlg.getByText('客户端更新订阅后生效').first().waitFor({ state: 'visible', timeout: 5000 })

    // 亮色 1440px 截图
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'regenname-dialog-light.png'), fullPage: false })

    // 暗色 1440px 截图
    await page.evaluate(() => {
      document.documentElement.classList.add('dark')
      document.documentElement.style.colorScheme = 'dark'
    })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'regenname-dialog-dark.png'), fullPage: false })
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      document.documentElement.style.colorScheme = 'light'
    })

    // 390px 移动端截图与横向溢出校验
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    const overflow390 = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)
    if (overflow390) {
      issues.push('390px 弹窗存在横向溢出')
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'regenname-dialog-390.png'), fullPage: false })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    // 3. 开启「同时覆盖自定义名称」开关并提交重新生成
    const customSwitch = dlg.getByRole('switch', { name: '同时覆盖自定义名称' })
    await customSwitch.click()
    const submitBtn = dlg.locator('button', { hasText: /^重新生成（[1-9]\d*）$/ }).first()
    await submitBtn.waitFor({ state: 'visible', timeout: 5000 })
    await submitBtn.click()
    await dlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 4. 验证自定义名已清空并恢复为模板名
    const after = await page.evaluate(async (id) => {
      const r = await fetch('/api/sub-nodes', { credentials: 'include' })
      if (!r.ok) return null
      const d = await r.json()
      return (d.sub_nodes || []).find((x) => x.id === id) || null
    }, targetSNId)
    if (!after || after.name !== '' || (expectedDefaultName && after.display_name !== expectedDefaultName)) {
      issues.push(`覆盖后名称未恢复为模板名: got=${JSON.stringify(after)}, want=${expectedDefaultName}`)
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (targetSNId > 0 && origName) {
      await page
        .evaluate(
          async ({ id, nameVal }) => {
            await fetch(`/api/sub-nodes/${id}`, {
              method: 'PUT',
              credentials: 'include',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
              body: JSON.stringify({ name: nameVal }),
            }).catch(() => {})
          },
          { id: targetSNId, nameVal: origName },
        )
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}
async function runInteractionNodeWait(authCtx) {
  const name = 'interaction:nodewait-auto-close'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  let createdNodeId = 0
  let createdToken = ''
  let requestedNodeZero = false
  let pollCount = 0
  let simulateOnline = false
  let routeHandler = null

  page.on('request', (req) => {
    const u = req.url()
    if (/\/api\/nodes\/0(\?|$)/.test(u)) {
      requestedNodeZero = true
    }
    if (createdNodeId > 0 && req.method() === 'GET' && new RegExp(`/api/nodes/${createdNodeId}(\\?|$)`).test(u)) {
      pollCount += 1
    }
  })

  try {
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const nodeName = 'nodewait-smoke-node'
    const addBtn = page.getByRole('button', { name: '新建服务器' }).first()
    await addBtn.waitFor({ state: 'visible', timeout: 8000 })
    await addBtn.click()

    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.locator('#node-name').fill(nodeName)

    const createRespP = page.waitForResponse(
      (r) => r.url().endsWith('/api/nodes') && r.request().method() === 'POST',
      { timeout: 15000 },
    )
    await dlg.getByRole('button', { name: '创建并生成令牌' }).click()
    const createResp = await createRespP
    if (createResp.status() !== 200 && createResp.status() !== 201) {
      throw new Error(`POST /api/nodes failed: HTTP ${createResp.status()}`)
    }
    const createdBody = await createResp.json()
    createdNodeId = createdBody?.node?.id ?? 0
    createdToken = createdBody?.token ?? ''
    if (!createdNodeId) {
      throw new Error(`unexpected create node response: ${JSON.stringify(createdBody)}`)
    }

    // 1. 凭据弹窗打开且未上线时显示等待状态，并保持打开
    await dlg.getByText('等待服务器执行安装命令并连入主控…').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText('等待连接').first().waitFor({ state: 'visible', timeout: 5000 })

    // 拦截该节点查询：先保持 offline，验证轮询发生且弹窗不关闭
    routeHandler = async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      const resp = await route.fetch()
      const data = await resp.json()
      if (simulateOnline) {
        data.online = true
      }
      await route.fulfill({
        status: resp.status(),
        contentType: 'application/json',
        body: JSON.stringify(data),
      })
    }
    await page.route(`**/api/nodes/${createdNodeId}`, routeHandler)

    // 等待超过一个 3s 轮询周期，确认未上线时弹窗保持打开
    await page.waitForTimeout(3600)
    if (!(await dlg.isVisible())) {
      issues.push('节点未上线时凭据弹窗意外关闭')
    }
    if (pollCount < 1) {
      issues.push(`未检测到对 /api/nodes/${createdNodeId} 的状态轮询`)
    }

    // 2. 模拟节点上线：下一次轮询返回 online=true
    simulateOnline = true
    await dlg.getByText('已上线').first().waitFor({ state: 'visible', timeout: 6000 })
    await dlg.getByText('服务器已连入上线，WebSocket 心跳正常').first().waitFor({ state: 'visible', timeout: 3000 })

    // 确认截图时令牌保持打码
    const dlgText = await dlg.innerText()
    if (createdToken && dlgText.includes(createdToken)) {
      issues.push('凭据弹窗默认未对节点令牌打码')
    }

    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'nodewait-online-light.png'), fullPage: false })

    // 3. 约 2 秒后弹窗自动关闭，并弹出上线 toast
    await dlg.waitFor({ state: 'hidden', timeout: 5000 })
    await page.getByText(`服务器「${nodeName}」已上线`).first().waitFor({ state: 'visible', timeout: 4000 })

    if (requestedNodeZero) {
      issues.push('未创建节点时发出了 /api/nodes/0 请求')
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (routeHandler && createdNodeId > 0) {
      await page.unroute(`**/api/nodes/${createdNodeId}`, routeHandler).catch(() => {})
    }
    if (createdNodeId > 0) {
      await page
        .evaluate(async (nid) => {
          await fetch(`/api/nodes/${nid}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, createdNodeId)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionCreateNodeHangCancel(authCtx) {
  const name = 'interaction:createhang-cancel-retry'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  let retryNodeId = 0
  let releaseHang = null
  let hangRoute = null

  try {
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 1. 拦截 POST /api/nodes 使其挂起，验证创建中可取消且不卡死
    const hangPromise = new Promise((resolve) => {
      releaseHang = resolve
    })
    hangRoute = async (route) => {
      if (route.request().method() !== 'POST') {
        await route.continue()
        return
      }
      await hangPromise
      await route.abort('aborted').catch(() => {})
    }
    await page.route('**/api/nodes', hangRoute)

    const addBtn = page.getByRole('button', { name: '新建服务器' }).first()
    await addBtn.waitFor({ state: 'visible', timeout: 8000 })
    await addBtn.click()

    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.locator('#node-name').fill('createhang-cancel-node')
    await dlg.getByRole('button', { name: '创建并生成令牌' }).click()

    // 断言进入「创建中…」状态，且「取消」按钮保持可点击
    await dlg.getByRole('button', { name: '创建中…' }).waitFor({ state: 'visible', timeout: 5000 })
    const cancelBtn = dlg.getByRole('button', { name: '取消' })
    if (await cancelBtn.isDisabled()) {
      issues.push('创建中「取消」按钮仍被禁用，无法中止挂起请求')
    }
    await cancelBtn.click()
    await dlg.waitFor({ state: 'hidden', timeout: 5000 })

    // 解除挂起拦截，验证可再次正常新建节点
    if (releaseHang) {
      releaseHang()
      releaseHang = null
    }
    await page.unroute('**/api/nodes', hangRoute)
    hangRoute = null

    await addBtn.click()
    const dlg2 = page.locator('[role="dialog"]').first()
    await dlg2.waitFor({ state: 'visible', timeout: 8000 })
    await dlg2.locator('#node-name').fill('createhang-retry-node')

    const retryRespP = page.waitForResponse(
      (r) => r.url().endsWith('/api/nodes') && r.request().method() === 'POST',
      { timeout: 15000 },
    )
    await dlg2.getByRole('button', { name: '创建并生成令牌' }).click()
    const retryResp = await retryRespP
    if (retryResp.status() !== 200 && retryResp.status() !== 201) {
      throw new Error(`retry POST /api/nodes failed: HTTP ${retryResp.status()}`)
    }
    const retryBody = await retryResp.json()
    retryNodeId = retryBody?.node?.id ?? 0
    await dlg2.getByText('服务器「createhang-retry-node」凭据已生成').first().waitFor({ state: 'visible', timeout: 8000 })
    await dlg2.getByRole('button', { name: '完成，关闭' }).click()
    await dlg2.waitFor({ state: 'hidden', timeout: 5000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (releaseHang) {
      releaseHang()
      releaseHang = null
    }
    if (hangRoute) {
      await page.unroute('**/api/nodes', hangRoute).catch(() => {})
    }
    if (retryNodeId > 0) {
      await page
        .evaluate(async (nid) => {
          await fetch(`/api/nodes/${nid}`, {
            method: 'DELETE',
            headers: { 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, retryNodeId)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionGetHangRetryRecover(authCtx) {
  const name = 'interaction:get-hang-retry-recover'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  let getCount = 0
  let routeHandler = null

  try {
    // 拦截首个 GET /api/nodes 返回 Cloudflare 522 HTML，后续放行，验证自动重试恢复且不显示原始 HTML
    routeHandler = async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      getCount += 1
      if (getCount === 1) {
        await route.fulfill({
          status: 522,
          contentType: 'text/html',
          body: '<html><title>522 Connection timed out</title><body>Cloudflare 522</body></html>',
        })
        return
      }
      await route.continue()
    }
    await page.route('**/api/nodes', routeHandler)

    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 断言自动重试后节点管理页正常加载出节点表格（无需手动刷新）
    await page.getByRole('button', { name: '新建服务器' }).first().waitFor({ state: 'visible', timeout: 10000 })
    await page.locator('table tbody tr').first().waitFor({ state: 'visible', timeout: 10000 })

    if (getCount < 2) {
      issues.push(`期望 GET /api/nodes 至少发生 2 次（首包 522 + 自动重试），实际 ${getCount}`)
    }
    const bodyText = await page.locator('body').innerText()
    if (bodyText.includes('Cloudflare 522') || bodyText.includes('<html>')) {
      issues.push('页面泄露了 CDN 返回的原始 HTML 错误内容')
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (routeHandler) {
      await page.unroute('**/api/nodes', routeHandler).catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}
async function runInteractionOwrtCmd(context) {
  const name = 'OWRTCMD 新建节点安装命令切换 OpenWrt（wget/打码/自签/390px 截图）'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  let createdNodeId = 0

  try {
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    const createBtn = page.getByRole('button', { name: '新建服务器' }).first()
    await createBtn.waitFor({ state: 'visible', timeout: 10000 })
    await createBtn.click()

    const nameInput = page.locator('#node-name')
    await nameInput.waitFor({ state: 'visible', timeout: 8000 })
    await nameInput.fill('ui-owrtcmd-node')

    const createRespPromise = page.waitForResponse(
      (res) => res.url().includes('/api/nodes') && res.request().method() === 'POST',
      { timeout: 15000 },
    )
    await page.getByRole('button', { name: '创建并生成令牌' }).click()
    const createResp = await createRespPromise
    const createJson = await createResp.json()
    createdNodeId = createJson?.node?.id || 0

    const installBox = page.locator('[data-install-command-box]').first()
    const uninstallBox = page.locator('[data-uninstall-command-box]').first()
    await installBox.waitFor({ state: 'visible', timeout: 10000 })

    // 默认应为 Linux（curl）
    const linuxCmd = (await installBox.innerText()).trim()
    if (!linuxCmd.startsWith('curl -fsSL')) {
      issues.push(`默认安装命令期望以 curl -fsSL 开头，实际：${linuxCmd}`)
    }

    // 切换为 OpenWrt
    await page.getByRole('button', { name: 'OpenWrt', exact: true }).first().click()
    await page.getByText('需 OpenWrt 22.03 及以上，x86_64 或 arm64；缺少的依赖会自动安装').first().waitFor({ state: 'visible', timeout: 5000 })

    const owrtCmd = (await installBox.innerText()).trim()
    const owrtUninstall = (await uninstallBox.innerText()).trim()
    if (!owrtCmd.startsWith('wget -O -')) {
      issues.push(`切换 OpenWrt 后安装命令期望以 wget -O - 开头，实际：${owrtCmd}`)
    }
    if (!owrtCmd.includes('••••')) {
      issues.push(`OpenWrt 模式下令牌默认应打码，实际：${owrtCmd}`)
    }
    if (!owrtUninstall.startsWith('wget -O -')) {
      issues.push(`切换 OpenWrt 后卸载命令期望以 wget -O - 开头，实际：${owrtUninstall}`)
    }

    // 1440px 亮色弹窗截图（OpenWrt 选中、令牌打码）
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'owrtcmd-dialog-light.png'), fullPage: false })

    // 390px 移动端无溢出校验与截图（OpenWrt 选中、令牌打码）
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    const overflow390 = await page.evaluate(() => ({
      sw: document.documentElement.scrollWidth,
      iw: window.innerWidth,
    }))
    if (overflow390.sw > overflow390.iw + 2) {
      issues.push(`390px OpenWrt 弹窗存在横向溢出 (${overflow390.sw} > ${overflow390.iw})`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'owrtcmd-dialog-390.png'), fullPage: false })

    // 勾选自签证书，校验 --no-check-certificate 与 --insecure
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.getByLabel('自签证书 (--insecure)').first().click()
    const owrtIns = (await installBox.innerText()).trim()
    if (!owrtIns.includes('--no-check-certificate') || !owrtIns.includes('--insecure')) {
      issues.push(`OpenWrt 自签模式缺少 --no-check-certificate 或 --insecure，实际：${owrtIns}`)
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (createdNodeId > 0) {
      await page
        .evaluate(async (id) => {
          await fetch(`/api/nodes/${id}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, createdNodeId)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

const HIDDEN_SUB_NODE = 'Demo Hidden Sub Node'

async function runInteractionOverviewRedesign(authCtx) {
  const name = 'interaction:overview-redesign'
  const page = await authCtx.newPage()
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const nowSec = Math.floor(Date.now() / 1000)
  const countries = ['HK', 'JP', 'SG', 'US', 'DE', 'GB', 'KR', 'TW', 'NL', 'FR']
  const protocols = ['vless', 'trojan', 'hysteria2', 'shadowsocks', 'anytls', 'vmess']

  function buildDemoDataset(nodeCount, subNodeCount) {
    const nodes = []
    const servers = []
    const overviewNodes = []
    const probeNodes = []
    const probeCells = []

    for (let i = 1; i <= nodeCount; i++) {
      const cc = countries[(i - 1) % countries.length]
      const online = i <= Math.max(1, nodeCount - 2)
      const pending = nodeCount > 1 && i === nodeCount
      const lastSeen = pending ? 0 : online ? nowSec - 10 : nowSec - 7200
      const quotaBytes = i <= Math.min(6, nodeCount) ? 500 * 1024 * 1024 * 1024 : 0
      const quotaUsed = quotaBytes > 0 ? Math.round(quotaBytes * (0.92 - (i - 1) * 0.12)) : 0
      const rxBps = online ? (nodeCount + 2 - i) * 1800000 : 0
      const txBps = online ? (nodeCount + 2 - i) * 2400000 : 0
      const upBytes = (nodeCount + 1 - i) * 3_500_000_000
      const downBytes = (nodeCount + 1 - i) * 9_200_000_000

      nodes.push({
        id: 100 + i,
        name: `Demo ${cc} ${String(i).padStart(2, '0')}`,
        address: `203.0.113.${10 + i}`,
        relay_address: '',
        // 偶数节点未手动设置地区，只有自动识别结果，概览也应显示国旗
        country_code: i % 2 === 0 ? '' : cc,
        effective_country_code: cc,
        enabled: true,
        online,
        revision: 12,
        applied_rev: online && i === 3 ? 11 : online ? 12 : 12,
        agent_version: '1.0.4',
        upgrade_available: nodeCount > 1 && i === 2,
        last_seen_at: lastSeen,
        created_at: nowSec - 86400 * 15,
        updated_at: nowSec - 60,
        quota_bytes: quotaBytes,
        quota_reset_day: 1,
        quota_exceeded: false,
        quota: quotaBytes > 0
          ? {
              quota_bytes: quotaBytes,
              used_bytes: quotaUsed,
              exceeded: quotaUsed >= quotaBytes,
              reset_day: 1,
            }
          : null,
        status: online
          ? {
              time: nowSec - 5,
              revision: 12,
              cpu_pct: 18 + (i % 25),
              load1: 0.4,
              load5: 0.35,
              load15: 0.3,
              mem_used: 512 * 1024 * 1024,
              mem_total: 2048 * 1024 * 1024,
              disk_used: 8 * 1024 * 1024 * 1024,
              disk_total: 40 * 1024 * 1024 * 1024,
              net_rx_bps: rxBps,
              net_tx_bps: txBps,
              net_rx_total: downBytes,
              net_tx_total: upBytes,
              uptime: 86400 * 12,
              proxy_conns: 12 + (i % 15),
            }
          : null,
      })

      servers.push({
        node_id: 100 + i,
        node_name: `Demo ${cc} ${String(i).padStart(2, '0')}`,
        nic_rx: downBytes,
        nic_tx: upBytes,
        nic_total: upBytes + downBytes,
        proxy_up: Math.round(upBytes * 0.7),
        proxy_down: Math.round(downBytes * 0.7),
        proxy_total: Math.round((upBytes + downBytes) * 0.7),
        forward_up: Math.round(upBytes * 0.25),
        forward_down: Math.round(downBytes * 0.25),
        forward_total: Math.round((upBytes + downBytes) * 0.25),
        outbound_up: 0,
        outbound_down: 0,
        outbound_total: 0,
        other: Math.round((upBytes + downBytes) * 0.05),
      })

      overviewNodes.push({
        node_id: 100 + i,
        node_name: `Demo ${cc} ${String(i).padStart(2, '0')}`,
        up: upBytes,
        down: downBytes,
      })

      probeNodes.push({ id: 100 + i, name: `Demo ${cc} ${String(i).padStart(2, '0')}`, online })
      if (online && i <= 8) {
        for (let t = 1; t <= 3; t++) {
          probeCells.push({
            node_id: 100 + i,
            target_id: t,
            sent: 20,
            lost: i === 2 && t === 1 ? 2 : i === 4 && t === 1 ? 1 : 0,
            loss_pct: i === 2 && t === 1 ? 10 : i === 4 && t === 1 ? 5 : 0,
            min_ms: 20 + i * 15 + t * 8,
            avg_ms: 30 + i * 20 + t * 14,
            max_ms: 50 + i * 25 + t * 18,
            jitter_ms: 4 + i + t,
            last_ts: nowSec - 30,
            error: '',
          })
        }
      }
    }

    const subNodeItems = []
    for (let j = 1; j <= subNodeCount; j++) {
      const nodeIdx = (j - 1) % nodeCount
      const landing = nodes[nodeIdx]
      const isRelay = nodeCount > 1 && j % 3 === 0
      const proto = protocols[(j - 1) % protocols.length]
      const up = (subNodeCount + 1 - j) * 1_600_000_000
      const down = (subNodeCount + 1 - j) * 4_800_000_000
      subNodeItems.push({
        id: 500 + j,
        kind: isRelay ? 'relay' : 'direct',
        display_name: isRelay
          ? `Demo Relay → ${landing.name} (${proto.toUpperCase()})`
          : `${landing.name} ${proto.toUpperCase()}`,
        protocol: proto,
        inbound_id: 300 + j,
        forward_id: isRelay ? 400 + j : null,
        landing_node_id: landing.id,
        landing_node_name: landing.name,
        relay_node_id: isRelay ? nodes[0].id : 0,
        relay_node_name: isRelay ? nodes[0].name : '',
        visible: j !== subNodeCount || subNodeCount === 1,
        disabled: false,
        up,
        down,
        estimated: !isRelay && nodeCount > 1 && j % 2 === 0,
      })
    }

    const hourlyPts = []
    const baseHour = Math.floor(nowSec / 3600) * 3600
    for (let h = 23; h >= 0; h--) {
      hourlyPts.push({
        time: baseHour - h * 3600,
        up: Math.round((1.5 + Math.sin(h / 3) * 0.6) * 1024 * 1024 * 1024),
        down: Math.round((4.2 + Math.cos(h / 4) * 1.4) * 1024 * 1024 * 1024),
      })
    }

    const users = [
      {
        id: 1,
        name: 'demo-alice',
        enabled: true,
        note: '',
        created_at: nowSec - 86400 * 30,
        updated_at: nowSec - 100,
        last_active_at: nowSec - 30,
        online: true,
        online_conns: 18,
        today_up: 6_200_000_000,
        today_down: 18_400_000_000,
        month_up: 82_000_000_000,
        month_down: 264_000_000_000,
        sub_risk: 'none',
        plans: [
          {
            id: 11,
            plan_id: 1,
            plan_name: 'Demo Pro',
            used_bytes: 92 * 1024 * 1024 * 1024,
            quota_bytes: 100 * 1024 * 1024 * 1024,
            extra_bytes: 0,
            expires_at: nowSec + 5 * 86400,
            status: 'active',
            priority: 1,
            period_start: nowSec - 25 * 86400,
            period_end: nowSec + 5 * 86400,
          },
        ],
      },
      {
        id: 2,
        name: 'demo-bob',
        enabled: true,
        note: '',
        created_at: nowSec - 86400 * 20,
        updated_at: nowSec - 100,
        last_active_at: nowSec - 120,
        online: true,
        online_conns: 9,
        today_up: 3_100_000_000,
        today_down: 11_200_000_000,
        month_up: 45_000_000_000,
        month_down: 142_000_000_000,
        sub_risk: 'none',
        plans: [
          {
            id: 12,
            plan_id: 2,
            plan_name: 'Demo Standard',
            used_bytes: 38 * 1024 * 1024 * 1024,
            quota_bytes: 50 * 1024 * 1024 * 1024,
            extra_bytes: 0,
            expires_at: nowSec + 18 * 86400,
            status: 'active',
            priority: 1,
            period_start: nowSec - 12 * 86400,
            period_end: nowSec + 18 * 86400,
          },
        ],
      },
    ]

    const overview = {
      today: { up: 18_500_000_000, down: 54_200_000_000 },
      month: { up: 320_000_000_000, down: 980_000_000_000 },
      yesterday_same_time: { up: 15_200_000_000, down: 46_000_000_000 },
      last_month_same_time: { up: 340_000_000_000, down: 1_020_000_000_000 },
      today_peak_bps: 64_000_000,
      nodes: overviewNodes,
      users: users.map((u) => ({
        user_id: u.id,
        name: u.name,
        today_up: u.today_up,
        today_down: u.today_down,
        month_up: u.month_up,
        month_down: u.month_down,
      })),
      online_users: users.length,
    }

    const forwards =
      nodeCount > 1
        ? [
            {
              id: 403,
              node_id: nodes[0].id,
              node_name: nodes[0].name,
              tag: 'fwd-demo-1',
              name: 'Demo Relay HK→JP',
              listen: '0.0.0.0',
              port: 24433,
              network: 'tcp+udp',
              targets: [{ addr: '198.51.100.12:443', weight: 1 }],
              health_check: true,
              conn_log: false,
              udp_idle_sec: 60,
              enabled: true,
              remark: '',
              status: 'ok',
              error: '',
              health: [{ addr: '198.51.100.12:443', ok: true, latency_ms: 28, checked_at: nowSec - 20 }],
              today_up: 4_200_000_000,
              today_down: 11_500_000_000,
              month_up: 88_000_000_000,
              month_down: 210_000_000_000,
            },
          ]
        : []

    const certificates = [
      {
        id: 1,
        name: 'demo-edge.example.com',
        domains: ['demo-edge.example.com'],
        source: 'acme',
        not_before: nowSec - 86400 * 80,
        not_after: nowSec + 10 * 86400,
        issuer: 'Demo CA',
        auto_renew: true,
        needs_reentry: false,
        in_use_count: 2,
        expiring_soon: true,
      },
    ]

    const probeMatrix = {
      window_sec: 900,
      nodes: probeNodes,
      targets: [
        {
          id: 1,
          name: 'Demo Target A',
          kind: 'custom',
          addr: '198.51.100.1:443',
          port: 443,
          enabled: true,
        },
        {
          id: 2,
          name: 'Demo Target B',
          kind: 'custom',
          addr: '198.51.100.2:443',
          port: 443,
          enabled: true,
        },
        {
          id: 3,
          name: 'Demo Target C',
          kind: 'custom',
          addr: '198.51.100.3:443',
          port: 443,
          enabled: true,
        },
      ],
      cells: probeCells,
    }

    return { nodes, servers, subNodeItems, hourlyPts, users, overview, forwards, certificates, probeMatrix }
  }

  let currentData = buildDemoDataset(20, 15)
  const requestedSubRanges = new Set()

  async function verifyLayout(label, width, height, checkMargins, checkCardWhitespace = false) {
    await page.setViewportSize({ width, height })
    await page.waitForTimeout(350)
    const metrics = await page.evaluate(() => {
      const overflowX = document.documentElement.scrollWidth > window.innerWidth + 1
      const rowChecks = []
      const rowSelectors = [
        { name: 'row1-kpi', sel: '[data-overview-row="1"] > *' },
        { name: 'row2-traffic-attention', sel: '[data-overview-row="2"] > *' },
        { name: 'row3-usage-rank', sel: '[data-overview-row-cards="usage-rank"] > *' },
        { name: 'row4-insights', sel: '[data-overview-row-cards="insights"] > *' },
      ]
      for (const r of rowSelectors) {
        const els = Array.from(document.querySelectorAll(r.sel))
        if (els.length < 2) continue
        const groups = []
        for (const el of els) {
          const rect = el.getBoundingClientRect()
          if (rect.height === 0) continue
          let g = groups.find((x) => Math.abs(x.top - rect.top) <= 4)
          if (!g) {
            g = { top: rect.top, bottoms: [] }
            groups.push(g)
          }
          g.bottoms.push(rect.bottom)
        }
        for (const g of groups) {
          if (g.bottoms.length < 2) continue
          const diff = Math.max(...g.bottoms) - Math.min(...g.bottoms)
          rowChecks.push({ row: r.name, diff: Number(diff.toFixed(2)) })
        }
      }

      // 检查第四行三张卡头等高
      const insightHeaders = Array.from(
        document.querySelectorAll('[data-overview-row-cards="insights"] > [data-card] > :first-child'),
      )
      let insightHeaderDiff = 0
      if (insightHeaders.length >= 2) {
        const hs = insightHeaders.map((h) => h.getBoundingClientRect().height)
        insightHeaderDiff = Number((Math.max(...hs) - Math.min(...hs)).toFixed(2))
      }

      // 检查每张卡内最后一个内容元素底边到卡片内边距底边的空白 <= 48px
      const cardGaps = []
      const cards = Array.from(document.querySelectorAll('[data-card]'))
      for (const card of cards) {
        const cardId = card.getAttribute('data-card') || 'unknown'
        const contentContainer = card.querySelector('[data-card-content-end]')
        if (!contentContainer) continue
        const cardContent = contentContainer.closest('[data-card] > :last-child') || card
        const contentStyle = window.getComputedStyle(cardContent)
        const padBottom = parseFloat(contentStyle.paddingBottom || '0') || 0
        const innerBottom = card.getBoundingClientRect().bottom - padBottom
        const children = Array.from(contentContainer.children).filter(
          (ch) => ch.getBoundingClientRect().height > 0 && ch.getAttribute('aria-hidden') !== 'true',
        )
        const lastEl = children.length > 0 ? children[children.length - 1] : contentContainer
        const lastBottom = lastEl.getBoundingClientRect().bottom
        const gap = Math.max(0, innerBottom - lastBottom)
        cardGaps.push({ card: cardId, gap: Number(gap.toFixed(1)) })
      }

      const mainEl = document.querySelector('main')
      const parentEl = mainEl?.parentElement
      let leftMarginPct = 0
      let rightMarginPct = 0
      if (mainEl && parentEl) {
        const pr = parentEl.getBoundingClientRect()
        const mr = mainEl.getBoundingClientRect()
        if (pr.width > 0) {
          leftMarginPct = ((mr.left - pr.left) / pr.width) * 100
          rightMarginPct = ((pr.right - mr.right) / pr.width) * 100
        }
      }

      return { overflowX, rowChecks, insightHeaderDiff, cardGaps, leftMarginPct, rightMarginPct }
    })

    if (metrics.overflowX) {
      issues.push(`${label} (${width}px) 出现横向溢出`)
    }
    for (const rc of metrics.rowChecks) {
      if (rc.diff > 2) {
        issues.push(`${label} (${width}px) ${rc.row} 同行卡片底边差 ${rc.diff}px > 2px`)
      }
    }
    if (width >= 1024 && metrics.insightHeaderDiff > 2) {
      issues.push(`${label} (${width}px) 第四行卡头高度差 ${metrics.insightHeaderDiff}px > 2px`)
    }
    if (checkCardWhitespace) {
      for (const cg of metrics.cardGaps) {
        if (cg.gap > 48) {
          issues.push(`${label} (${width}px) 卡片 [${cg.card}] 底部留白 ${cg.gap}px > 48px`)
        }
      }
    }
    if (checkMargins) {
      if (metrics.leftMarginPct > 5 || metrics.rightMarginPct > 5) {
        issues.push(
          `${label} (${width}px) 内容区两侧留白过大：左 ${metrics.leftMarginPct.toFixed(1)}%，右 ${metrics.rightMarginPct.toFixed(1)}%（要求各 <= 5%）`,
        )
      }
    }
  }

  try {
    await page.route('**/api/nodes', async (route) => {
      if (route.request().method() !== 'GET') return route.continue()
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ nodes: currentData.nodes }),
      })
    })
    await page.route('**/api/stats/overview', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(currentData.overview),
      })
    })
    await page.route('**/api/stats/traffic*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          granularity: 'hour',
          from: nowSec - 86400,
          to: nowSec,
          points: currentData.hourlyPts,
        }),
      })
    })
    await page.route('**/api/stats/sub-nodes*', async (route) => {
      const url = new URL(route.request().url())
      const range = url.searchParams.get('range') || 'today'
      requestedSubRanges.add(range)
      const scale = range === '7d' ? 5 : range === 'month' ? 18 : 1
      const hiddenItem = {
        ...currentData.subNodeItems[0],
        id: 99999,
        display_name: HIDDEN_SUB_NODE,
        visible: false,
        up: 9e12,
        down: 9e12,
      }
      const items = [hiddenItem, ...currentData.subNodeItems].map((it) => ({
        ...it,
        up: it.up * scale,
        down: it.down * scale,
      }))
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          range,
          from: nowSec - 86400,
          to: nowSec,
          total_up: items.reduce((s, x) => s + x.up, 0),
          total_down: items.reduce((s, x) => s + x.down, 0),
          has_estimated: items.some((x) => x.estimated),
          items,
        }),
      })
    })
    await page.route('**/api/traffic/servers*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          from: nowSec - 86400,
          to: nowSec,
          summary: {
            nic_rx: 1,
            nic_tx: 1,
            nic_total: 2,
            proxy_up: 1,
            proxy_down: 1,
            proxy_total: 2,
            forward_up: 0,
            forward_down: 0,
            forward_total: 0,
            outbound_up: 0,
            outbound_down: 0,
            outbound_total: 0,
            other: 0,
          },
          servers: currentData.servers,
          daily: [],
        }),
      })
    })
    await page.route('**/api/forwards*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ forwards: currentData.forwards }),
      })
    })
    await page.route('**/api/users', async (route) => {
      if (route.request().method() !== 'GET') return route.continue()
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ users: currentData.users }),
      })
    })
    await page.route('**/api/certificates', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ certificates: currentData.certificates }),
      })
    })
    await page.route('**/api/probe-matrix', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(currentData.probeMatrix),
      })
    })
    await page.route('**/api/system/update', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          current_version: '1.0.11',
          latest_version: '1.0.11',
          has_update: false,
          ignored_version: '',
          enabled: true,
        }),
      })
    })

    // 1. 20 节点 + 15 订阅节点：1920 亮色
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      localStorage.setItem('zproxy-theme', 'light')
      document.documentElement.classList.remove('dark')
    })
    await page.locator('[data-overview-page="v2"]').waitFor({ state: 'visible', timeout: 10000 })
    await page.locator('[data-card="server-usage"]').waitFor({ state: 'visible', timeout: 10000 })
    await page.locator('[data-card="sub-node-usage"]').waitFor({ state: 'visible', timeout: 10000 })

    // 国旗：自动识别地区的服务器也要显示；已隐藏的订阅节点不列出
    const flagRe = /[\u{1F1E6}-\u{1F1FF}]{2}/u
    const serverRows = await page.locator('[data-card="server-usage"] a[href*="/nodes/"]').allInnerTexts()
    if (serverRows.length === 0) issues.push('概览服务器用量没有任何行')
    for (const t of serverRows) {
      if (!flagRe.test(t)) issues.push(`概览服务器缺少国旗：${t.replace(/\s+/g, ' ').slice(0, 60)}`)
    }
    const subCardText = await page.locator('[data-card="sub-node-usage"]').innerText()
    if (subCardText.includes(HIDDEN_SUB_NODE)) issues.push('概览订阅节点用量列出了已隐藏的节点')
    if ((await page.locator('aside a[href$="/nodes"]').filter({ hasText: /^服务器/ }).count()) === 0) {
      issues.push('侧栏「服务器」导航项缺失')
    }

    // 断言三块旧内容已移除
    const oldVersionBanner = await page.locator('[data-card="version-upgrade"]').count()
    if (oldVersionBanner > 0) issues.push('旧「主控版本」横条未移除')
    const bodyText = await page.locator('main').innerText()
    if (bodyText.includes('节点健康状况')) issues.push('旧「节点健康状况」卡片未移除')
    if (bodyText.includes('最近操作审计')) issues.push('旧「最近操作审计」卡片未移除')

    await verifyLayout('20-nodes-light', 1920, 1080, true, true)
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, 'overview-1920-light.png'),
      fullPage: true,
    })

    // 2. 切换 今日 / 近 7 天 / 本月
    await page.getByRole('button', { name: '近 7 天' }).click()
    await page.waitForTimeout(250)
    await page.getByRole('button', { name: '本月' }).click()
    await page.waitForTimeout(250)
    if (!requestedSubRanges.has('7d') || !requestedSubRanges.has('month')) {
      issues.push(`时间范围切换未触发对应请求，已请求：${Array.from(requestedSubRanges).join(',')}`)
    }
    await page.getByRole('button', { name: '今日' }).click()
    await page.waitForTimeout(200)

    // 3. 1920 暗色截图
    await page.evaluate(() => {
      localStorage.setItem('zproxy-theme', 'dark')
      document.documentElement.classList.add('dark')
    })
    await page.waitForTimeout(250)
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, 'overview-1920-dark.png'),
      fullPage: true,
    })

    // 4. 恢复亮色，检查 1440 和 1280 底边对齐 + 留白 <= 48px + 1440 截图
    await page.evaluate(() => {
      localStorage.setItem('zproxy-theme', 'light')
      document.documentElement.classList.remove('dark')
    })
    await verifyLayout('20-nodes-light', 1440, 900, false, true)
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, 'overview-1440-light.png'),
      fullPage: true,
    })
    await verifyLayout('20-nodes-light', 1280, 800, false, true)

    // 5. 390px 窄屏无横向溢出 + 截图
    await verifyLayout('20-nodes-mobile', 390, 844, false, false)
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, 'overview-390-light.png'),
      fullPage: true,
    })

    // 6. 3 节点 1920 & 1440：等高且每卡底部留白 <= 48px
    currentData = buildDemoDataset(3, 4)
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('[data-overview-page="v2"]').waitFor({ state: 'visible', timeout: 10000 })
    await verifyLayout('3-nodes-light', 1920, 1080, true, true)
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, 'overview-3nodes-1920-light.png'),
      fullPage: true,
    })
    await verifyLayout('3-nodes-light', 1440, 900, false, true)

    // 7. 单节点 1920 & 1440：等高且每卡底部留白 <= 48px
    currentData = buildDemoDataset(1, 1)
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('[data-overview-page="v2"]').waitFor({ state: 'visible', timeout: 10000 })
    await verifyLayout('1-node-light', 1920, 1080, true, true)
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, 'overview-1node-1920-light.png'),
      fullPage: true,
    })
    await verifyLayout('1-node-light', 1440, 900, false, true)

    // 8. INSIGHTGAP：多组合验证（协议数 1/2/3/6 × 线路质量 1/3/6 行 × 到期额度 1/3/8 条）
    const buildInsightComboDataset = (protoCount, probeRowCount, expiryCount) => {
      const base = buildDemoDataset(Math.max(6, probeRowCount), Math.max(8, protoCount * 3))
      const allProtos = ['vless', 'snell', 'trojan', 'hysteria2', 'anytls', 'ss2022']
      const pickedProtos = allProtos.slice(0, protoCount)
      const subItems = []
      const perProto = protoCount === 1 ? 6 : protoCount <= 3 ? 4 : 2
      let sid = 700
      for (let pIdx = 0; pIdx < pickedProtos.length; pIdx++) {
        const proto = pickedProtos[pIdx]
        for (let k = 1; k <= perProto; k++) {
          sid += 1
          const landing = base.nodes[(pIdx * perProto + k - 1) % base.nodes.length]
          const isRelay = k % 2 === 0
          subItems.push({
            id: sid,
            kind: isRelay ? 'relay' : 'direct',
            display_name: isRelay
              ? `Demo Relay → ${landing.name} ${proto.toUpperCase()} #${k}`
              : `${landing.name} ${proto.toUpperCase()} #${k}`,
            protocol: proto,
            inbound_id: 300 + k,
            forward_id: isRelay ? 403 : null,
            landing_node_id: landing.id,
            landing_node_name: landing.name,
            relay_node_id: isRelay ? base.nodes[0].id : 0,
            relay_node_name: isRelay ? base.nodes[0].name : '',
            visible: true,
            disabled: false,
            up: (perProto + 2 - k) * (protoCount + 1 - pIdx) * 800_000_000,
            down: (perProto + 2 - k) * (protoCount + 1 - pIdx) * 2_400_000_000,
            estimated: false,
          })
        }
      }

      // 构造精确 probeRowCount 行的线路质量数据；第 1 台服务器全超时（100% 丢包 0ms），第 2 台部分目标不通
      const probeNodes = base.nodes.slice(0, Math.max(1, probeRowCount)).map((n) => ({
        id: n.id,
        name: n.name,
        online: true,
      }))
      const probeCells = []
      for (let i = 0; i < probeRowCount; i++) {
        const nd = probeNodes[i]
        const targetsForRow = probeRowCount <= 2 ? [1] : [1, 2]
        for (const tid of targetsForRow) {
          const allLost = i === 0
          const partialLost = i === 1 && tid === 1
          const lost = allLost || partialLost
          probeCells.push({
            node_id: nd.id,
            target_id: tid,
            sent: 20,
            lost: lost ? 20 : 0,
            loss_pct: lost ? 100 : 0,
            min_ms: lost ? 0 : 25 + i * 12 + tid * 6,
            avg_ms: lost ? 0 : 35 + i * 18 + tid * 8,
            max_ms: lost ? 0 : 55 + i * 20 + tid * 10,
            jitter_ms: lost ? 0 : 3 + i,
            last_ts: nowSec - 20,
            error: lost ? 'timeout' : '',
          })
        }
      }

      // 构造精确 expiryCount 条即将到期与额度记录（清掉节点的 quota 触发以免多算，用用户套餐精确控制条数）
      const cleanNodes = base.nodes.map((n) => ({
        ...n,
        quota_bytes: 0,
        quota_exceeded: false,
        quota: null,
      }))
      const expiryUsers = Array.from({ length: expiryCount }, (_, idx) => ({
        id: 20 + idx,
        name: `demo-exp-${String(idx + 1).padStart(2, '0')}`,
        enabled: true,
        note: '',
        created_at: nowSec - 86400 * 30,
        updated_at: nowSec - 100,
        last_active_at: nowSec - 30,
        online: true,
        online_conns: 2,
        today_up: 1_000_000_000,
        today_down: 2_500_000_000,
        month_up: 15_000_000_000,
        month_down: 45_000_000_000,
        sub_risk: 'none',
        plans: [
          {
            id: 200 + idx,
            plan_id: 1,
            plan_name: 'Demo Monthly',
            used_bytes: (85 + (idx % 12)) * 1024 * 1024 * 1024,
            quota_bytes: 100 * 1024 * 1024 * 1024,
            extra_bytes: 0,
            expires_at: nowSec + (idx + 1) * 86400,
            status: 'active',
            priority: 1,
            period_start: nowSec - 20 * 86400,
            period_end: nowSec + (idx + 1) * 86400,
          },
        ],
      }))

      return {
        ...base,
        nodes: cleanNodes,
        subNodeItems: subItems,
        users: expiryUsers,
        certificates: [],
        probeMatrix: {
          ...base.probeMatrix,
          nodes: probeNodes,
          cells: probeCells,
        },
      }
    }

    const verifyInsightCombo = async (comboLabel, width, height, sufficient) => {
      await page.setViewportSize({ width, height })
      await page.waitForTimeout(300)
      const res = await page.evaluate((isSufficient) => {
        const fails = []
        const overflowX = document.documentElement.scrollWidth > window.innerWidth + 1
        if (overflowX) fails.push(`横向溢出`)
        const cards = Array.from(
          document.querySelectorAll('[data-overview-row-cards="insights"] > [data-card]'),
        )
        if (window.innerWidth >= 1024 && cards.length >= 2) {
          const bottoms = cards.map((c) => c.getBoundingClientRect().bottom)
          const bDiff = Math.max(...bottoms) - Math.min(...bottoms)
          if (bDiff > 2) fails.push(`底边差 ${bDiff.toFixed(1)}px > 2px`)
        }
        for (const card of cards) {
          const cid = card.getAttribute('data-card') || 'unknown'
          const container = card.querySelector('[data-card-content-end]')
          if (!container) continue

          // 数据充足组合在桌面宽屏：检查可见文字内容间距 <= 40px、单行高度 <= 72px、相邻块间距 <= 28px、底部留白 <= 48px
          if (isSufficient && window.innerWidth >= 1024) {
            const getTextBounds = (el) => {
              const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT)
              let top = Infinity
              let bottom = -Infinity
              let node
              while ((node = walker.nextNode())) {
                if (!node.textContent || !node.textContent.trim()) continue
                const range = document.createRange()
                range.selectNodeContents(node)
                const r = range.getBoundingClientRect()
                if (r.height > 0) {
                  top = Math.min(top, r.top)
                  bottom = Math.max(bottom, r.bottom)
                }
              }
              return top < bottom ? { top, bottom } : null
            }

            const checkAdjacentGaps = (el) => {
              const kids = Array.from(el.children).filter(
                (k) => k.getBoundingClientRect().height > 0 && k.getAttribute('aria-hidden') !== 'true',
              )
              for (let i = 1; i < kids.length; i++) {
                const gap = kids[i].getBoundingClientRect().top - kids[i - 1].getBoundingClientRect().bottom
                if (gap > 28) {
                  fails.push(`[${cid}] 相邻内容块间隙 ${gap.toFixed(1)}px > 28px`)
                }
              }
              for (const k of kids) {
                if (k.querySelector('[data-protocol-block]')) checkAdjacentGaps(k)
              }
            }
            checkAdjacentGaps(container)

            // 线路质量与到期额度：校验单行高度 <= 72px，且相邻两行实际文字内容垂直间距 <= 40px
            if (cid === 'probe-quality' || cid === 'expiry-quota') {
              const listRows = Array.from(container.children).filter(
                (k) => k.getBoundingClientRect().height > 0 && k.getAttribute('aria-hidden') !== 'true',
              )
              const textBounds = []
              for (const row of listRows) {
                const h = row.getBoundingClientRect().height
                if (h > 72) {
                  fails.push(`[${cid}] 单行高度 ${h.toFixed(1)}px > 72px`)
                }
                const tb = getTextBounds(row)
                if (tb) textBounds.push(tb)
              }
              for (let i = 1; i < textBounds.length; i++) {
                const textGap = textBounds[i].top - textBounds[i - 1].bottom
                if (textGap > 40) {
                  fails.push(`[${cid}] 相邻行文字间距 ${textGap.toFixed(1)}px > 40px`)
                }
              }
            }

            // 协议卡：校验协议块或条形项没有被拉出大片空白（相邻文字间距 <= 40px、块内非文字留白 <= 48px）
            if (cid === 'protocol-share') {
              const blocks = Array.from(container.querySelectorAll('[data-protocol-block]'))
              if (blocks.length > 0) {
                const blockBounds = []
                for (const blk of blocks) {
                  const br = blk.getBoundingClientRect()
                  const tb = getTextBounds(blk)
                  if (tb) {
                    blockBounds.push(tb)
                    const innerBlank = br.height - (tb.bottom - tb.top)
                    if (innerBlank > 48) {
                      fails.push(`[${cid}] 协议块内空白 ${innerBlank.toFixed(1)}px > 48px`)
                    }
                  }
                  const subLinks = Array.from(blk.querySelectorAll('a'))
                  const subBounds = []
                  for (const sl of subLinks) {
                    if (sl.getBoundingClientRect().height > 72) {
                      fails.push(`[${cid}] 协议明细行高度 ${sl.getBoundingClientRect().height.toFixed(1)}px > 72px`)
                    }
                    const stb = getTextBounds(sl)
                    if (stb) subBounds.push(stb)
                  }
                  for (let i = 1; i < subBounds.length; i++) {
                    const sg = subBounds[i].top - subBounds[i - 1].bottom
                    if (sg > 40) fails.push(`[${cid}] 协议明细相邻文字间距 ${sg.toFixed(1)}px > 40px`)
                  }
                }
                for (let i = 1; i < blockBounds.length; i++) {
                  const bg = blockBounds[i].top - blockBounds[i - 1].bottom
                  if (bg > 40) fails.push(`[${cid}] 相邻协议块文字间距 ${bg.toFixed(1)}px > 40px`)
                }
              } else {
                const barRows = Array.from(container.children).filter(
                  (k) => k.getBoundingClientRect().height > 0,
                )
                const barBounds = []
                for (const row of barRows) {
                  if (row.getBoundingClientRect().height > 72) {
                    fails.push(`[${cid}] 协议条形行高度 ${row.getBoundingClientRect().height.toFixed(1)}px > 72px`)
                  }
                  const tb = getTextBounds(row)
                  if (tb) barBounds.push(tb)
                }
                for (let i = 1; i < barBounds.length; i++) {
                  const tg = barBounds[i].top - barBounds[i - 1].bottom
                  if (tg > 40) fails.push(`[${cid}] 协议条形相邻文字间距 ${tg.toFixed(1)}px > 40px`)
                }
              }
            }

            // 底部留白 <= 48px
            const cardContent = container.closest('[data-card] > :last-child') || card
            const padBottom = parseFloat(window.getComputedStyle(cardContent).paddingBottom || '0') || 0
            const innerBottom = card.getBoundingClientRect().bottom - padBottom
            const kids = Array.from(container.children).filter(
              (k) => k.getBoundingClientRect().height > 0 && k.getAttribute('aria-hidden') !== 'true',
            )
            const lastEl = kids.length > 0 ? kids[kids.length - 1] : container
            const bottomGap = Math.max(0, innerBottom - lastEl.getBoundingClientRect().bottom)
            if (bottomGap > 48) {
              fails.push(`[${cid}] 底部留白 ${bottomGap.toFixed(1)}px > 48px`)
            }
          }

          // 任意可见行均不得被祖先 overflow 裁切
          const rows = Array.from(card.querySelectorAll('a, [data-protocol-block]'))
          for (const r of rows) {
            const rr = r.getBoundingClientRect()
            if (rr.height === 0) continue
            let p = r.parentElement
            while (p && p !== card) {
              const st = window.getComputedStyle(p)
              if (st.overflowY !== 'visible' && st.overflowY !== '') {
                const pr = p.getBoundingClientRect()
                if (rr.bottom > pr.bottom + 1 || rr.top < pr.top - 1) {
                  fails.push(
                    `[${cid}] 行被祖先 overflow 裁切 (${rr.bottom.toFixed(1)} > ${pr.bottom.toFixed(1)})`,
                  )
                  break
                }
              }
              p = p.parentElement
            }
          }
        }
        return fails
      }, sufficient)

      for (const f of res) {
        issues.push(`${comboLabel} (${width}px): ${f}`)
      }
    }

    const insightCombos = [
      { label: 'insight-2proto-6probe-8expiry', protoCount: 2, probeRowCount: 6, expiryCount: 8, sufficient: true },
      { label: 'insight-1proto-6probe-8expiry', protoCount: 1, probeRowCount: 6, expiryCount: 8, sufficient: true },
      { label: 'insight-3proto-6probe-8expiry', protoCount: 3, probeRowCount: 6, expiryCount: 8, sufficient: true },
      { label: 'insight-3proto-3probe-3expiry', protoCount: 3, probeRowCount: 3, expiryCount: 3, sufficient: true },
      { label: 'insight-1proto-3probe-3expiry', protoCount: 1, probeRowCount: 3, expiryCount: 3, sufficient: true },
      { label: 'insight-2proto-3probe-3expiry', protoCount: 2, probeRowCount: 3, expiryCount: 3, sufficient: true },
      { label: 'insight-6proto-6probe-8expiry', protoCount: 6, probeRowCount: 6, expiryCount: 8, sufficient: true },
      { label: 'insight-2proto-3probe-8expiry', protoCount: 2, probeRowCount: 3, expiryCount: 8, sufficient: true },
      { label: 'insight-2proto-1probe-1expiry', protoCount: 2, probeRowCount: 1, expiryCount: 1, sufficient: false },
    ]

    for (const combo of insightCombos) {
      currentData = buildInsightComboDataset(combo.protoCount, combo.probeRowCount, combo.expiryCount)
      await page.setViewportSize({ width: 1920, height: 1080 })
      await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(page)
      await page.evaluate(() => {
        localStorage.setItem('zproxy-theme', 'light')
        document.documentElement.classList.remove('dark')
      })
      await page.locator('[data-overview-row-cards="insights"]').waitFor({ state: 'visible', timeout: 10000 })
      await page.locator('[data-card="probe-quality"] a').first().waitFor({ state: 'visible', timeout: 10000 })
      await page.locator('[data-card="expiry-quota"] a').first().waitFor({ state: 'visible', timeout: 10000 })

      // 断言 100% 丢包服务器显示「超时」而非「0 ms」，且协议明细不含隐藏节点
      const probeCardText = await page.locator('[data-card="probe-quality"]').innerText()
      if (!probeCardText.includes('超时')) {
        issues.push(`${combo.label}: 线路质量卡未对 100% 丢包服务器显示「超时」`)
      }
      if (/\b0\s*ms\b/i.test(probeCardText)) {
        issues.push(`${combo.label}: 线路质量卡出现错误数值「0 ms」`)
      }
      const protoCardText = await page.locator('[data-card="protocol-share"]').innerText()
      if (protoCardText.includes(HIDDEN_SUB_NODE)) {
        issues.push(`${combo.label}: 协议用量占比卡列出了已隐藏订阅节点`)
      }

      await verifyInsightCombo(combo.label, 1920, 1080, combo.sufficient)
      if (combo.label === 'insight-2proto-6probe-8expiry') {
        await page.locator('[data-overview-row-cards="insights"]').scrollIntoViewIfNeeded()
        await page.waitForTimeout(150)
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, 'insight-2proto-1920-light.png'),
          fullPage: false,
        })
      }
      if (combo.label === 'insight-1proto-6probe-8expiry') {
        await page.locator('[data-overview-row-cards="insights"]').scrollIntoViewIfNeeded()
        await page.waitForTimeout(150)
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, 'insight-1proto-1920-light.png'),
          fullPage: false,
        })
      }

      await verifyInsightCombo(combo.label, 1440, 900, combo.sufficient)
      if (combo.label === 'insight-3proto-3probe-3expiry') {
        await page.locator('[data-overview-row-cards="insights"]').scrollIntoViewIfNeeded()
        await page.waitForTimeout(150)
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, 'insight-3proto-1440-light.png'),
          fullPage: false,
        })
      }
      if (combo.label === 'insight-3proto-6probe-8expiry') {
        await page.locator('[data-overview-row-cards="insights"]').scrollIntoViewIfNeeded()
        await page.waitForTimeout(150)
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, 'insight-3proto-6row-1440-light.png'),
          fullPage: false,
        })
      }

      if (combo.label === 'insight-2proto-6probe-8expiry') {
        // 1440 暗色截图
        await page.evaluate(() => {
          localStorage.setItem('zproxy-theme', 'dark')
          document.documentElement.classList.add('dark')
        })
        await page.waitForTimeout(200)
        await page.locator('[data-overview-row-cards="insights"]').scrollIntoViewIfNeeded()
        await page.waitForTimeout(150)
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, 'insight-2proto-1440-dark.png'),
          fullPage: false,
        })

        // 1280 亮色验证
        await page.evaluate(() => {
          localStorage.setItem('zproxy-theme', 'light')
          document.documentElement.classList.remove('dark')
        })
        await verifyInsightCombo(combo.label, 1280, 800, combo.sufficient)

        // 390 窄屏验证与截图
        await verifyInsightCombo(combo.label, 390, 844, false)
        await page.locator('[data-overview-row-cards="insights"]').scrollIntoViewIfNeeded()
        await page.waitForTimeout(150)
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, 'insight-2proto-390-light.png'),
          fullPage: false,
        })
      }
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

// NODESORT：节点管理页「调整顺序」弹窗拖拽/按钮排序、持久化、还原与 1440(亮/暗)/390 截图
async function runInteractionCatChart(authCtx) {
  const name = 'interaction:catchart-bars-and-tooltips'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const uid = SEED_IDS.user_id ?? 1
  const nowSec = Math.floor(Date.now() / 1000)
  const daySec = Math.floor(nowSec / 86400) * 86400

  const assertCategoryChartNoOverlapAndTooltipInCard = async (labelPrefix, chartLocator) => {
    await chartLocator.waitFor({ state: 'visible', timeout: 8000 })
    const rows = chartLocator.locator('[data-category-row]')
    const rowCount = await rows.count()
    if (rowCount < 4) {
      issues.push(`${labelPrefix}: 期望至少 4 行分类条，实际 ${rowCount}`)
      return
    }

    // 1. 断言所有标签两两不重叠
    const labelRects = await chartLocator.locator('[data-category-label="true"]').evaluateAll((els) =>
      els.map((el) => {
        const r = el.getBoundingClientRect()
        return { text: el.textContent || '', left: r.left, right: r.right, top: r.top, bottom: r.bottom }
      }),
    )
    for (let i = 0; i < labelRects.length; i += 1) {
      for (let j = i + 1; j < labelRects.length; j += 1) {
        const a = labelRects[i]
        const b = labelRects[j]
        const overlapX = a.left < b.right - 0.5 && b.left < a.right - 0.5
        const overlapY = a.top < b.bottom - 0.5 && b.top < a.bottom - 0.5
        if (overlapX && overlapY) {
          issues.push(`${labelPrefix}: 分类名称重叠 "${a.text}" 与 "${b.text}"`)
        }
      }
    }

    // 2. 悬停首行右侧位置，断言提示框完全在卡片与图表容器内
    const firstRow = rows.first()
    const rowBox = await firstRow.boundingBox()
    if (!rowBox) {
      issues.push(`${labelPrefix}: 首行无可见 boundingBox`)
      return
    }
    await page.mouse.move(rowBox.x + rowBox.width * 0.88, rowBox.y + rowBox.height / 2)
    const tip = chartLocator.locator('[data-chart-tooltip="true"]').first()
    await tip.waitFor({ state: 'visible', timeout: 4000 })
    await page.waitForTimeout(80)

    const bounds = await chartLocator.evaluate((chartEl) => {
      const tipEl = chartEl.querySelector('[data-chart-tooltip="true"]')
      const cardEl = chartEl.closest('[class*="rounded-"]') || chartEl
      const cr = cardEl.getBoundingClientRect()
      const tr = tipEl ? tipEl.getBoundingClientRect() : null
      return {
        card: { left: cr.left, right: cr.right, top: cr.top, bottom: cr.bottom },
        tip: tr ? { left: tr.left, right: tr.right, top: tr.top, bottom: tr.bottom } : null,
      }
    })
    if (!bounds.tip) {
      issues.push(`${labelPrefix}: 未找到可见提示框`)
      return
    }
    if (bounds.tip.left < bounds.card.left - 1 || bounds.tip.right > bounds.card.right + 1) {
      issues.push(
        `${labelPrefix}: 提示框水平超出卡片 card=[${bounds.card.left.toFixed(1)},${bounds.card.right.toFixed(1)}] tip=[${bounds.tip.left.toFixed(1)},${bounds.tip.right.toFixed(1)}]`,
      )
    }
  }

  const routesToClean = []
  try {
    // 拦截用户详情分组流量（按入站 & 按节点）返回 4 个长名称项
    const statsHandler = async (route) => {
      const url = route.request().url()
      if (url.includes('group_by=inbound')) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            granularity: 'hour',
            from: nowSec - 86400,
            to: nowSec,
            group_by: 'inbound',
            series: [
              { key: '9001', label: 'demo-tokyo-edge-01/demo-anytls-long-inbound-primary-01', points: [{ t: nowSec - 3600, up: 320 * 1024 * 1024, down: 1450 * 1024 * 1024 }] },
              { key: '9002', label: 'demo-osaka-edge-02/demo-vless-reality-long-inbound-backup-02', points: [{ t: nowSec - 3600, up: 210 * 1024 * 1024, down: 980 * 1024 * 1024 }] },
              { key: '9003', label: 'demo-singapore-edge-03/demo-hysteria2-long-inbound-express-03', points: [{ t: nowSec - 3600, up: 120 * 1024 * 1024, down: 520 * 1024 * 1024 }] },
              { key: '9004', label: 'demo-frankfurt-edge-04/demo-shadowsocks-long-inbound-archive-04', points: [{ t: nowSec - 3600, up: 45 * 1024 * 1024, down: 180 * 1024 * 1024 }] },
            ],
          }),
        })
        return
      }
      if (url.includes('group_by=node')) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            granularity: 'hour',
            from: nowSec - 86400,
            to: nowSec,
            group_by: 'node',
            series: [
              { key: '1', label: 'demo-tokyo-datacenter-bgp-node-01.example.com', points: [{ t: nowSec - 3600, up: 300 * 1024 * 1024, down: 1200 * 1024 * 1024 }] },
              { key: '2', label: 'demo-osaka-datacenter-bgp-node-02.example.com', points: [{ t: nowSec - 3600, up: 180 * 1024 * 1024, down: 860 * 1024 * 1024 }] },
              { key: '3', label: 'demo-singapore-datacenter-bgp-node-03.example.com', points: [{ t: nowSec - 3600, up: 90 * 1024 * 1024, down: 410 * 1024 * 1024 }] },
              { key: '4', label: 'demo-frankfurt-datacenter-bgp-node-04.example.com', points: [{ t: nowSec - 3600, up: 30 * 1024 * 1024, down: 150 * 1024 * 1024 }] },
            ],
          }),
        })
        return
      }
      await route.continue()
    }
    await page.route('**/api/stats/traffic**', statsHandler)
    routesToClean.push(['**/api/stats/traffic**', statsHandler])

    // 1. 用户详情 · 按入站
    await page.goto(`${BASE_URL}/users/${uid}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const userChart = page.locator('[data-chart="category-bar"]').first()
    await assertCategoryChartNoOverlapAndTooltipInCard('用户详情-按入站', userChart)

    // 截图：1440 亮色
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'catchart-user-1440-light.png'), fullPage: false })

    // 截图：1440 暗色
    await page.evaluate(() => document.documentElement.classList.add('dark'))
    await page.waitForTimeout(150)
    await assertCategoryChartNoOverlapAndTooltipInCard('用户详情-按入站(暗色)', userChart)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'catchart-user-1440-dark.png'), fullPage: false })
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.waitForTimeout(100)

    // 截图：390 窄屏（验证名称在条上方且无横向溢出）
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    await userChart.scrollIntoViewIfNeeded().catch(() => {})
    await assertCategoryChartNoOverlapAndTooltipInCard('用户详情-按入站(390px)', userChart)
    const scrollW = await page.evaluate(() => document.documentElement.scrollWidth)
    if (scrollW > 392) {
      issues.push(`用户详情-按入站(390px) 存在横向溢出: scrollWidth=${scrollW}`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'catchart-user-390-light.png'), fullPage: false })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    // 2. 用户详情 · 按节点
    await page.getByRole('button', { name: '按服务器' }).first().click()
    await page.waitForTimeout(200)
    await assertCategoryChartNoOverlapAndTooltipInCard('用户详情-按节点', userChart)

    // 3–5. 流量明细页：按用户、按入站、转发
    const trafficUsersHandler = async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          daily: [{ day: daySec, up: 400 * 1024 * 1024, down: 1600 * 1024 * 1024 }],
          users: [
            { user_id: 1, user_name: 'demo-enterprise-long-username-alpha@example.com', up: 200 * 1024 * 1024, down: 800 * 1024 * 1024, total: 1000 * 1024 * 1024, inbounds: [] },
            { user_id: 2, user_name: 'demo-enterprise-long-username-beta@example.com', up: 120 * 1024 * 1024, down: 480 * 1024 * 1024, total: 600 * 1024 * 1024, inbounds: [] },
            { user_id: 3, user_name: 'demo-enterprise-long-username-gamma@example.com', up: 60 * 1024 * 1024, down: 240 * 1024 * 1024, total: 300 * 1024 * 1024, inbounds: [] },
            { user_id: 4, user_name: 'demo-enterprise-long-username-delta@example.com', up: 20 * 1024 * 1024, down: 80 * 1024 * 1024, total: 100 * 1024 * 1024, inbounds: [] },
          ],
        }),
      })
    }
    const trafficInboundsHandler = async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          daily: [{ day: daySec, up: 350 * 1024 * 1024, down: 1400 * 1024 * 1024 }],
          inbounds: [
            { inbound_id: 9101, inbound_tag: 'demo-anytls-long-inbound-tokyo-01', node_id: 1, node_name: 'demo-tokyo-edge-01', protocol: 'anytls', port: 443, up: 180 * 1024 * 1024, down: 720 * 1024 * 1024, total: 900 * 1024 * 1024, top_users: [] },
            { inbound_id: 9102, inbound_tag: 'demo-vless-long-inbound-osaka-02', node_id: 2, node_name: 'demo-osaka-edge-02', protocol: 'vless', port: 8443, up: 100 * 1024 * 1024, down: 400 * 1024 * 1024, total: 500 * 1024 * 1024, top_users: [] },
            { inbound_id: 9103, inbound_tag: 'demo-hy2-long-inbound-singapore-03', node_id: 3, node_name: 'demo-singapore-edge-03', protocol: 'hysteria2', port: 2443, up: 50 * 1024 * 1024, down: 200 * 1024 * 1024, total: 250 * 1024 * 1024, top_users: [] },
            { inbound_id: 9104, inbound_tag: 'demo-ss-long-inbound-frankfurt-04', node_id: 4, node_name: 'demo-frankfurt-edge-04', protocol: 'shadowsocks', port: 9443, up: 20 * 1024 * 1024, down: 80 * 1024 * 1024, total: 100 * 1024 * 1024, top_users: [] },
          ],
        }),
      })
    }
    const trafficForwardsHandler = async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          daily: [{ day: daySec, up: 250 * 1024 * 1024, down: 1000 * 1024 * 1024 }],
          forwards: [
            { forward_id: 9201, name: 'demo-relay-long-forward-rule-tokyo-01', node_id: 1, node_name: 'demo-tokyo-relay-01', listen: '203.0.113.10', port: 10001, network: 'tcp+udp', up: 120 * 1024 * 1024, down: 480 * 1024 * 1024, total: 600 * 1024 * 1024 },
            { forward_id: 9202, name: 'demo-relay-long-forward-rule-osaka-02', node_id: 2, node_name: 'demo-osaka-relay-02', listen: '203.0.113.11', port: 10002, network: 'tcp+udp', up: 80 * 1024 * 1024, down: 320 * 1024 * 1024, total: 400 * 1024 * 1024 },
            { forward_id: 9203, name: 'demo-relay-long-forward-rule-sg-03', node_id: 3, node_name: 'demo-singapore-relay-03', listen: '203.0.113.12', port: 10003, network: 'tcp', up: 35 * 1024 * 1024, down: 140 * 1024 * 1024, total: 175 * 1024 * 1024 },
            { forward_id: 9204, name: 'demo-relay-long-forward-rule-fra-04', node_id: 4, node_name: 'demo-frankfurt-relay-04', listen: '203.0.113.13', port: 10004, network: 'tcp', up: 15 * 1024 * 1024, down: 60 * 1024 * 1024, total: 75 * 1024 * 1024 },
          ],
        }),
      })
    }

    await page.route('**/api/traffic/users**', trafficUsersHandler)
    await page.route('**/api/traffic/inbounds**', trafficInboundsHandler)
    await page.route('**/api/traffic/forwards**', trafficForwardsHandler)
    routesToClean.push(
      ['**/api/traffic/users**', trafficUsersHandler],
      ['**/api/traffic/inbounds**', trafficInboundsHandler],
      ['**/api/traffic/forwards**', trafficForwardsHandler],
    )

    await page.goto(`${BASE_URL}/traffic`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    // 3. 流量明细 · 按用户
    await page.getByRole('tab', { name: '按用户' }).first().click()
    await assertCategoryChartNoOverlapAndTooltipInCard('流量明细-按用户', page.locator('[data-chart="category-bar"]').first())

    // 4. 流量明细 · 按入站
    await page.getByRole('tab', { name: '按入站' }).first().click()
    await assertCategoryChartNoOverlapAndTooltipInCard('流量明细-按入站', page.locator('[data-chart="category-bar"]').first())

    // 5. 流量明细 · 转发
    await page.getByRole('tab', { name: '转发', exact: true }).first().click()
    await assertCategoryChartNoOverlapAndTooltipInCard('流量明细-转发', page.locator('[data-chart="category-bar"]').first())
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    for (const [pat, fn] of routesToClean) {
      await page.unroute(pat, fn).catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionRelayAddrDetect(context) {
  const name = 'interaction:relayaddr-detect'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  const nodeId = SEED_IDS.node_id ?? 1

  try {
    // 拦截节点列表、节点详情与自动识别接口，使用文档保留地址稳定验证交互与亮/暗/390px 布局
    await page.route('**/api/nodes', async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      try {
        const upstream = await route.fetch()
        const data = await upstream.json()
        const list = Array.isArray(data.nodes) ? [...data.nodes] : []
        for (const n of list) {
          if (n.id === nodeId) {
            n.online = true
            const caps = Array.isArray(n.capabilities) ? [...n.capabilities] : []
            if (!caps.includes('probe.relay_path.v1')) caps.push('probe.relay_path.v1')
            n.capabilities = caps
          }
        }
        if (list.length < 2) {
          list.push({
            id: 9999,
            name: 'relay-node-a',
            address: '198.51.100.1',
            enabled: true,
            online: true,
            agent_version: '1.0.4',
            capabilities: ['probe.relay_path.v1'],
            sysinfo: {},
            last_seen_at: Math.floor(Date.now() / 1000),
            revision: 1,
            applied_rev: 1,
            sort: 0,
            created_at: 0,
            updated_at: 0,
            status: null,
          })
        }
        await route.fulfill({
          status: upstream.status(),
          contentType: 'application/json',
          body: JSON.stringify({ ...data, nodes: list }),
        })
      } catch {
        await route.continue()
      }
    })

    await page.route(`**/api/nodes/${nodeId}`, async (route) => {
      if (route.request().method() !== 'GET') {
        await route.continue()
        return
      }
      try {
        const upstream = await route.fetch()
        const data = await upstream.json()
        data.online = true
        data.address = '203.0.113.10'
        data.reported_ipv4 = '203.0.113.10'
        data.reported_ipv6 = ''
        data.relay_address = ''
        if (data.status) {
          data.status.public_ipv4 = '203.0.113.10'
          data.status.public_ipv6 = ''
        }
        const caps = Array.isArray(data.capabilities) ? [...data.capabilities] : []
        if (!caps.includes('probe.relay_path.v1')) caps.push('probe.relay_path.v1')
        data.capabilities = caps
        await route.fulfill({
          status: upstream.status(),
          contentType: 'application/json',
          body: JSON.stringify(data),
        })
      } catch {
        await route.continue()
      }
    })

    await page.route(`**/api/nodes/${nodeId}/relay-address/detect`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          node_id: nodeId,
          node_name: 'landing-node-1',
          default_public_addr: '203.0.113.10',
          source_mode: 'relays',
          sources: [
            { node_id: 101, node_name: 'relay-a', status: 'ok' },
            { node_id: 102, node_name: 'relay-b', status: 'ok' },
            { node_id: 103, node_name: 'relay-old', status: 'unsupported', error: '需升级到 Agent 1.0.4' },
          ],
          candidates: [
            {
              address: '10.10.0.10',
              label: 'eth1',
              source_kind: 'local_addr',
              scope: 'private',
              status: 'verified',
              min_latency_ms: 3,
              max_latency_ms: 4,
              verified_count: 2,
              total_sources: 3,
              recommended: true,
              results: [
                { node_id: 101, node_name: 'relay-a', status: 'verified', latency_ms: 3 },
                { node_id: 102, node_name: 'relay-b', status: 'verified', latency_ms: 4 },
                { node_id: 103, node_name: 'relay-old', status: 'unsupported', error: '需升级到 Agent 1.0.4' },
              ],
            },
            {
              address: '203.0.113.10',
              label: '公网地址',
              source_kind: 'address',
              scope: 'public',
              is_public_default: true,
              status: 'verified',
              min_latency_ms: 26,
              max_latency_ms: 28,
              verified_count: 2,
              total_sources: 3,
              results: [
                { node_id: 101, node_name: 'relay-a', status: 'verified', latency_ms: 26 },
                { node_id: 102, node_name: 'relay-b', status: 'verified', latency_ms: 28 },
                { node_id: 103, node_name: 'relay-old', status: 'unsupported', error: '需升级到 Agent 1.0.4' },
              ],
            },
            {
              address: '198.51.100.20',
              label: '手填',
              source_kind: 'extra',
              scope: 'public',
              status: 'reachable',
              min_latency_ms: 15,
              max_latency_ms: 15,
              verified_count: 0,
              total_sources: 3,
              results: [
                { node_id: 101, node_name: 'relay-a', status: 'reachable', latency_ms: 15 },
                { node_id: 102, node_name: 'relay-b', status: 'unreachable', error: 'timeout' },
                { node_id: 103, node_name: 'relay-old', status: 'unsupported', error: '需升级到 Agent 1.0.4' },
              ],
            },
          ],
          recommended: {
            address: '10.10.0.10',
            leave_empty: false,
            reason: '全部节点验证通过，最大延迟 4 ms（比公网地址 28 ms 低 24 ms）',
          },
        }),
      })
    })

    await page.goto(`${BASE_URL}/nodes/${nodeId}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    await page.getByRole('button', { name: '编辑服务器' }).click()
    const detectBtn = page.getByTestId('relay-detect-btn')
    await detectBtn.waitFor({ state: 'visible', timeout: 8000 })
    await detectBtn.click()

    const resultsBox = page.getByTestId('relay-detect-results')
    await resultsBox.waitFor({ state: 'visible', timeout: 8000 })

    // 展开第一条候选查看各转发节点结果
    await resultsBox.getByText('10.10.0.10').first().click()
    await resultsBox.getByText('relay-a').first().waitFor({ state: 'visible', timeout: 5000 })

    // 点击「使用」只填入输入框，不自动保存
    await resultsBox.getByTestId('relay-detect-use-btn').first().click()
    const inputVal = await page.locator('#edit-node-relay-addr').inputValue()
    if (inputVal !== '10.10.0.10') {
      issues.push(`expected #edit-node-relay-addr to be filled with 10.10.0.10, got: ${inputVal}`)
    }

    // 1440px 亮色截图
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'relayaddr-detect-light-1440.png'), fullPage: false })

    // 1440px 暗色截图
    await page.evaluate(() => document.documentElement.classList.add('dark'))
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'relayaddr-detect-dark-1440.png'), fullPage: false })
    await page.evaluate(() => document.documentElement.classList.remove('dark'))

    // 390px 窄屏无横向溢出校验与截图
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (overflow > 2) {
      issues.push(`390px relay-address detect dialog horizontal overflow: +${overflow}px`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'relayaddr-detect-390.png'), fullPage: false })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionSocksCred(context) {
  const name = 'interaction:sockscred'
  const issues = []
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  let userAId = 0
  let userBId = 0

  try {
    await page.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const created = await page.evaluate(async () => {
      const headers = { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' }
      const rA = await fetch('/api/users', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'demo-socks-a',
          socks_user: 'demo.socks.a',
          socks_pass: 'DemoPass#A2026!',
        }),
      })
      if (!rA.ok) throw new Error(`create demo-socks-a failed: ${rA.status} ${await rA.text()}`)
      const uA = await rA.json()
      const rB = await fetch('/api/users', {
        method: 'POST',
        headers,
        body: JSON.stringify({ name: 'demo-socks-b' }),
      })
      if (!rB.ok) throw new Error(`create demo-socks-b failed: ${rB.status} ${await rB.text()}`)
      const uB = await rB.json()
      return { uA, uB }
    })
    userAId = created.uA.id
    userBId = created.uB.id

    await page.goto(`${BASE_URL}/users/${userBId}?tab=credentials`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })

    const editBtn = page.locator('[data-testid="edit-socks-creds-btn"]').first()
    await editBtn.waitFor({ state: 'visible', timeout: 10000 })
    await editBtn.click()

    const userInput = page.locator('#socks-cred-username')
    const passInput = page.locator('#socks-cred-password')
    await userInput.waitFor({ state: 'visible', timeout: 8000 })

    // 1. 冲突校验（不区分大小写）
    await userInput.fill('DEMO.SOCKS.A')
    await page.getByRole('button', { name: '保存并下发' }).click()
    await page.getByText('Socks5 用户名已被其他用户使用').first().waitFor({ state: 'visible', timeout: 8000 })

    // 2. 正常修改并保存
    await userInput.fill('demo.socks.b_custom')
    await passInput.fill('Demo#Pass2026!OK')
    await page.getByRole('button', { name: '保存并下发' }).click()
    await page.getByText('demo.socks.b_custom').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(300)

    // 3. 1440 亮色截图
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'sockscred-user-light-1440.png'), fullPage: false })

    // 4. 1440 暗色截图
    await page.evaluate(() => {
      document.documentElement.classList.add('dark')
    })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'sockscred-user-dark-1440.png'), fullPage: false })

    // 5. 390px 移动端无溢出校验与截图
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(300)
    const overflow390 = await page.evaluate(() => ({
      sw: document.documentElement.scrollWidth,
      iw: window.innerWidth,
    }))
    if (overflow390.sw > overflow390.iw + 2) {
      issues.push(`390px 用户凭据页存在横向溢出 (${overflow390.sw} > ${overflow390.iw})`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'sockscred-user-mobile-390.png'), fullPage: false })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    for (const id of [userBId, userAId]) {
      if (id > 0) {
        await page
          .evaluate(async (uid) => {
            await fetch(`/api/users/${uid}`, {
              method: 'DELETE',
              headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
            }).catch(() => {})
          }, id)
          .catch(() => {})
      }
    }
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

async function runInteractionTcpingBatchAndSelectWidth(authCtx) {
  const name = 'interaction:tcping-batch-and-forward-select-width'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const createdIDs = []
  const batchAddrs = ['198.51.100.10:443', '203.0.113.20:8443', '[2001:db8::1]:8443']

  try {
    await page.goto(`${BASE_URL}/probes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })

    // 1. 打开「添加探测目标」弹窗，确认不再有「节点目标」切换
    await page.getByRole('button', { name: '添加探测目标' }).first().click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    if ((await dlg.getByText('节点目标').count()) > 0) {
      issues.push('添加探测目标弹窗仍包含「节点目标」切换')
    }

    // 2. 在第 1 行地址框粘贴 3 行（含第 2 行非法端口 70000 与第 3 行未规范化 IPv6）
    const addr0 = dlg.getByLabel('第 1 行地址')
    await addr0.waitFor({ state: 'visible', timeout: 5000 })
    await addr0.evaluate((el) => {
      const dt = new DataTransfer()
      dt.setData(
        'text/plain',
        '测速甲 198.51.100.10:443\n测速乙 203.0.113.20:70000\n测速丙,[2001:0db8::0001]:8443',
      )
      el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }))
    })

    await dlg.getByTestId('probe-target-row-2').waitFor({ state: 'visible', timeout: 5000 })
    const submitBtn = dlg.getByRole('button', { name: '添加 3 个目标' })
    await submitBtn.waitFor({ state: 'visible', timeout: 5000 })

    // 3. 提交触发逐行校验 -> 第 2 行显示端口错误
    await submitBtn.click()
    const row1Err = dlg.getByTestId('probe-target-row-error-1')
    await row1Err.waitFor({ state: 'visible', timeout: 5000 })
    const errText = ((await row1Err.textContent()) || '').trim()
    if (!errText.includes('端口')) {
      issues.push(`第 2 行预期端口错误提示，实际: ${errText}`)
    }

    // 4. 修正第 2 行端口为 8443，截弹窗图后一次提交添加 3 个目标
    await dlg.getByLabel('第 2 行端口').fill('8443')
    await row1Err.waitFor({ state: 'hidden', timeout: 5000 })
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'tcping-dialog-light-1440.png'), fullPage: false })

    await submitBtn.click()
    await dlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 5. 列表出现 3 个新目标（含规范化后的 IPv6）
    for (const expected of ['测速甲', '测速乙', '测速丙', '[2001:db8::1]:8443']) {
      await page.getByText(expected).first().waitFor({ state: 'visible', timeout: 10000 })
    }

    // 记录新建目标 ID 以便 finally 清理
    const ids = await page.evaluate(async (addrs) => {
      const r = await fetch('/api/probe-targets')
      if (!r.ok) return []
      const d = await r.json()
      return (d.targets || []).filter((t) => addrs.includes(t.addr)).map((t) => t.id)
    }, batchAddrs)
    createdIDs.push(...ids)
    if (ids.length !== 3) {
      issues.push(`批量添加后预期查到 3 个新建目标，实际查到 ${ids.length} 个`)
    }

    // 6. 截取 1440 亮色、暗色及 390px 截图并校验 390px 无横向溢出
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'tcping-light-1440.png'), fullPage: false })

    await page.evaluate(() => {
      document.documentElement.classList.add('dark')
      localStorage.setItem('zproxy-theme', 'dark')
    })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'tcping-dark-1440.png'), fullPage: false })

    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    const pageOverflow390 = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (pageOverflow390 > 2) {
      issues.push(`probes 390px 存在横向溢出: +${pageOverflow390}px`)
    }
    await page.getByRole('button', { name: '添加探测目标' }).first().click()
    const dlg390 = page.locator('[role="dialog"]').first()
    await dlg390.waitFor({ state: 'visible', timeout: 8000 })
    await page.waitForTimeout(200)
    const dlgOverflow390 = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (dlgOverflow390 > 2) {
      issues.push(`tcping 添加弹窗 390px 存在横向溢出: +${dlgOverflow390}px`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'tcping-light-390.png'), fullPage: false })
    await dlg390.getByRole('button', { name: '取消' }).click()
    await dlg390.waitFor({ state: 'hidden', timeout: 5000 })

    // 7. 转发表单下拉菜单宽度检查：菜单宽度 <= max(触发按钮宽度, 360px)
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const editBtn = page.getByRole('button', { name: '编辑转发' }).first()
    await editBtn.waitFor({ state: 'visible', timeout: 10000 })
    await editBtn.click()
    const fwdDlg = page.locator('[role="dialog"]').first()
    await fwdDlg.waitFor({ state: 'visible', timeout: 8000 })
    const listenTrigger = fwdDlg.locator('#ff-listen')
    await listenTrigger.waitFor({ state: 'visible', timeout: 5000 })
    const triggerBox = await listenTrigger.boundingBox()
    await listenTrigger.click()
    const menu = page.locator('body > [role="listbox"]').first()
    await menu.waitFor({ state: 'visible', timeout: 5000 })
    const menuBox = await menu.boundingBox()
    if (triggerBox && menuBox) {
      const maxAllowed = Math.max(triggerBox.width, 360) + 2
      if (menuBox.width > maxAllowed) {
        issues.push(
          `转发表单下拉菜单过宽: menu=${Math.round(menuBox.width)}px > max(${Math.round(triggerBox.width)}, 360)=${Math.round(maxAllowed)}px`,
        )
      }
    } else {
      issues.push('未能获取转发表单下拉触发器或菜单的边界框')
    }
    await page.keyboard.press('Escape')
    await fwdDlg.getByRole('button', { name: '取消' }).click()
    await fwdDlg.waitFor({ state: 'hidden', timeout: 5000 })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    for (const id of createdIDs) {
      await page
        .evaluate(async (tid) => {
          await fetch(`/api/probe-targets/${tid}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
          }).catch(() => {})
        }, id)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionNodeReorder(context) {
  const name = 'interaction:nodesort-reorder-dialog'
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  let originalIds = []

  try {
    await page.goto(`${BASE_URL}/nodes`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.getByRole('heading', { name: '服务器管理' }).waitFor({ state: 'visible', timeout: 8000 })

    originalIds = await page.evaluate(async () => {
      const r = await fetch('/api/nodes')
      if (!r.ok) throw new Error(`GET /api/nodes -> ${r.status}`)
      const d = await r.json()
      return (d.nodes || []).map((n) => n.id)
    })
    if (originalIds.length < 2) {
      throw new Error(`NODESORT 需要至少 2 个节点，当前仅有 ${originalIds.length} 个`)
    }

    // 1. 打开「调整顺序」弹窗
    const openBtn = page.getByRole('button', { name: '调整顺序' })
    await openBtn.waitFor({ state: 'visible', timeout: 8000 })
    await openBtn.click()

    const dlg = page.locator('[role="dialog"]').last()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })
    await dlg.getByText('影响面板里各处服务器的显示顺序，不影响用户订阅中的顺序').waitFor({ state: 'visible', timeout: 5000 })

    // 初始无改动时「保存顺序」必须禁用
    const saveBtn = dlg.getByRole('button', { name: '保存顺序' })
    if (!(await saveBtn.isDisabled())) {
      issues.push('NODESORT: 初始未修改顺序时「保存顺序」应为禁用状态')
    }

    const rows = dlg.locator('[data-node-reorder-row]')
    const rowCount = await rows.count()
    if (rowCount !== originalIds.length) {
      issues.push(`NODESORT: 弹窗应列出全部 ${originalIds.length} 个节点，实际 ${rowCount} 个`)
    }

    // 首行上移/置顶禁用，末行下移/置底禁用
    if (!(await rows.first().getByRole('button', { name: '移到顶部' }).isDisabled())) {
      issues.push('NODESORT: 首行「移到顶部」应禁用')
    }
    if (!(await rows.last().getByRole('button', { name: '移到底部' }).isDisabled())) {
      issues.push('NODESORT: 末行「移到底部」应禁用')
    }

    // 2. 将最后一个节点「移到顶部」
    const targetId = Number(await rows.last().getAttribute('data-node-reorder-id'))
    await rows.last().getByRole('button', { name: '移到顶部' }).click()
    await page.waitForTimeout(150)

    const movedFirstId = Number(await rows.first().getAttribute('data-node-reorder-id'))
    if (movedFirstId !== targetId) {
      issues.push(`NODESORT: 点击「移到顶部」后首位应为 ${targetId}，实际为 ${movedFirstId}`)
    }
    if (await saveBtn.isDisabled()) {
      issues.push('NODESORT: 移动节点后「保存顺序」应变为可用')
    }

    // 3. 截图：1440 亮色、1440 暗色、390px（等待 toast 消失，且校验 390px 无横向溢出）
    await page.locator('[data-sonner-toast]').first().waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'nodesort-dialog-light-1440.png') })

    await page.evaluate(() => document.documentElement.classList.add('dark'))
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'nodesort-dialog-dark-1440.png') })

    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    const overflow390 = await dlg.evaluate((el) => el.scrollWidth - el.clientWidth)
    if (overflow390 > 2) {
      issues.push(`NODESORT: 390px 弹窗出现横向溢出（scrollWidth - clientWidth = ${overflow390}px）`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'nodesort-dialog-390.png') })

    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    // 4. 点击「保存顺序」并验证列表及刷新后顺序持久化
    await Promise.all([
      page.waitForResponse((r) => r.url().includes('/api/nodes/reorder') && r.status() === 200, { timeout: 8000 }),
      saveBtn.click(),
    ])
    await dlg.waitFor({ state: 'hidden', timeout: 8000 })
    await page.waitForTimeout(300)

    const afterSaveIds = await page.evaluate(async () => {
      const r = await fetch('/api/nodes')
      const d = await r.json()
      return (d.nodes || []).map((n) => n.id)
    })
    if (afterSaveIds[0] !== targetId) {
      issues.push(`NODESORT: 保存后 /api/nodes 首位应为 ${targetId}，实际为 ${afterSaveIds[0]}`)
    }

    await page.reload({ waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const firstLinkHref = await page.locator('table tbody tr a[href*="/nodes/"]').first().getAttribute('href')
    if (!firstLinkHref || firstLinkHref.split('?')[0] !== `/nodes/${targetId}`) {
      issues.push(`NODESORT: 刷新后节点列表首行应为节点 ${targetId}，实际链接为 ${firstLinkHref}`)
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    // 5. 还原原始节点顺序
    if (originalIds.length >= 2) {
      await page
        .evaluate(async (ids) => {
          await fetch('/api/nodes/reorder', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
            body: JSON.stringify({ ids }),
          }).catch(() => {})
        }, originalIds)
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionInbSort(authCtx) {
  const name = 'interaction:inbsort-random-port-and-reorder'
  const issues = []
  const page = await authCtx.newPage()
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  let createdInboundId = null
  try {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('zproxy-theme', 'light')
      } catch {
        // ignore
      }
    })
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const existingRes = await page.request.get(`${BASE_URL}/api/inbounds`)
    const existingData = existingRes.ok() ? await existingRes.json() : { inbounds: [] }
    const existingInbounds = existingData.inbounds ?? []
    const existingPorts = new Set(existingInbounds.map((ib) => Number(ib.port)).filter((p) => p > 0))

    // 1. 新建弹窗：点两次随机端口（范围 10000-32767 且不与已有冲突）+ Snell 范围随机 + 成功创建
    await page.getByRole('button', { name: '新建入站' }).click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })

    const selectProto = async (labelRe) => {
      const protoBtn = dlg
        .locator('div')
        .filter({ has: page.locator('> label', { hasText: /^协议$/ }) })
        .locator('button[aria-haspopup="listbox"]')
        .first()
      await protoBtn.click()
      await page.getByRole('option', { name: labelRe }).first().click()
    }

    await selectProto(/^SOCKS5/i)
    const portInput = dlg.locator('#ib-port')
    const randBtn = dlg.getByRole('button', { name: '随机生成可用端口' })
    await randBtn.waitFor({ state: 'visible', timeout: 5000 })

    await randBtn.click()
    await page.waitForTimeout(300)
    const p1 = Number(await portInput.inputValue())
    if (!Number.isInteger(p1) || p1 < 10000 || p1 > 32767 || existingPorts.has(p1)) {
      issues.push(`first random port invalid or conflicting: ${p1}`)
    }

    await randBtn.click()
    await page.waitForTimeout(300)
    const p2 = Number(await portInput.inputValue())
    if (!Number.isInteger(p2) || p2 < 10000 || p2 > 32767 || existingPorts.has(p2)) {
      issues.push(`second random port invalid or conflicting: ${p2}`)
    }

    // Snell 范围随机
    await selectProto(/^Snell/i)
    const rangeBtn = dlg.getByRole('button', { name: '随机生成可用端口范围' })
    await rangeBtn.waitFor({ state: 'visible', timeout: 5000 })
    await rangeBtn.click()
    await page.waitForTimeout(300)
    const rs = Number(await dlg.locator('#ib-snell-pstart').inputValue())
    const re = Number(await dlg.locator('#ib-snell-pend').inputValue())
    if (!Number.isInteger(rs) || !Number.isInteger(re) || rs < 10000 || re > 32767 || re - rs + 1 !== 101) {
      issues.push(`snell random port range invalid: ${rs}-${re}`)
    }

    // 切回 SOCKS5，先填一个已有端口验证实时占用提示（INBSORT-D.6），再点随机并创建入站
    await selectProto(/^SOCKS5/i)
    const firstExistingPort = existingInbounds.find((ib) => Number(ib.port) > 0)?.port
    if (firstExistingPort) {
      await portInput.fill(String(firstExistingPort))
      await portInput.blur()
      const occHint = dlg.locator('[data-port-check="occupied"]').first()
      await occHint.waitFor({ state: 'visible', timeout: 5000 }).catch(() => {
        issues.push(`expected live port-check occupied hint for existing port ${firstExistingPort}`)
      })
    }
    await randBtn.click()
    await page.waitForTimeout(300)
    const createdPort = Number(await portInput.inputValue())
    const testName = 'Demo HK 随机排序测试'
    await dlg.locator('#ib-name').fill(testName)
    await dlg.getByRole('button', { name: '创建并下发' }).click()
    await dlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 确认已创建并拿到 ID 与初始 Tag
    const afterCreateRes = await page.request.get(`${BASE_URL}/api/inbounds`)
    const afterCreateList = afterCreateRes.ok() ? (await afterCreateRes.json()).inbounds ?? [] : []
    const created = afterCreateList.find((ib) => ib.name === testName)
    if (!created) {
      issues.push('created inbound not found after submit')
    } else {
      createdInboundId = created.id
      const originalTag = created.tag

      // 2. 编辑改端口：验证列表不残留旧端口且 Tag 不变
      const row = page.locator('tbody tr', { hasText: testName }).first()
      await row.waitFor({ state: 'visible', timeout: 8000 })
      await row.getByRole('button', { name: '编辑入站' }).click()
      const editDlg = page.locator('[role="dialog"]').first()
      await editDlg.waitFor({ state: 'visible', timeout: 8000 })
      const editText = await editDlg.innerText()
      if (!editText.includes('修改端口后客户端需要更新订阅')) {
        issues.push('edit dialog missing port-change subscription hint')
      }
      await editDlg.getByRole('button', { name: '随机生成可用端口' }).click()
      await page.waitForTimeout(300)
      const updatedPort = Number(await editDlg.locator('#ib-port').inputValue())
      await editDlg.getByRole('button', { name: '保存并下发' }).click()
      await editDlg.waitFor({ state: 'hidden', timeout: 10000 })
      await page.waitForTimeout(400)

      const rowText = await page.locator('tbody tr', { hasText: testName }).first().innerText()
      if (updatedPort !== createdPort && rowText.includes(`:${createdPort}`)) {
        issues.push(`row still shows old port :${createdPort} after port edit`)
      }
      if (!rowText.includes(`:${updatedPort}`)) {
        issues.push(`row missing updated port :${updatedPort}`)
      }
      if (rowText.includes(originalTag)) {
        issues.push(`row should not display internal tag ${originalTag}`)
      }

      const detailRes = await page.request.get(`${BASE_URL}/api/inbounds/${created.id}`)
      const detail = detailRes.ok() ? await detailRes.json() : null
      if (detail && detail.tag !== originalTag) {
        issues.push(`expected tag unchanged after port edit: ${originalTag} -> ${detail.tag}`)
      }

      // 3. 调整顺序弹窗保存 + 刷新后保持
      await page.getByRole('button', { name: '调整顺序' }).first().click()
      const reorderDlg = page.locator('[role="dialog"]').first()
      await reorderDlg.waitFor({ state: 'visible', timeout: 8000 })
      const reorderItems = reorderDlg.locator('li')
      const itemCount = await reorderItems.count()
      if (itemCount >= 2) {
        await reorderItems.last().getByRole('button', { name: '置顶' }).click()
        await reorderDlg.getByRole('button', { name: '保存顺序' }).click()
        await reorderDlg.waitFor({ state: 'hidden', timeout: 8000 })

        await page.reload({ waitUntil: 'load', timeout: 25000 })
        await waitForPageReady(page)
        const afterReloadRes = await page.request.get(`${BASE_URL}/api/nodes/${created.node_id}/inbounds`)
        const afterReloadList = afterReloadRes.ok() ? (await afterReloadRes.json()).inbounds ?? [] : []
        if (afterReloadList.length >= 2 && afterReloadList[0].id !== created.id) {
          issues.push(`expected reordered inbound #${created.id} first after reload, got #${afterReloadList[0].id}`)
        }
      } else {
        await reorderDlg.getByRole('button', { name: '取消' }).click()
      }
    }

    // 4. 列头排序三态（升序 -> 降序 -> 恢复默认）与 URL 同步
    const nameTh = page.locator('thead th', { hasText: '入站名称' }).first()
    const nameSortBtn = nameTh.locator('button').first()
    await nameSortBtn.click()
    if ((await nameTh.getAttribute('aria-sort')) !== 'ascending' || !page.url().includes('sort=name')) {
      issues.push(`expected aria-sort=ascending and sort=name in URL, got ${await nameTh.getAttribute('aria-sort')} / ${page.url()}`)
    }
    await nameSortBtn.click()
    if ((await nameTh.getAttribute('aria-sort')) !== 'descending' || !page.url().includes('dir=desc')) {
      issues.push(`expected aria-sort=descending and dir=desc in URL, got ${await nameTh.getAttribute('aria-sort')} / ${page.url()}`)
    }
    await nameSortBtn.click()
    if ((await nameTh.getAttribute('aria-sort')) !== 'none' || page.url().includes('sort=')) {
      issues.push(`expected aria-sort=none and cleared URL after 3rd click, got ${await nameTh.getAttribute('aria-sort')} / ${page.url()}`)
    }

    // 5. 截图：1440 亮色、1440 暗色、390px 移动卡片视图
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'inbsort-1440-light.png') })

    await page.evaluate(() => {
      window.localStorage.setItem('zproxy-theme', 'dark')
      document.documentElement.classList.add('dark')
    })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'inbsort-1440-dark.png') })

    await page.evaluate(() => {
      window.localStorage.setItem('zproxy-theme', 'light')
      document.documentElement.classList.remove('dark')
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(300)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'inbsort-390.png') })

    // 6. 实时连接页「隐藏未合并的转发」开关与 URL 同步（INBSORT-E）
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(`${BASE_URL}/connections`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const hideFwdCheckbox = page.getByRole('checkbox', { name: '隐藏未合并的转发' })
    await hideFwdCheckbox.waitFor({ state: 'visible', timeout: 8000 })
    await hideFwdCheckbox.click()
    if (!page.url().includes('hide_fwd=1')) {
      issues.push(`expected hide_fwd=1 in /connections URL, got ${page.url()}`)
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    if (createdInboundId) {
      await page.request
        .delete(`${BASE_URL}/api/inbounds/${createdInboundId}`, {
          headers: { 'X-ZProxy-Request': '1' },
        })
        .catch(() => {})
    }
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionNodeLink(authCtx) {
  const name = 'interaction:nodelink-user-node-links'
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  try {
    const uid = SEED_IDS.user_id || 1
    await page.goto(`${BASE_URL}/users/${uid}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })

    // 切换到「订阅与凭据」页签
    const credTab = page.getByRole('tab', { name: '订阅与凭据' }).first()
    await credTab.waitFor({ state: 'visible', timeout: 10000 })
    await credTab.click()
    await page.waitForTimeout(200)

    // 切换到「节点链接」页签
    const nodeLinksBtn = page.getByRole('button', { name: '节点链接' }).first()
    await nodeLinksBtn.waitFor({ state: 'visible', timeout: 10000 })
    await nodeLinksBtn.click()

    const tabWrap = page.locator('[data-node-links-tab]').first()
    await tabWrap.waitFor({ state: 'visible', timeout: 10000 })
    await tabWrap.locator('[data-node-link-text]').first().waitFor({ state: 'visible', timeout: 10000 })

    // 1. 默认 Surge 格式：核对链接含 " = "，记录复制全部条数并截 1440 亮/暗图
    const surgeFirst = ((await tabWrap.locator('[data-node-link-text]').first().innerText()) || '').trim()
    if (!surgeFirst.includes(' = ')) {
      issues.push(`Surge 节点链接格式异常: ${surgeFirst.slice(0, 80)}`)
    }
    const copyAllTextSurge = ((await tabWrap.locator('[data-copy-all-node-links]').innerText()) || '').trim()
    if (!/复制全部\s*\([1-9]\d*\)/.test(copyAllTextSurge)) {
      issues.push(`Surge 复制全部按钮条数异常: ${copyAllTextSurge}`)
    }

    await tabWrap.scrollIntoViewIfNeeded()
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'nodelink-1440-light.png'), fullPage: false })

    await page.evaluate(() => {
      document.documentElement.classList.add('dark')
      localStorage.setItem('zproxy-theme', 'dark')
    })
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'nodelink-1440-dark.png'), fullPage: false })

    await page.evaluate(() => {
      document.documentElement.classList.remove('dark')
      localStorage.setItem('zproxy-theme', 'light')
    })
    await page.waitForTimeout(150)

    // 2. 切换到「通用链接 (uri)」：校验链接变为 :// 协议 URI 且出现二维码按钮
    await tabWrap.locator('[data-node-link-target="uri"]').click()
    await tabWrap.locator('[data-node-link-text]', { hasText: '://' }).first().waitFor({ state: 'visible', timeout: 10000 })
    const uriFirst = ((await tabWrap.locator('[data-node-link-text]').first().innerText()) || '').trim()
    if (uriFirst === surgeFirst || !uriFirst.includes('://')) {
      issues.push(`切换到通用链接后内容未变化或格式异常: ${uriFirst.slice(0, 80)}`)
    }
    if ((await tabWrap.getByRole('button', { name: '二维码' }).count()) === 0) {
      issues.push('通用链接格式下未显示单节点二维码按钮')
    }

    // 3. 切换到「Clash / mihomo」：校验链接变为 "- {" 且无二维码按钮
    await tabWrap.locator('[data-node-link-target="clash"]').click()
    await tabWrap.locator('[data-node-link-text]', { hasText: /^\s*- \{/ }).first().waitFor({ state: 'visible', timeout: 10000 })
    if ((await tabWrap.getByRole('button', { name: '二维码' }).count()) > 0) {
      issues.push('Clash 格式下不应显示单节点二维码按钮')
    }

    // 4. 切回 Surge 并在 390px 宽度下校验无横向溢出并截图
    await tabWrap.locator('[data-node-link-target="surge"]').click()
    await tabWrap.locator('[data-node-link-text]', { hasText: ' = ' }).first().waitFor({ state: 'visible', timeout: 10000 })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    const overflow390 = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    if (overflow390 > 2) {
      issues.push(`节点链接页签在 390px 宽度下存在横向溢出: +${overflow390}px`)
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'nodelink-390-light.png'), fullPage: false })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionDiagfix2SnellNftAlerts(authCtx) {
  const name = 'interaction:diagfix2-snell-nft-alerts'
  const issues = []
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  try {
    await page.addInitScript(() => {
      window.localStorage.setItem('zproxy-theme', 'light')
    })
    let targetNodeId = SEED_IDS.nodeId || 1
    const patchNode = (node) => ({
      ...node,
      name: 'Demo HK',
      address: '203.0.113.10',
      online: true,
      agent_version: '1.0.4',
      snell_nft_missing: true,
    })

    await page.route('**/api/nodes', async (route) => {
      if (route.request().method() !== 'GET') return route.continue()
      const resp = await route.fetch()
      const data = await resp.json()
      const nodes = Array.isArray(data?.nodes) ? data.nodes : []
      if (nodes.length > 0) {
        targetNodeId = nodes[0].id
        nodes[0] = patchNode(nodes[0])
      }
      return route.fulfill({
        status: resp.status(),
        contentType: 'application/json',
        body: JSON.stringify({ ...data, nodes }),
      })
    })

    await page.route('**/api/nodes/*', async (route) => {
      const url = new URL(route.request().url())
      if (route.request().method() !== 'GET') return route.continue()
      if (url.pathname === `/api/nodes/${targetNodeId}`) {
        const resp = await route.fetch()
        const data = await resp.json()
        const patched = data?.node ? { ...data, node: patchNode(data.node) } : patchNode(data)
        return route.fulfill({
          status: resp.status(),
          contentType: 'application/json',
          body: JSON.stringify(patched),
        })
      }
      return route.continue()
    })

    // 1. 概览页「待处理事项」旧 Agent 文案检查与 1440 截图
    await page.goto(`${BASE_URL}/`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.getByText('Demo HK：缺少 nftables，Snell 流量未计入用户').waitFor({ state: 'visible', timeout: 10000 })
    const overviewText = await page.locator('main').innerText()
    if (!overviewText.includes('安装 nftables 后需重启 Agent')) {
      issues.push('概览待处理事项旧 Agent 未提示「安装 nftables 后需重启 Agent」')
    }
    if (overviewText.includes('自动恢复 Snell 计量')) {
      issues.push('概览待处理事项旧 Agent 不应提示自动恢复')
    }
    await page.waitForTimeout(250)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'diagfix2-overview-1440.png') })

    // 2. 服务器详情页旧 Agent 告警横幅与重启命令检查与 1440 截图
    await page.goto(`${BASE_URL}/nodes/${targetNodeId}`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.getByText('缺少 nftables，Snell 流量未计入用户').first().waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('systemctl restart zproxy-agent').first().waitFor({ state: 'visible', timeout: 8000 })
    const detailText = await page.locator('main').innerText()
    if (!detailText.includes('当前服务器 Agent 版本（1.0.4，低于 1.0.5）') || !detailText.includes('需重启 Agent')) {
      issues.push('服务器详情页旧 Agent 提示缺少版本或重启说明')
    }
    if (detailText.includes('无需重启 Agent')) {
      issues.push('服务器详情页旧 Agent 不应出现「无需重启 Agent」')
    }
    await page.waitForTimeout(250)
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'diagfix2-node-detail-1440.png') })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionInbLayout(authCtx) {
  const name = 'interaction:inblayout-inbound-form-grid'
  const issues = []
  const page = await authCtx.newPage()
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  try {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('zproxy-theme', 'light')
      } catch {
        // ignore
      }
    })
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const assertFormLayout = async (dlg, stateLabel, checkMobileOnly = false) => {
      await page.waitForTimeout(120)
      const res = await dlg.evaluate(
        (dlgEl, opts) => {
          const errs = []
          if (dlgEl.scrollWidth > dlgEl.clientWidth + 2) {
            errs.push(
              `[${opts.label}] 弹窗出现横向溢出 (scrollWidth=${dlgEl.scrollWidth} > clientWidth=${dlgEl.clientWidth})`,
            )
          }
          if (opts.mobileOnly) return errs

          const form = dlgEl.querySelector('form#inbound-form')
          if (!form) {
            errs.push(`[${opts.label}] 未找到 form#inbound-form`)
            return errs
          }
          const formRect = form.getBoundingClientRect()
          const collectGridItems = (container) => {
            const out = []
            for (const el of Array.from(container.children)) {
              const style = window.getComputedStyle(el)
              if (style.display === 'none' || style.visibility === 'hidden') continue
              if (style.display === 'contents') {
                out.push(...collectGridItems(el))
                continue
              }
              const r = el.getBoundingClientRect()
              if (r.width <= 0 || r.height <= 0) continue
              const lbl =
                el.querySelector('label')?.textContent?.trim() ||
                el.querySelector('summary')?.textContent?.trim() ||
                (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 32)
              out.push({ el, r, lbl })
            }
            return out
          }

          const checkGridContainer = (container, containerRect, prefix) => {
            const items = collectGridItems(container)
            // 按垂直重叠分组为视觉行
            const rows = []
            for (const item of items) {
              let placed = false
              for (const row of rows) {
                const ref = row[0].r
                const overlap = Math.min(ref.bottom, item.r.bottom) - Math.max(ref.top, item.r.top)
                if (Math.abs(ref.top - item.r.top) <= 8 || overlap > 4) {
                  row.push(item)
                  placed = true
                  break
                }
              }
              if (!placed) rows.push([item])
            }

            for (const row of rows) {
              const left = Math.min(...row.map((x) => x.r.left))
              const right = Math.max(...row.map((x) => x.r.right))
              if (
                Math.abs(left - containerRect.left) > 2 ||
                Math.abs(right - containerRect.right) > 2
              ) {
                const names = row.map((x) => x.lbl).join(' | ')
                errs.push(
                  `[${prefix}] 存在落单字段「${names}」(row=[${Math.round(left)},${Math.round(right)}], form=[${Math.round(containerRect.left)},${Math.round(containerRect.right)}])`,
                )
              }

              // 同一行多个字段时，检查各字段主控件顶部对齐（差值 <= 1px）
              if (row.length >= 2) {
                const ctrlTops = []
                for (const item of row) {
                  const ctrl = item.el.querySelector(
                    'input:not([type="hidden"]):not([type="checkbox"]), select, textarea, button[aria-haspopup="listbox"]',
                  )
                  if (!ctrl) continue
                  const cr = ctrl.getBoundingClientRect()
                  if (cr.width > 0 && cr.height > 0) {
                    ctrlTops.push({ lbl: item.lbl, top: cr.top })
                  }
                }
                if (ctrlTops.length >= 2) {
                  const minTop = Math.min(...ctrlTops.map((c) => c.top))
                  const maxTop = Math.max(...ctrlTops.map((c) => c.top))
                  if (maxTop - minTop > 1) {
                    const detail = ctrlTops.map((c) => `${c.lbl}=${c.top.toFixed(1)}`).join(', ')
                    errs.push(
                      `[${prefix}] 同行控件未顶部对齐 (${detail}, diff=${(maxTop - minTop).toFixed(1)}px)`,
                    )
                  }
                }
              }

              // 若某个格子本身是三列等分子网格（协议/传输层/安全层），一并检查内部对齐
              for (const item of row) {
                const st = window.getComputedStyle(item.el)
                if (st.display === 'grid' && item.el.children.length >= 2) {
                  checkGridContainer(item.el, item.r, `${prefix}/subgrid`)
                }
              }
            }
          }

          checkGridContainer(form, formRect, opts.label)

          const listenEl = form.querySelector('#ib-listen')
          const portEl = form.querySelector('#ib-port')
          if (listenEl && portEl) {
            const lr = listenEl.getBoundingClientRect()
            const pr = portEl.getBoundingClientRect()
            if (lr.width > 0 && pr.width > 0 && Math.abs(lr.top - pr.top) > 1) {
              errs.push(
                `[${opts.label}] 监听地址与端口输入框未顶部对齐 (listenTop=${lr.top.toFixed(1)}, portTop=${pr.top.toFixed(1)}, diff=${Math.abs(lr.top - pr.top).toFixed(1)}px)`,
              )
            }
          }
          return errs
        },
        { label: stateLabel, mobileOnly: checkMobileOnly },
      )
      for (const e of res) issues.push(e)
    }

    const getSelectBtnByLabel = (dlg, labelRe) =>
      dlg
        .locator('div.flex.flex-col')
        .filter({ has: page.locator('label', { hasText: labelRe }) })
        .locator('button[aria-haspopup="listbox"]')
        .first()

    const listEnabledOptions = async (btn) => {
      await btn.click()
      const listbox = page.locator('body > [role="listbox"]').first()
      await listbox.waitFor({ state: 'visible', timeout: 5000 })
      const opts = await listbox.locator('[role="option"]').evaluateAll((els) =>
        els
          .filter((el) => el.getAttribute('aria-disabled') !== 'true' && !el.hasAttribute('disabled'))
          .map((el) => (el.textContent || '').trim()),
      )
      await page.keyboard.press('Escape')
      await listbox.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
      return opts
    }

    const pickOptionByText = async (btn, text) => {
      await btn.click()
      const listbox = page.locator('body > [role="listbox"]').first()
      await listbox.waitFor({ state: 'visible', timeout: 5000 })
      const opt = listbox.locator('[role="option"]').filter({ hasText: text }).first()
      await opt.click()
      await listbox.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
      await page.waitForTimeout(100)
    }

    // 1. 新建入站弹窗：遍历全部协议 + 全部可用传输层/安全层组合 + 条件开关两态
    await page.getByRole('button', { name: '新建入站' }).first().click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })

    const protoBtn = getSelectBtnByLabel(dlg, /^协议$/)
    const protoOptions = await listEnabledOptions(protoBtn)
    if (protoOptions.length === 0) {
      issues.push('未能读取协议下拉选项')
    }

    let shotVless = false
    let shotSnell = false

    for (const protoText of protoOptions) {
      await pickOptionByText(protoBtn, protoText)

      const trBtn = getSelectBtnByLabel(dlg, /^传输层$/)
      const hasTr = (await trBtn.count()) > 0 && (await trBtn.isVisible().catch(() => false))
      const trOptions = hasTr ? await listEnabledOptions(trBtn) : [null]

      for (const trText of trOptions) {
        if (trText !== null) {
          await pickOptionByText(trBtn, trText)
        }
        const secBtn = getSelectBtnByLabel(dlg, /^安全层$/)
        const hasSec = (await secBtn.count()) > 0 && (await secBtn.isVisible().catch(() => false))
        const secOptions = hasSec ? await listEnabledOptions(secBtn) : [null]

        for (const secText of secOptions) {
          if (secText !== null) {
            await pickOptionByText(secBtn, secText)
          }
          const combo = `${protoText}${trText ? ` / ${trText}` : ''}${secText ? ` / ${secText}` : ''}`
          await assertFormLayout(dlg, `create:${combo}`)

          if (!shotVless && /^VLESS/i.test(protoText) && (!secText || /REALITY/i.test(secText))) {
            shotVless = true
            await dlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'inblayout-vless-1440.png') })
          }
          if (!shotSnell && /^Snell/i.test(protoText)) {
            shotSnell = true
            await dlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'inblayout-snell-1440.png') })
          }

          // 条件开关两态检查
          const toggleAndCheck = async (switchName) => {
            const sw = dlg.getByRole('switch', { name: switchName })
            if ((await sw.count()) > 0 && (await sw.first().isVisible().catch(() => false))) {
              const before = await sw.first().getAttribute('aria-checked')
              await sw.first().click()
              await assertFormLayout(dlg, `create:${combo} (${switchName}=${before === 'true' ? 'off' : 'on'})`)
              await sw.first().click()
              await assertFormLayout(dlg, `create:${combo} (${switchName}=${before === 'true' ? 'on' : 'off'})`)
            }
          }

          await toggleAndCheck('启用 UDP ASSOCIATE')
          await toggleAndCheck('启用 ShadowTLS v3 外层封装')
          await toggleAndCheck('启用上下行分离（XHTTP Split）')

          // REALITY 偷自己/偷别人两态
          const selfBtn = dlg.getByRole('button', { name: /偷自己/ })
          if ((await selfBtn.count()) > 0 && (await selfBtn.first().isVisible().catch(() => false))) {
            await selfBtn.first().click()
            await assertFormLayout(dlg, `create:${combo} (reality=self)`)
            await dlg.getByRole('button', { name: /偷别人/ }).first().click()
            await assertFormLayout(dlg, `create:${combo} (reality=other)`)
          }

          // SS2022 切换 ChaCha20（端口段模式）
          if (/^SS2022/i.test(protoText)) {
            const methodBtn = getSelectBtnByLabel(dlg, /^加密方式$/)
            if ((await methodBtn.count()) > 0 && (await methodBtn.isVisible().catch(() => false))) {
              await pickOptionByText(methodBtn, '2022-blake3-chacha20-poly1305')
              await assertFormLayout(dlg, `create:${combo} (chacha20-range)`)
              await pickOptionByText(methodBtn, '2022-blake3-aes-256-gcm')
            }
          }

          // Snell 切换 v5 / v6
          if (/^Snell/i.test(protoText)) {
            const verBtn = getSelectBtnByLabel(dlg, /^Snell 版本$/)
            if ((await verBtn.count()) > 0 && (await verBtn.isVisible().catch(() => false))) {
              await pickOptionByText(verBtn, 'v5')
              await assertFormLayout(dlg, `create:${combo} (snell-v5)`)
              await pickOptionByText(verBtn, 'v6')
            }
          }
        }
      }
    }

    // 1b. 键盘切换协议（Socks5 -> VLESS -> Socks5）：协议下拉框须保持同一 DOM 元素且保有焦点
    await pickOptionByText(protoBtn, 'Socks5')
    await protoBtn.focus()
    await protoBtn.evaluate((el) => {
      window.__inblayoutProtoBtn = el
    })
    const keyboardSelectProtocol = async (targetRe, stepLabel) => {
      await page.keyboard.press('Enter')
      const lb = page.locator('body > [role="listbox"]').first()
      await lb.waitFor({ state: 'visible', timeout: 5000 })
      const idxInfo = await lb.locator('[role="option"]').evaluateAll(
        (els, reSrc) => {
          const re = new RegExp(reSrc, 'i')
          const cur = els.findIndex((el) => el.getAttribute('aria-selected') === 'true')
          const target = els.findIndex((el) => re.test((el.textContent || '').trim()))
          return { cur, target }
        },
        targetRe.source,
      )
      if (idxInfo.target < 0) {
        issues.push(`[keyboard:${stepLabel}] 未找到目标协议选项 ${targetRe}`)
        await page.keyboard.press('Escape')
        return
      }
      const delta = idxInfo.target - (idxInfo.cur >= 0 ? idxInfo.cur : 0)
      const key = delta >= 0 ? 'ArrowDown' : 'ArrowUp'
      for (let k = 0; k < Math.abs(delta); k++) {
        await page.keyboard.press(key)
      }
      await page.keyboard.press('Enter')
      await lb.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
      await page.waitForTimeout(120)
      const check = await getSelectBtnByLabel(dlg, /^协议$/).evaluate((el) => ({
        sameNode: el === window.__inblayoutProtoBtn,
        hasFocus: document.activeElement === el,
        text: (el.textContent || '').trim(),
      }))
      if (!check.sameNode) {
        issues.push(`[keyboard:${stepLabel}] 切换协议后协议下拉框被卸载重建（非同一 DOM 元素，当前：${check.text}）`)
      }
      if (!check.hasFocus) {
        issues.push(`[keyboard:${stepLabel}] 切换协议后协议下拉框丢失键盘焦点（当前：${check.text}）`)
      }
    }
    await keyboardSelectProtocol(/^VLESS/i, 'Socks5->VLESS')
    await keyboardSelectProtocol(/^Socks5/i, 'VLESS->Socks5')

    // 关闭新建弹窗
    await dlg.getByRole('button', { name: '取消' }).click()
    const discardBtn = page.getByRole('button', { name: '放弃修改' })
    if (await discardBtn.isVisible({ timeout: 2000 }).catch(() => false)) {
      await discardBtn.click()
    }
    await dlg.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})

    // 2. 编辑 Socks5 入站：1440 宽断言与截图 + 390 宽无横向溢出断言与截图
    const socksRow = page.locator('tbody tr', { hasText: /Socks5/i }).first()
    await socksRow.waitFor({ state: 'visible', timeout: 8000 })
    await socksRow.getByRole('button', { name: '编辑入站' }).click()
    const editDlg = page.locator('[role="dialog"]').first()
    await editDlg.waitFor({ state: 'visible', timeout: 8000 })
    await editDlg.locator('#ib-port').waitFor({ state: 'visible', timeout: 8000 })
    await assertFormLayout(editDlg, 'edit:Socks5')
    await editDlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'inblayout-socks5-edit-1440.png') })

    const editUdpSw = editDlg.getByRole('switch', { name: '启用 UDP ASSOCIATE' })
    if ((await editUdpSw.count()) > 0 && (await editUdpSw.first().isVisible().catch(() => false))) {
      await editUdpSw.first().click()
      await assertFormLayout(editDlg, 'edit:Socks5 (udp-toggled)')
      await editUdpSw.first().click()
    }

    // 390 宽检查无横向溢出并截图
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    await assertFormLayout(editDlg, 'edit:Socks5@390', true)
    await editDlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'inblayout-socks5-390.png') })

    await editDlg.getByRole('button', { name: '取消' }).click()
    const discardEdit = page.getByRole('button', { name: '放弃修改' })
    if (await discardEdit.isVisible({ timeout: 2000 }).catch(() => false)) {
      await discardEdit.click()
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionExtEntry(authCtx) {
  const name = 'interaction:extentry-crud-and-nft-cmd'
  const issues = []
  const page = await authCtx.newPage()
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  let step = 'init'
  const waitNoToasts = async () => {
    await page.bringToFront().catch(() => {})
    await page.mouse.move(10, 10).catch(() => {})
    await page.evaluate(() => window.dispatchEvent(new Event('focus'))).catch(() => {})
    const deadline = Date.now() + 10000
    while (Date.now() < deadline) {
      const cnt = await page
        .evaluate(() => document.querySelectorAll('[data-sonner-toast]').length)
        .catch(() => 0)
      if (cnt === 0) break
      await page.waitForTimeout(150)
    }
    await page.waitForTimeout(200)
  }
  try {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'networkidle', timeout: 30000 })

    // 通过 API 获取一个现有单端口入站、一个 Snell 端口段入站、一条中转转发
    const targets = await page.evaluate(async () => {
      const [ir, fr] = await Promise.all([
        fetch('/api/inbounds', { credentials: 'include' }),
        fetch('/api/forwards', { credentials: 'include' }),
      ])
      const inbs = ir.ok ? (await ir.json()).inbounds || [] : []
      const fwds = fr.ok ? (await fr.json()).forwards || [] : []
      const relayFwds = fwds.filter((f) => f.relay_inbound_id || f.relay_forward_id || f.relay_inbound)
      const pickedFwd = relayFwds[0] || null
      const landingInbId =
        pickedFwd?.relay_inbound?.id ||
        pickedFwd?.chain?.inbound?.id ||
        pickedFwd?.relay_inbound_id ||
        (inbs[0]?.id ?? 0)
      const snellInb = inbs.find((x) => x.protocol === 'snell') || null
      return {
        inbId: landingInbId || (inbs[0]?.id ?? 0),
        snellInbId: snellInb?.id ?? 0,
        fwdId: pickedFwd?.id ?? 0,
      }
    })
    if (!targets.inbId) {
      throw new Error('未找到可用于测试外部入口的入站')
    }

    // 1. 详情页无外部入口时：整张外部入口卡片不显示，也没有「添加外部入口」按钮（1440 + 390 截图）
    await page.goto(`${BASE_URL}/inbounds/${targets.inbId}`, { waitUntil: 'networkidle', timeout: 30000 })
    await page.waitForTimeout(250)
    if ((await page.locator('[data-testid="ext-entries-readonly-card"]').count()) > 0) {
      issues.push('入站无外部入口时不应渲染外部入口卡片')
    }
    if ((await page.getByRole('button', { name: '添加外部入口' }).count()) > 0) {
      issues.push('入站详情页不应再出现独立的「添加外部入口」按钮')
    }
    await waitNoToasts()
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-detail-empty-1440.png'), fullPage: true })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    if (await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2)) {
      issues.push('390px 入站详情页（无外部入口）存在横向溢出')
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-detail-empty-390.png'), fullPage: true })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    // 2. 编辑入站弹窗内新增外部入口：默认收起 -> 展开 -> +新增一条 -> 校验非法端口 -> 展开转发命令 -> 1440 & 390 截图 -> 底部单按钮保存
    await page.getByRole('button', { name: '编辑' }).first().click()
    const inbDlg = page.getByRole('dialog').first()
    await inbDlg.waitFor({ state: 'visible', timeout: 10000 })
    const toggleBtn = inbDlg.locator('[data-testid="ext-entries-section-toggle"]')
    await toggleBtn.waitFor({ state: 'visible', timeout: 8000 })
    if ((await toggleBtn.getAttribute('aria-expanded')) !== 'false') {
      issues.push('无外部入口时「外部入口（0）」区块应默认收起')
    }
    await toggleBtn.click()
    await inbDlg.locator('[data-testid="ext-entries-add-btn"]').click()

    const firstRow = inbDlg.locator('[data-ext-entry-row]').first()
    await firstRow.locator('input[id^="ext-name-"]').fill('Demo 外部入口')
    await firstRow.locator('input[id^="ext-host-"]').fill('203.0.113.5')
    await firstRow.locator('input[id^="ext-port-"]').fill('70000')
    await inbDlg.locator('form').evaluate((f) => {
      f.noValidate = true
    })
    await inbDlg.getByRole('button', { name: '保存并下发' }).click()
    const portErr = firstRow.locator('[data-ext-entry-error]')
    await portErr.waitFor({ state: 'visible', timeout: 5000 })
    if (!((await portErr.textContent()) || '').includes('65535')) {
      issues.push('非法端口报错未显示在该条外部入口上')
    }

    await firstRow.locator('input[id^="ext-port-"]').fill('30001')
    await firstRow.locator('summary', { hasText: '访问路径与转发命令' }).click()
    const nftScript = (await firstRow.locator('pre').textContent()) || ''
    if (!nftScript.includes('zproxy_ext_30001') || !nftScript.includes('masquerade')) {
      issues.push('行内 nftables 转发命令缺少 zproxy_ext_30001 或 masquerade')
    }
    await waitNoToasts()
    await inbDlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-edit-inbound-1440.png') })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    if (await inbDlg.evaluate((el) => el.scrollWidth > el.clientWidth + 2)) {
      issues.push('390px 编辑入站弹窗（含外部入口展开）存在横向溢出')
    }
    await inbDlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-edit-inbound-390.png') })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    await inbDlg.getByRole('button', { name: '保存并下发' }).click()
    await inbDlg.waitFor({ state: 'hidden', timeout: 10000 })

    // 3. 详情页有外部入口时：只读卡片显示，仅有「查看转发命令」，没有编辑/停用/删除按钮（1440 + 390 截图）
    const roCard = page.locator('[data-testid="ext-entries-readonly-card"]')
    await roCard.waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('203.0.113.5:30001').first().waitFor({ timeout: 10000 })
    if ((await roCard.getByRole('button', { name: /^编辑|^停用|^删除/ }).count()) > 0) {
      issues.push('详情页只读外部入口卡片不应包含编辑/停用/删除按钮')
    }
    await waitNoToasts()
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-detail-with-entry-1440.png'), fullPage: true })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    if (await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2)) {
      issues.push('390px 入站详情页（含外部入口只读卡片）存在横向溢出')
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-detail-with-entry-390.png'), fullPage: true })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)

    // 查看转发命令弹窗
    await roCard.getByRole('button', { name: '查看 Demo 外部入口 转发命令' }).first().click()
    const cmdDlg = page.getByRole('dialog').first()
    await cmdDlg.waitFor({ state: 'visible', timeout: 5000 })
    await cmdDlg.getByRole('button', { name: '关闭' }).last().click()
    await cmdDlg.waitFor({ state: 'hidden', timeout: 5000 })

    // 4. 再次打开编辑入站：外部入口（1）默认展开 -> 标记删除显示划线与「撤销」-> 撤销 -> 再删除并保存清理
    await page.getByRole('button', { name: '编辑' }).first().click()
    const editDlg2 = page.getByRole('dialog').first()
    await editDlg2.waitFor({ state: 'visible', timeout: 10000 })
    const toggle2 = editDlg2.locator('[data-testid="ext-entries-section-toggle"]')
    if ((await toggle2.getAttribute('aria-expanded')) !== 'true') {
      issues.push('已有外部入口时「外部入口（1）」区块应默认展开')
    }
    await editDlg2.locator('[data-ext-entry-row] button[title*="删除"]').first().click()
    const deletedRow = editDlg2.locator('[data-ext-entry-deleted="true"]').first()
    await deletedRow.waitFor({ state: 'visible', timeout: 5000 })
    await deletedRow.getByRole('button', { name: '撤销' }).click()
    await editDlg2.locator('[data-ext-entry-row] button[title*="删除"]').first().click()
    await editDlg2.getByRole('button', { name: '保存并下发' }).click()
    await editDlg2.waitFor({ state: 'hidden', timeout: 10000 })
    await page.waitForTimeout(300)
    if ((await page.locator('[data-testid="ext-entries-readonly-card"]').count()) > 0) {
      issues.push('删除全部外部入口后，详情页卡片应隐藏')
    }

    // 5. 编辑转发弹窗（中转转发）内联外部入口（1440 + 390 截图）
    if (targets.fwdId) {
      await page.goto(`${BASE_URL}/forwards/${targets.fwdId}`, { waitUntil: 'networkidle', timeout: 30000 })
      await page.getByRole('button', { name: '编辑' }).first().click()
      const fdlg = page.getByRole('dialog').first()
      await fdlg.waitFor({ state: 'visible', timeout: 10000 })
      await fdlg.locator('[data-testid="ext-entries-section-toggle"]').click()
      await fdlg.locator('[data-testid="ext-entries-add-btn"]').click()
      const fRow = fdlg.locator('[data-ext-entry-row]').first()
      await fRow.locator('input[id^="ext-name-"]').fill('Demo 中转外部入口')
      await fRow.locator('input[id^="ext-host-"]').fill('203.0.113.9')
      await fRow.locator('input[id^="ext-port-"]').fill('30009')
      await waitNoToasts()
      await fdlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-edit-forward-1440.png') })

      await page.setViewportSize({ width: 390, height: 844 })
      await page.waitForTimeout(200)
      if (await fdlg.evaluate((el) => el.scrollWidth > el.clientWidth + 2)) {
        issues.push('390px 编辑转发弹窗（含外部入口展开）存在横向溢出')
      }
      await fdlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-edit-forward-390.png') })
      await page.setViewportSize({ width: 1440, height: 900 })
      await page.waitForTimeout(150)

      await fdlg.getByRole('button', { name: '保存并下发' }).click()
      await fdlg.waitFor({ state: 'hidden', timeout: 10000 })
      await page.getByText('203.0.113.9:30009').first().waitFor({ timeout: 10000 })

      // 清理中转外部入口
      await page.evaluate(async (fid) => {
        const r = await fetch(`/api/forwards/${fid}/ext-entries`, { credentials: 'include' })
        if (!r.ok) return
        const d = await r.json()
        for (const e of d.ext_entries || []) {
          await fetch(`/api/ext-entries/${e.id}`, {
            method: 'DELETE',
            credentials: 'include',
            headers: { 'X-ZProxy-Request': '1' },
          })
        }
      }, targets.fwdId)
    }

    // 6. 端口段入站（Snell，2 个用户）：指定用户 B、整段切换、删+同口新建、停用/改备注、撤销删除、保存失败留错、转发端口换算
    if (targets.snellInbId) {
      // 确保 ui-user-2 也绑定了种子套餐，从而 Snell 端口段入站有 >=2 个已分配用户端口
      const snellInfo = await page.evaluate(async (snellId) => {
        const hdrs = { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' }
        const [uRes, pRes, nRes] = await Promise.all([
          fetch('/api/users', { credentials: 'include' }),
          fetch('/api/plans', { credentials: 'include' }),
          fetch('/api/nodes', { credentials: 'include' }),
        ])
        const users = uRes.ok ? (await uRes.json()).users || [] : []
        const plans = pRes.ok ? (await pRes.json()).plans || [] : []
        const nodes = nRes.ok ? (await nRes.json()).nodes || [] : []
        const u2 = users.find((u) => u.name === 'ui-user-2') || users[1]
        const plan = plans[0]
        if (u2 && plan) {
          await fetch(`/api/users/${u2.id}/plans`, {
            method: 'POST',
            credentials: 'include',
            headers: hdrs,
            body: JSON.stringify({ plan_id: plan.id }),
          }).catch(() => {})
        }
        const detailR = await fetch(`/api/inbounds/${snellId}`, { credentials: 'include' })
        const detail = detailR.ok ? await detailR.json() : {}
        const userPorts = detail.user_ports || []
        const relayNode = nodes.find((n) => n.id !== detail.node_id)
        return {
          startPort: detail.settings?.port_range_start || detail.port || 30700,
          userPorts,
          relayNodeId: relayNode?.id ?? 0,
        }
      }, targets.snellInbId)

      if (snellInfo.userPorts.length < 2) {
        issues.push(`Snell 端口段入站已分配用户端口不足 2 个（实际 ${snellInfo.userPorts.length}）`)
      } else {
        const userB = snellInfo.userPorts[1]
        const userBName = userB.user_name || `用户 #${userB.user_id}`

        step = 'snell-open-edit'
        await page.goto(`${BASE_URL}/inbounds/${targets.snellInbId}`, { waitUntil: 'networkidle', timeout: 30000 })
        await waitForPageReady(page)
        await page.getByRole('button', { name: '编辑入站' }).first().waitFor({ state: 'visible', timeout: 10000 })
        await page.getByRole('button', { name: '编辑入站' }).first().click()
        const sdlg = page.getByRole('dialog').first()
        await sdlg.waitFor({ state: 'visible', timeout: 10000 })
        step = 'snell-add-user-b'
        await sdlg.locator('[data-testid="ext-entries-section-toggle"]').click()
        await sdlg.locator('[data-testid="ext-entries-add-btn"]').click()

        const sRow = sdlg.locator('[data-ext-entry-row]').first()
        const userScopeBtn = sRow.locator('[data-ext-scope="user"]')
        const rangeScopeBtn = sRow.locator('[data-ext-scope="range"]')
        await userScopeBtn.waitFor({ state: 'visible', timeout: 5000 })
        await rangeScopeBtn.waitFor({ state: 'visible', timeout: 5000 })

        // 多用户时默认不选，占位「请选择用户」，直接保存应校验拦截
        const userSelBtn = sRow.locator('button[aria-haspopup="listbox"]').first()
        if (!((await userSelBtn.textContent()) || '').includes('请选择用户')) {
          issues.push(`多用户时未默认显示占位「请选择用户」，实际：${await userSelBtn.textContent()}`)
        }
        await sRow.locator('input[id^="ext-name-"]').fill('Demo 单用户外部入口')
        await sRow.locator('input[id^="ext-host-"]').fill('203.0.113.15')
        await sRow.locator('input[id^="ext-port-"]').fill('30015')
        await sdlg.getByRole('button', { name: '保存并下发' }).click()
        await sRow.locator('[data-ext-entry-error]').waitFor({ state: 'visible', timeout: 5000 })

        // 选择用户 B -> 截 1440 与 390 -> 保存
        await userSelBtn.click()
        const lb = page.locator('body > [role="listbox"]').first()
        await lb.waitFor({ state: 'visible', timeout: 5000 })
        await lb.locator('[role="option"]', { hasText: userBName }).first().click()
        await lb.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
        await waitNoToasts()
        await sdlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-snell-user-1440.png') })

        await page.setViewportSize({ width: 390, height: 844 })
        await page.waitForTimeout(200)
        // 390px 下行标题地址端口不截断（无 ... 且包含完整端口）
        const epText390 = (await sRow.locator('[data-ext-entry-endpoint]').textContent()) || ''
        if (!epText390.includes('203.0.113.15:30015')) {
          issues.push(`390px 下外部入口行标题地址端口不完整：${epText390}`)
        }
        await sdlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-snell-user-390.png') })
        await page.setViewportSize({ width: 1440, height: 900 })
        await page.waitForTimeout(150)

        await sdlg.getByRole('button', { name: '保存并下发' }).click()
        await sdlg.waitFor({ state: 'hidden', timeout: 10000 })

        // 刷新页面后仍是用户 B
        await page.reload({ waitUntil: 'load', timeout: 30000 })
        await waitForPageReady(page)
        const cardAfterReload = page.locator('[data-testid="ext-entries-readonly-card"]')
        await cardAfterReload.waitFor({ state: 'visible', timeout: 10000 })
        await cardAfterReload.getByText(`仅 ${userBName}`, { exact: false }).first().waitFor({ timeout: 10000 })

        // 订阅节点页显示「仅 用户名」标签（1440 + 390 截图）
        await page.goto(`${BASE_URL}/sub-nodes`, { waitUntil: 'load', timeout: 30000 })
        await waitForPageReady(page)
        await page.getByText(`仅 ${userBName}`, { exact: false }).first().waitFor({ timeout: 10000 })
        await waitNoToasts()
        await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-subnodes-user-1440.png'), fullPage: true })
        await page.setViewportSize({ width: 390, height: 844 })
        await page.waitForTimeout(200)
        await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-subnodes-user-390.png'), fullPage: true })
        await page.setViewportSize({ width: 1440, height: 900 })
        await page.waitForTimeout(150)

        // 返回 Snell 详情：切回「整段端口」（1440 + 390 截图）-> 保存
        step = 'snell-switch-range'
        await page.goto(`${BASE_URL}/inbounds/${targets.snellInbId}`, { waitUntil: 'networkidle', timeout: 30000 })
        await waitForPageReady(page)
        await page.getByRole('button', { name: '编辑入站' }).first().click()
        const sdlg2 = page.getByRole('dialog').first()
        await sdlg2.waitFor({ state: 'visible', timeout: 10000 })
        const row2 = sdlg2.locator('[data-ext-entry-row]').first()
        await row2.locator('button').first().click()
        await row2.locator('[data-ext-scope="range"]').click()
        await waitNoToasts()
        await sdlg2.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-snell-range-1440.png') })
        await page.setViewportSize({ width: 390, height: 844 })
        await page.waitForTimeout(200)
        await sdlg2.screenshot({ path: path.join(SCREENSHOT_DIR, 'extuser-snell-range-390.png') })
        await page.setViewportSize({ width: 1440, height: 900 })
        await page.waitForTimeout(150)
        await sdlg2.getByRole('button', { name: '保存并下发' }).click()
        await sdlg2.waitFor({ state: 'hidden', timeout: 10000 })
        await page.getByText('203.0.113.15:30015-30020').first().waitFor({ timeout: 10000 })

        // 删除旧入口并同时新增同地址同端口（验证先删后增不撞 409）
        step = 'snell-delete-and-recreate'
        await page.getByRole('button', { name: '编辑入站' }).first().click()
        const sdlg3 = page.getByRole('dialog').first()
        await sdlg3.waitFor({ state: 'visible', timeout: 10000 })
        await sdlg3.locator('[data-ext-entry-row] button[title*="删除"]').first().click()
        await sdlg3.locator('[data-ext-entry-deleted="true"]').first().waitFor({ state: 'visible', timeout: 5000 })
        await sdlg3.locator('[data-testid="ext-entries-add-btn"]').click()
        const newRow3 = sdlg3.locator('[data-ext-entry-row]:not([data-ext-entry-deleted])').first()
        await newRow3.locator('[data-ext-scope="range"]').click()
        await newRow3.locator('input[id^="ext-name-"]').fill('Demo 同口重建入口')
        await newRow3.locator('input[id^="ext-host-"]').fill('203.0.113.15')
        await newRow3.locator('input[id^="ext-port-"]').fill('30015')
        await sdlg3.getByRole('button', { name: '保存并下发' }).click()
        await sdlg3.waitFor({ state: 'hidden', timeout: 10000 })
        await page.getByText('Demo 同口重建入口').first().waitFor({ timeout: 10000 })

        // 停用 + 改备注 -> 保存；再测试撤销删除与保存失败（重复端口）错误留在该条且弹窗不关
        step = 'snell-disable-remark'
        await page.getByRole('button', { name: '编辑入站' }).first().click()
        const sdlg4 = page.getByRole('dialog').first()
        await sdlg4.waitFor({ state: 'visible', timeout: 10000 })
        const row4 = sdlg4.locator('[data-ext-entry-row]').first()
        await row4.locator('button').first().click()
        await row4.locator('button[role="switch"]').first().click()
        await row4.locator('input[id^="ext-remark-"]').fill('Demo 备注更新')
        await sdlg4.getByRole('button', { name: '保存并下发' }).click()
        await sdlg4.waitFor({ state: 'hidden', timeout: 10000 })
        const card4 = page.locator('[data-testid="ext-entries-readonly-card"]')
        await card4.getByText('已停用').first().waitFor({ timeout: 10000 })
        await card4.getByText('Demo 备注更新').first().waitFor({ timeout: 10000 })

        step = 'snell-undo-and-409'
        await page.getByRole('button', { name: '编辑入站' }).first().click()
        const sdlg5 = page.getByRole('dialog').first()
        await sdlg5.waitFor({ state: 'visible', timeout: 10000 })
        // 撤销删除
        await sdlg5.locator('[data-ext-entry-row] button[title*="删除"]').first().click()
        await sdlg5.locator('[data-ext-entry-deleted="true"] button', { hasText: '撤销' }).first().click()
        // 新增一条重复端口触发后端 409，验证错误显示在该条且弹窗不关
        await sdlg5.locator('[data-testid="ext-entries-add-btn"]').click()
        const dupRow = sdlg5.locator('[data-ext-entry-row]').nth(1)
        await dupRow.locator('[data-ext-scope="range"]').click()
        await dupRow.locator('input[id^="ext-name-"]').fill('Demo 重复冲突')
        await dupRow.locator('input[id^="ext-host-"]').fill('203.0.113.15')
        await dupRow.locator('input[id^="ext-port-"]').fill('30015')
        await sdlg5.getByRole('button', { name: '保存并下发' }).click()
        await dupRow.locator('[data-ext-entry-error]').waitFor({ state: 'visible', timeout: 8000 })
        if (!(await sdlg5.isVisible())) {
          issues.push('外部入口保存失败后弹窗不应关闭')
        }
        await sdlg5.getByRole('button', { name: '取消' }).click()
        const discardBtn = page.getByRole('button', { name: '放弃修改' })
        if (await discardBtn.isVisible().catch(() => false)) {
          await discardBtn.click()
        }
        await sdlg5.waitFor({ state: 'hidden', timeout: 5000 })

        // 7. 经转发的端口段入口：选用户 B 后 nftables 命令中目标端口按偏移换算
        if (snellInfo.relayNodeId > 0) {
          const tmpFwdId = await page.evaluate(
            async ({ relayNodeId, snellId }) => {
              const r = await fetch('/api/forwards', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json', 'X-ZProxy-Request': '1' },
                body: JSON.stringify({
                  node_id: relayNodeId,
                  relay_inbound_id: snellId,
                  name: 'ui-extuser-snell-relay',
                  listen: '::',
                  port: 32120,
                  network: 'tcp+udp',
                }),
              })
              if (!r.ok) return 0
              const d = await r.json()
              return d.id || 0
            },
            { relayNodeId: snellInfo.relayNodeId, snellId: targets.snellInbId },
          )

          if (tmpFwdId > 0) {
            try {
              step = 'snell-relay-offset'
              await page.goto(`${BASE_URL}/forwards/${tmpFwdId}`, { waitUntil: 'networkidle', timeout: 30000 })
              await waitForPageReady(page)
              await page.getByRole('button', { name: '编辑' }).first().click()
              const fsdlg = page.getByRole('dialog').first()
              await fsdlg.waitFor({ state: 'visible', timeout: 10000 })
              await fsdlg.locator('[data-testid="ext-entries-section-toggle"]').click()
              await fsdlg.locator('[data-testid="ext-entries-add-btn"]').click()
              const fsRow = fsdlg.locator('[data-ext-entry-row]').first()
              await fsRow.locator('input[id^="ext-name-"]').fill('Demo 中转单用户')
              await fsRow.locator('input[id^="ext-host-"]').fill('203.0.113.19')
              await fsRow.locator('input[id^="ext-port-"]').fill('30019')
              const fUserSel = fsRow.locator('button[aria-haspopup="listbox"]').first()
              await fUserSel.click()
              const flb = page.locator('body > [role="listbox"]').first()
              await flb.waitFor({ state: 'visible', timeout: 5000 })
              await flb.locator('[role="option"]', { hasText: userBName }).first().click()
              await flb.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
              await fsRow.locator('summary', { hasText: '访问路径与转发命令' }).click()
              const expectedRelayPort = 32120 + (userB.port - snellInfo.startPort)
              const fNft = (await fsRow.locator('pre').textContent()) || ''
              if (!fNft.includes(`:${expectedRelayPort}`)) {
                issues.push(`中转外部入口选用户后命令未按偏移换算目标端口 :${expectedRelayPort}，实际：${fNft}`)
              }
              await fsdlg.getByRole('button', { name: '取消' }).click()
              const dBtn = page.getByRole('button', { name: '放弃修改' })
              if (await dBtn.isVisible().catch(() => false)) await dBtn.click()
              await fsdlg.waitFor({ state: 'hidden', timeout: 5000 })
            } finally {
              await page.evaluate(async (fid) => {
                await fetch(`/api/forwards/${fid}`, {
                  method: 'DELETE',
                  credentials: 'include',
                  headers: { 'X-ZProxy-Request': '1' },
                })
              }, tmpFwdId)
            }
          }
        }

        // 清理 Snell 入站测试外部入口
        await page.evaluate(async (iid) => {
          const r = await fetch(`/api/inbounds/${iid}/ext-entries`, { credentials: 'include' })
          if (!r.ok) return
          const d = await r.json()
          for (const e of d.ext_entries || []) {
            await fetch(`/api/ext-entries/${e.id}`, {
              method: 'DELETE',
              credentials: 'include',
              headers: { 'X-ZProxy-Request': '1' },
            })
          }
        }, targets.snellInbId)
      }
    }
  } catch (err) {
    issues.push(`[${step}] ${err.message || String(err)}`)
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}

async function runInteractionPortGap(authCtx) {
  const name = 'interaction:portgap-range-check-and-shadowtls'
  const issues = []
  const page = await authCtx.newPage()
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))

  const pickOptionByText = async (btn, text) => {
    await btn.click()
    const listbox = page.locator('body > [role="listbox"]').first()
    await listbox.waitFor({ state: 'visible', timeout: 5000 })
    await listbox.locator('[role="option"]').filter({ hasText: text }).first().click()
    await listbox.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {})
    await page.waitForTimeout(120)
  }

  const getSelectBtnByLabel = (container, labelRe) =>
    container
      .locator('div.flex.flex-col')
      .filter({ has: page.locator('label', { hasText: labelRe }) })
      .locator('button[aria-haspopup="listbox"]')
      .first()

  const assertPortRangePlacement = async (dlg, endInputSel, label) => {
    const res = await dlg.evaluate(
      (dlgEl, opts) => {
        const errs = []
        const statusEl = dlgEl.querySelector('[data-port-check="available"]')
        const endInput = dlgEl.querySelector(opts.endInputSel)
        const shadowEl = dlgEl.querySelector('[data-shadowtls-section]')
        const detailsEl = dlgEl.querySelector('details')
        if (!statusEl) return [`[${opts.label}] 未找到可用状态 [data-port-check="available"]`]
        if (!endInput) return [`[${opts.label}] 未找到结束端口输入框 ${opts.endInputSel}`]
        if (!shadowEl) return [`[${opts.label}] 未找到 ShadowTLS 区块 [data-shadowtls-section]`]
        if (!detailsEl) return [`[${opts.label}] 未找到高级选项 <details>`]

        // 1. 状态与结束端口输入框在同一字段内，且垂直距离 < 40px
        const fieldBox = endInput.closest('.flex.flex-col')
        if (!fieldBox || !fieldBox.contains(statusEl)) {
          errs.push(`[${opts.label}] 端口检查状态不在结束端口同一字段容器内`)
        }
        const sr = statusEl.getBoundingClientRect()
        const er = endInput.getBoundingClientRect()
        const vDist = Math.abs(er.top - sr.bottom)
        if (vDist >= 40) {
          errs.push(`[${opts.label}] 端口检查状态与结束端口输入框垂直距离 ${Math.round(vDist)}px >= 40px`)
        }

        // 2. ShadowTLS 卡片与「高级选项」间距 <= 20px
        const shRect = shadowEl.getBoundingClientRect()
        const dtRect = detailsEl.getBoundingClientRect()
        const gap = dtRect.top - shRect.bottom
        if (gap < 0 || gap > 20) {
          errs.push(`[${opts.label}] ShadowTLS 与高级选项间距 ${Math.round(gap)}px 不在 [0, 20]px 范围内`)
        }

        if (dlgEl.scrollWidth > dlgEl.clientWidth + 2) {
          errs.push(`[${opts.label}] 弹窗存在横向溢出 (${dlgEl.scrollWidth} > ${dlgEl.clientWidth})`)
        }
        return errs
      },
      { endInputSel, label },
    )
    for (const e of res) issues.push(e)
  }

  try {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('zproxy-theme', 'light')
      } catch {
        // ignore
      }
    })
    await page.goto(`${BASE_URL}/inbounds`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    await page.getByRole('button', { name: '新建入站' }).first().click()
    const dlg = page.locator('[role="dialog"]').first()
    await dlg.waitFor({ state: 'visible', timeout: 8000 })

    // 1. Snell 新建表单（1440 桌面）
    const protoBtn = getSelectBtnByLabel(dlg, /^协议$/)
    await pickOptionByText(protoBtn, /^Snell/i)
    await dlg.locator('#ib-snell-pstart').fill('31000')
    await dlg.locator('#ib-snell-pend').fill('31100')
    await dlg.locator('#ib-snell-pend').blur()
    await dlg.locator('[data-port-check="available"]').waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(150)
    await assertPortRangePlacement(dlg, '#ib-snell-pend', 'snell-1440')
    await dlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'portgap-snell-1440.png') })

    // 2. Snell 新建表单（390 手机）
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(200)
    await assertPortRangePlacement(dlg, '#ib-snell-pend', 'snell-390')
    await dlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'portgap-snell-390.png') })

    // 3. SS2022 ChaCha20 新建表单（1440 桌面）
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(150)
    await pickOptionByText(protoBtn, /SS2022/i)
    const methodBtn = getSelectBtnByLabel(dlg, /^加密方式$/)
    await pickOptionByText(methodBtn, /chacha20/i)
    await dlg.locator('#ib-ss-pstart').fill('21000')
    await dlg.locator('#ib-ss-pend').fill('21100')
    await dlg.locator('#ib-ss-pend').blur()
    await dlg.locator('[data-port-check="available"]').waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(150)
    await assertPortRangePlacement(dlg, '#ib-ss-pend', 'ss2022-chacha-1440')
    await dlg.screenshot({ path: path.join(SCREENSHOT_DIR, 'portgap-ss2022-chacha-1440.png') })
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

main().catch((err) => {
  console.error('FATAL:', err)
  process.exit(1)
})

async function runInteractionSmall4(authCtx) {
  const name = 'interaction:small4-quota-and-probe-matrix'
  const page = await authCtx.newPage()
  const issues = []
  page.on('pageerror', (err) => issues.push(`pageerror: ${err.message}`))
  try {
    const nodes = ['Demo HK', 'Demo SG'].map((label, i) => ({
      id: i + 1, name: label, address: `198.51.100.${10 + i}`, enabled: true,
      online: true, last_seen_at: Math.floor(Date.now() / 1000),
      sysinfo: { os: 'Linux', arch: 'amd64' },
      status: { cpu_pct: 5, mem_used: 128 * 1024 ** 2, mem_total: 1024 ** 3, proxy_conns: 2 },
      quota: i === 0 ? { used_bytes: 122 * 1024, quota_bytes: 0 }
        : { used_bytes: 2 * 1024 ** 3, quota_bytes: 10 * 1024 ** 3 },
    }))
    await page.route('**/api/nodes', (route) => route.fulfill({ json: { nodes } }))
    for (const [width, height] of [[1440, 900], [390, 844]]) {
      await page.setViewportSize({ width, height })
      await page.goto(`${BASE_URL}/nodes`)
      await page.getByText('Demo HK', { exact: true }).filter({ visible: true }).first().waitFor({ timeout: 10000 })
      await page.evaluate(() => document.fonts.ready)
      if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) {
        issues.push(`服务器列表 ${width}px 页面横向溢出`)
      }
      if (width === 1440) {
        const quota = page.locator('table').getByText('122 KiB / 不限', { exact: true })
        const check = await quota.evaluate((el) => {
          const range = document.createRange()
          range.selectNodeContents(el)
          const wrapper = el.closest('[data-allow-h-scroll]')
          return range.getClientRects().length === 1 && el.scrollWidth <= el.clientWidth &&
            getComputedStyle(el).fontSize === '11px' && wrapper.scrollWidth <= wrapper.clientWidth
        })
        if (!check) issues.push('不限量流量列换行、截断、字号错误或表格出现横向滚动')
      }
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, `small4-nodes-${width}.png`) })
    }

    await page.setViewportSize({ width: 1440, height: 900 })
    const targets = ['Demo HK', 'Demo SG', 'Demo JP'].map((label, i) => ({
      id: i + 1, name: label, kind: 'custom', addr: `203.0.113.${10 + i}:443`, enabled: true,
    }))
    const cells = [
      { sent: 2, lost: 2, loss_pct: 100 },
      { sent: 2, lost: 1, loss_pct: 50, min_ms: 12, avg_ms: 12, max_ms: 12 },
      { sent: 0, lost: 0, loss_pct: 0 },
    ].map((cell, i) => ({
      node_id: 1, target_id: i + 1, min_ms: 0, avg_ms: 0, max_ms: 0, jitter_ms: 0, last_ts: 0, ...cell,
    }))
    await page.route('**/api/probe-matrix', (route) => route.fulfill({
      json: { nodes: nodes.slice(0, 1), targets, cells },
    }))
    await page.goto(`${BASE_URL}/probes`)
    for (const [i, detail] of [
      '无响应，丢包 100%',
      '平均 12.0ms，最小/最大 12.0/12.0ms，抖动 0.0ms，丢包 50.0%',
      '暂无数据',
    ].entries()) {
      await page.getByTitle(`Demo HK → ${targets[i].name}：${detail}`, { exact: true }).waitFor({ timeout: 10000 })
    }
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}


async function runInteractionUserPwd(browser, authCtx) {
  const name = 'interaction:userpwd-portal-and-expiry'
  const page = await authCtx.newPage()
  const portalCtx = await browser.newContext()
  const issues = []
  let step = '打开新建用户'
  try {
    await page.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
    await page.getByRole('button', { name: '新建用户' }).first().click()
    const username = `Demo HK ${Date.now()}`
    await page.locator('#uf-name').fill(username)
    step = '生成门户密码'
    await page.getByRole('button', { name: '随机生成', exact: true }).click()
    const field = page.locator('#uf-portal-password')
    const generated = await field.inputValue()
    if (generated.length !== 16 || await field.getAttribute('type') !== 'text') throw new Error(step)
    await page.getByRole('button', { name: '隐藏密码', exact: true }).click()
    step = '创建用户'
    const [created] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith('/api/users') && r.request().method() === 'POST'),
      page.locator('button[form="user-form"]').click(),
    ])
    if (created.status() !== 201) throw new Error(step)
    const { id } = await created.json()
    await page.locator('#uf-name').waitFor({ state: 'hidden' })
    step = '使用随机密码登录门户'
    const portal = await portalCtx.newPage()
    await portal.goto(`${BASE_URL}/portal`, { waitUntil: 'load', timeout: 25000 })
    await portal.locator('#portal-username').fill(username)
    await portal.locator('#portal-password').fill(generated)
    await portal.locator('button[type="submit"]').first().click()
    await portal.getByRole('button', { name: '外部订阅' }).first().waitFor({ timeout: 12000 })
    step = '选择套餐到期日期'
    await page.goto(`${BASE_URL}/users/${id}`, { waitUntil: 'load', timeout: 25000 })
    await page.getByRole('button', { name: '开通套餐', exact: true }).click()
    const grant = page.locator('#grant-user-plan-form')
    await grant.getByRole('button', { name: '+30 天', exact: true }).click()
    const day = await page.evaluate(() => {
      const d = new Date()
      d.setDate(d.getDate() + 45)
      return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-')
    })
    await grant.locator('#grant-expiry').fill(day)
    step = '核对套餐到期时间和日期展示'
    const [assigned] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith(`/api/users/${id}/plans`) && r.request().method() === 'POST'),
      page.locator('button[form="grant-user-plan-form"]').click(),
    ])
    const expected = await page.evaluate((v) => new Date(`${v}T23:59:59`).getTime() / 1000, day)
    if (assigned.status() !== 201 || (await assigned.json()).expires_at !== expected) throw new Error(step)
    await page.getByText(`到期：${day}（剩`).first().waitFor({ state: 'visible', timeout: 12000 })
  } catch {
    // Never echo browser input or a Playwright call log containing a generated password.
    issues.push(`USERPWD: ${step}失败`)
  } finally {
    await portalCtx.close()
    await page.close()
  }
  return { name, ok: issues.length === 0, issues }
}
