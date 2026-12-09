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
      if (text === '正在验证登录状态...') return false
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
        if ((cs.overflowX === 'auto' || cs.overflowX === 'scroll') && el.scrollWidth > el.clientWidth + 1) {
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
    await page.locator('#ib-tag').waitFor({ state: 'visible', timeout: 10000 })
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
    // 如果默认停留在「中转入口」Tab，则切换到「通用转发 / 端口转发」Tab（role="tab"）
    const genericTab = page.getByRole('tab', { name: /通用转发|端口转发/ })
    if (await genericTab.count()) {
      await genericTab.first().click()
      await page.waitForTimeout(300)
    }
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
    const snellRow = page.locator('tr', { hasText: 'ui-snell' }).first()
    await snellRow.waitFor({ state: 'visible', timeout: 10000 })
    const rowText = await snellRow.innerText()
    if (rowText.includes('仅直连')) {
      issues.push('ui-snell row still displays "仅直连"')
    }

    // 2. 进入 ui-snell 详情页，确认「添加中转入口」按钮可用且无禁用提示
    await snellRow.getByRole('link', { name: 'ui-snell' }).first().click()
    await waitForPageReady(page)
    const addBtn = page.getByRole('button', { name: '添加中转入口' }).first()
    await addBtn.waitFor({ state: 'visible', timeout: 10000 })
    if (await addBtn.isDisabled()) {
      issues.push('Add relay button is still disabled on Snell inbound detail')
    }
    const unsupportedCount = await page.getByText(/第一版不支持中转入口/).count()
    if (unsupportedCount > 0) {
      issues.push('Unsupported notice still visible on Snell inbound detail')
    }

    // 3. 打开「添加中转入口」弹窗，校验端口范围、映射公式与自动计算结束端口
    await addBtn.click()
    await page.locator('form#add-relay-form').waitFor({ state: 'visible', timeout: 10000 })
    await page.getByText('30700–30705（共 6 个端口）').first().waitFor({ state: 'visible', timeout: 5000 })
    await page.getByText(/每个用户的中转端口 = 起点 \+ \(用户落地端口 − 落地起点\)/).first().waitFor({ state: 'visible', timeout: 5000 })

    const startPortInput = page.locator('form#add-relay-form input[type="number"]:not([disabled])').first()
    await startPortInput.waitFor({ state: 'visible', timeout: 5000 })
    await startPortInput.fill('32000')
    await page.waitForTimeout(150)
    await page.getByText('32000–32005（共 6 个）').first().waitFor({ state: 'visible', timeout: 5000 })

    // 4. 真实提交创建端口范围中转入口，并在入站详情、转发列表与用户详情校验范围与映射端口
    await page.locator('button[type="submit"][form="add-relay-form"]').click()
    await page.locator('form#add-relay-form').waitFor({ state: 'hidden', timeout: 15000 })
    await page.getByText('32000–32005').first().waitFor({ state: 'visible', timeout: 10000 })

    await page.goto(`${BASE_URL}/forwards`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.getByText('32000–32005').first().waitFor({ state: 'visible', timeout: 10000 })

    if (SEED_IDS.user_id) {
      await page.goto(`${BASE_URL}/users/${SEED_IDS.user_id}`, { waitUntil: 'load', timeout: 25000 })
      await waitForPageReady(page)
      await page.getByText(/中转端口：/).first().waitFor({ state: 'visible', timeout: 10000 })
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
  await page.setViewportSize({ width: 1440, height: 900 })
  const issues = []
  page.on('pageerror', (e) => issues.push(`pageerror: ${e.message}`))
  const mockConnId = 'snell-tcp-30700-198.51.100.1-54321'
  const expectedHint = 'Snell 由官方 snell-server 承载，无法获取目标地址'
  try {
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
              id: mockConnId,
              node_id: SEED_IDS.node_id ?? 1,
              user_id: SEED_IDS.user_id ?? 1,
              inbound_tag: 'ui-snell',
              network: 'tcp',
              source: '198.51.100.1:54321',
              destination: '',
              start: Math.floor(Date.now() / 1000) - 45,
              up: 2048,
              down: 8192,
            },
          ],
          partial_nodes: [],
        }),
      })
    })

    await page.goto(`${BASE_URL}/connections`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)

    const row = page.locator('tr', { hasText: 'ui-snell' }).first()
    await row.waitFor({ state: 'visible', timeout: 10000 })

    // 1. 协议徽章从入站 tag 关联出 Snell
    const rowText = await row.innerText()
    if (!rowText.includes('Snell')) {
      issues.push(`expected Snell protocol badge in row, got "${rowText.replace(/\s+/g, ' ')}"`)
    }

    // 2. 空目标显示「—」并带悬停提示
    const emptyDest = row.locator(`span[title="${expectedHint}"]`, { hasText: '—' }).first()
    await emptyDest.waitFor({ state: 'visible', timeout: 5000 })

    // 3. 点击「断开」后确认框文案不含空括号「（）」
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
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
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

    // 3. 六条关键交互
    const interactions = [
      await runInteractionCreateSocks5(authCtx),
      await runInteractionEditUser(authCtx),
      await runInteractionDeleteForward(authCtx),
      await runInteractionRealitySelfStealSNI(authCtx),
      await runInteractionPortRangeRelayUI(authCtx),
      await runInteractionSnellEmptyDestination(authCtx),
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

main().catch((err) => {
  console.error('FATAL:', err)
  process.exit(1)
})
