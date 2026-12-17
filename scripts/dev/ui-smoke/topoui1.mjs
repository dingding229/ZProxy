#!/usr/bin/env node
// TOPOUI1 真实接口 UI 联调脚本（在 Playwright 容器内运行，不 mock 任何接口）。
// 支持两阶段：
//   PHASE=normal：校验拓扑图、真实延迟、外部入口条、IPv4 完整显示、访客来源（直连/中转/外部入口）、
//                选中外部入口用户高亮、立即检测、3 跳外部入口路径追踪，以及 1440 亮/暗、390 截图。
//   PHASE=fault ：停掉落地 Agent 后，校验离线状态、故障连线与原因展示，并截故障全图。

import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { chromium } = require('playwright-core')

const BASE_URL = (process.env.TOPOUI_BASE_URL || 'http://zproxy-topoui1-web:8080').replace(/\/+$/, '')
const ADMIN_USER = process.env.TOPOUI_ADMIN_USER || 'admin'
const ADMIN_PASS = process.env.TOPOUI_ADMIN_PASS || 'zproxy-topoui-pass-2026'
const SHOT_DIR = process.env.TOPOUI_SHOT_DIR || '/shots'
const PHASE = process.env.TOPOUI_PHASE || 'normal'
const META = JSON.parse(process.env.TOPOUI_META || '{}')

async function waitForPageReady(page, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const ready = await page.evaluate(() => {
      const root = document.getElementById('root')
      if (!root) return false
      const text = (root.innerText || '').trim()
      if (text.length === 0) return false
      if (root.querySelector('[aria-busy="true"][aria-label="页面加载中"]')) return false
      if (text === '正在验证登录状态...' || text === '正在加载...') return false
      return true
    })
    if (ready) return
    await page.waitForTimeout(100)
  }
  throw new Error(`waitForPageReady timeout after ${timeoutMs}ms`)
}

async function waitNoToasts(page, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cnt = await page.locator('[data-sonner-toast]').count().catch(() => 0)
    if (cnt === 0) return
    await page.waitForTimeout(200)
  }
}

async function login(context) {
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

function attachTrackers(page) {
  const consoleErrors = []
  const pageErrors = []
  const badHTTP = []
  page.on('console', (m) => {
    if (m.type() === 'error') consoleErrors.push(m.text())
  })
  page.on('pageerror', (e) => pageErrors.push(e.message || String(e)))
  page.on('response', (resp) => {
    const ct = (resp.headers()['content-type'] || '').toLowerCase()
    if (ct.includes('text/event-stream')) return
    if (resp.status() >= 400) {
      badHTTP.push(`${resp.status()} ${resp.request().method()} ${new URL(resp.url()).pathname}`)
    }
  })
  return { consoleErrors, pageErrors, badHTTP }
}

function assertClean(trackers, label) {
  const errs = []
  if (trackers.badHTTP.length > 0) errs.push(`badHTTP: ${trackers.badHTTP.join(' | ')}`)
  if (trackers.consoleErrors.length > 0) errs.push(`consoleErrors: ${trackers.consoleErrors.join(' | ')}`)
  if (trackers.pageErrors.length > 0) errs.push(`pageErrors: ${trackers.pageErrors.join(' | ')}`)
  if (errs.length > 0) {
    throw new Error(`[${label}] runtime errors: ${errs.join(' ; ')}`)
  }
}

async function runNormalPhase(context) {
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const trackers = attachTrackers(page)

  // Capture real GET /api/topology
  const topoRespP = page.waitForResponse(
    (r) => new URL(r.url()).pathname === '/api/topology' && r.request().method() === 'GET',
    { timeout: 20000 },
  )
  await page.goto(`${BASE_URL}/topology`, { waitUntil: 'load', timeout: 25000 })
  await waitForPageReady(page)
  const topoResp = await topoRespP
  if (topoResp.status() !== 200) throw new Error(`GET /api/topology status=${topoResp.status()}`)
  const topo = await topoResp.json()

  await page.locator('[data-testid="topology-graph-card"]').waitFor({ state: 'visible', timeout: 10000 })
  await page.waitForTimeout(400)

  // a) Verify 2 server cards, IPv4 not truncated, healthy relay edge with real latency, external entry strips
  const entryCard = page.locator(`[data-testid="server-card-${META.entry_id}"]`)
  const landCard = page.locator(`[data-testid="server-card-${META.land_id}"]`)
  await entryCard.waitFor({ state: 'visible', timeout: 8000 })
  await landCard.waitFor({ state: 'visible', timeout: 8000 })

  const ipv4Clipped = await page.evaluate(() => {
    const clipped = []
    for (const el of document.querySelectorAll('[data-testid^="server-addr-"]')) {
      const txt = (el.textContent || '').trim()
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(txt) && el.scrollWidth > el.clientWidth + 1) {
        clipped.push(`${txt} (${el.scrollWidth}>${el.clientWidth})`)
      }
    }
    return clipped
  })
  if (ipv4Clipped.length > 0) {
    throw new Error(`IPv4 address truncated on server cards: ${ipv4Clipped.join(', ')}`)
  }

  const edgeKey = `${META.entry_id}->${META.land_id}`
  const relayEdge = page.locator(`[data-testid="edge-label-${edgeKey}"]`)
  await relayEdge.waitFor({ state: 'visible', timeout: 8000 })
  const edgeStatus = await relayEdge.getAttribute('data-eff-status')
  if (edgeStatus !== 'ok') {
    throw new Error(`expected relay edge ${edgeKey} status=ok, got ${edgeStatus}`)
  }
  const edgeText = (await relayEdge.textContent()) || ''
  if (!edgeText.includes('ms')) {
    throw new Error(`expected relay edge label to show real latency in ms, got "${edgeText}"`)
  }
  if (/\b0\s*ms\b/.test(edgeText)) {
    throw new Error(`sub-ms latency must display <1ms instead of 0ms, got "${edgeText}"`)
  }

  // Verify topology paths[].name matches GET /api/sub-nodes display_name (no sub-<id> fallback)
  const subNodesRes = await page.evaluate(async () => {
    const r = await fetch('/api/sub-nodes', { credentials: 'include' })
    return r.json()
  })
  const subDisplayById = new Map((subNodesRes.sub_nodes || []).map((sn) => [sn.id, sn.display_name]))
  for (const p of topo.paths || []) {
    const want = subDisplayById.get(p.sub_node_id)
    if (!want || p.name !== want || /^sub-\d+$/.test(p.name)) {
      throw new Error(`path[${p.sub_node_id}] name="${p.name}" does not match /api/sub-nodes display_name="${want}"`)
    }
  }

  const extEntryStrip = page.locator(`[data-testid="ext-attach-${META.ext_entry_id}"]`)
  const extLandStrip = page.locator(`[data-testid="ext-attach-${META.ext_land_id}"]`)
  await extEntryStrip.waitFor({ state: 'visible', timeout: 8000 })
  await extLandStrip.waitFor({ state: 'visible', timeout: 8000 })

  // Compare API summary numbers against UI summary bar
  const summaryText = (await page.locator('[data-testid="topology-summary-bar"]').innerText()) || ''
  const expectedOnline = `${topo.summary.servers_online}/${topo.summary.servers_total}`
  if (!summaryText.includes(expectedOnline)) {
    throw new Error(`summary bar missing servers_online "${expectedOnline}": ${summaryText}`)
  }
  if (!summaryText.includes(String(topo.summary.connections))) {
    throw new Error(`summary bar missing connections "${topo.summary.connections}": ${summaryText}`)
  }
  if (topo.summary.connections < 3) {
    throw new Error(`expected >=3 active landing connections (direct+relay+ext), got ${topo.summary.connections}`)
  }

  await waitNoToasts(page)
  await page.screenshot({ path: path.join(SHOT_DIR, 'topoui1-1440-light.png'), fullPage: true })
  console.log('[OK] (a) topology graph, IPv4 full display, real relay latency & external entry strips verified')

  // b) Toggle「显示访客来源」and compare /api/topology/sources with UI
  const srcRespP = page.waitForResponse(
    (r) => new URL(r.url()).pathname === '/api/topology/sources' && r.request().method() === 'GET',
    { timeout: 15000 },
  )
  await page.getByRole('switch', { name: '显示访客来源' }).click()
  const srcResp = await srcRespP
  if (srcResp.status() !== 200) throw new Error(`GET /api/topology/sources status=${srcResp.status()}`)
  const sourcesData = await srcResp.json()

  await page.locator('[data-testid="topology-sources-panel"]').waitFor({ state: 'visible', timeout: 8000 })
  await page.waitForTimeout(300)

  if (sourcesData.total_connections !== topo.summary.connections) {
    throw new Error(
      `sources.total_connections (${sourcesData.total_connections}) != summary.connections (${topo.summary.connections})`,
    )
  }

  const sourcesPanelText = (await page.locator('[data-testid="topology-sources-panel"]').innerText()) || ''
  if (!sourcesPanelText.includes(`${sourcesData.total_connections} 连接`)) {
    throw new Error(`sources panel total mismatch: expected "${sourcesData.total_connections} 连接", got: ${sourcesPanelText}`)
  }
  if (!sourcesPanelText.includes(META.client_direct_ip)) {
    throw new Error(`sources panel list missing direct client real IP ${META.client_direct_ip}: ${sourcesPanelText}`)
  }
  if (sourcesPanelText.includes(META.ext_ip)) {
    throw new Error(`external server IP ${META.ext_ip} leaked inside sources panel!`)
  }

  // Click direct user -> verify real client IP is displayed
  await page.locator(`[data-testid="source-user-${META.user_direct_id}"]`).click()
  await page.waitForTimeout(250)
  const directPanelText = (await page.locator('[data-testid="topology-detail-panel"]').innerText()) || ''
  if (!directPanelText.includes(META.client_direct_ip)) {
    throw new Error(`direct user detail panel missing real client IP ${META.client_direct_ip}: ${directPanelText}`)
  }

  // Switch to「按地区」and verify「未知（经外部入口）」+ no ext_ip leak
  await page.getByRole('button', { name: '按地区' }).click()
  await page.waitForTimeout(200)
  const regionPanelText = (await page.locator('[data-testid="topology-sources-panel"]').innerText()) || ''
  if (!regionPanelText.includes('未知（经外部入口）')) {
    throw new Error(`region list missing "未知（经外部入口）": ${regionPanelText}`)
  }
  if (regionPanelText.includes(META.ext_ip)) {
    throw new Error(`external server IP ${META.ext_ip} leaked in region list!`)
  }
  await page.getByRole('button', { name: '按用户' }).click()
  await page.waitForTimeout(200)

  // c) Select external entry user -> highlights external entry strip, shows「未知（经外部入口）」, never leaks ext_ip as visitor IP
  await page.locator(`[data-testid="source-user-${META.user_ext_id}"]`).click()
  await page.waitForTimeout(300)
  const extUserPanelText = (await page.locator('[data-testid="topology-detail-panel"]').innerText()) || ''
  if (!extUserPanelText.includes('未知（经外部入口）') && !extUserPanelText.includes('经外部入口')) {
    throw new Error(`ext user detail panel missing external entry label: ${extUserPanelText}`)
  }
  if (extUserPanelText.includes(META.ext_ip)) {
    throw new Error(`external server IP ${META.ext_ip} leaked in ext user detail panel!`)
  }
  const extStripCls = (await extLandStrip.getAttribute('class')) || ''
  if (!extStripCls.includes('border-primary')) {
    throw new Error(`selecting ext user did not highlight ext-attach-${META.ext_land_id}: class="${extStripCls}"`)
  }
  await waitNoToasts(page)
  await page.screenshot({ path: path.join(SHOT_DIR, 'topoui1-sources-ext-1440.png'), fullPage: true })
  console.log('[OK] (b)(c) sources panel (direct IP, ext_entry hidden, no ext_ip leak, strip highlight) verified')

  // Close sources & detail
  await page.getByRole('switch', { name: '显示访客来源' }).click()
  await page.keyboard.press('Escape')
  await page.waitForTimeout(200)

  // d) Open relay link detail and click「立即检测」
  const detailRespP = page.waitForResponse(
    (r) =>
      new URL(r.url()).pathname === `/api/topology/links/fwd%3A${META.entry_fwd_id}` ||
      new URL(r.url()).pathname === `/api/topology/links/fwd:${META.entry_fwd_id}`,
    { timeout: 15000 },
  )
  await relayEdge.click()
  const detailResp = await detailRespP
  if (detailResp.status() !== 200) throw new Error(`GET link detail status=${detailResp.status()}`)
  await page.locator('[data-testid="topology-detail-panel"]').waitFor({ state: 'visible', timeout: 8000 })

  const probeRespP = page.waitForResponse(
    (r) =>
      r.request().method() === 'POST' &&
      new URL(r.url()).pathname.endsWith('/probe'),
    { timeout: 20000 },
  )
  await page.locator('[data-testid="btn-probe-now"]').click()
  const probeResp = await probeRespP
  if (probeResp.status() !== 200) throw new Error(`POST probe status=${probeResp.status()}`)
  const probeData = await probeResp.json()
  if (probeData.status !== 'ok' || probeData.latency_ms == null) {
    throw new Error(`unexpected probe result: ${JSON.stringify(probeData)}`)
  }
  await page.locator('[data-testid="probe-feedback"]').waitFor({ state: 'visible', timeout: 8000 })
  const fbText = (await page.locator('[data-testid="probe-feedback"]').innerText()) || ''
  if (!fbText.includes('检测完成') || !fbText.includes('ms')) {
    throw new Error(`unexpected probe feedback text: ${fbText}`)
  }
  if (/\b0\s*ms\b/.test(fbText)) {
    throw new Error(`probe feedback should display <1 ms instead of 0 ms: ${fbText}`)
  }
  await page
    .locator('[data-testid="topology-detail-panel"]')
    .getByText('手动检测')
    .first()
    .waitFor({ state: 'visible', timeout: 8000 })
  const detailAfterProbe = (await page.locator('[data-testid="topology-detail-panel"]').innerText()) || ''
  if (!detailAfterProbe.includes('手动检测')) {
    throw new Error(`detail panel did not update metric_source to 手动检测: ${detailAfterProbe}`)
  }
  await waitNoToasts(page)
  await page.screenshot({ path: path.join(SHOT_DIR, 'topoui1-probe-1440.png'), fullPage: true })
  await page.keyboard.press('Escape')
  await page.waitForTimeout(200)
  console.log('[OK] (d) immediate probe succeeded and updated status/latency/check time')

  // f) Subscription node path trace (external entry -> relay -> landing)
  const extRelayPath = (topo.paths || []).find(
    (p) => p.kind === 'external' && Array.isArray(p.hops) && p.hops.length === 3,
  )
  if (!extRelayPath) {
    throw new Error(`no 3-hop external path found in /api/topology: ${JSON.stringify(topo.paths)}`)
  }
  await page.locator('button[aria-label="按订阅节点路径追踪"]').click()
  await page.locator('[role="option"]', { hasText: extRelayPath.name }).first().click()
  await page.locator('[data-testid="topology-trace-bar"]').waitFor({ state: 'visible', timeout: 8000 })
  await page.waitForTimeout(250)
  const traceText = (await page.locator('[data-testid="topology-trace-bar"]').innerText()) || ''
  const wantTraceName = subDisplayById.get(extRelayPath.sub_node_id)
  if (
    !traceText.includes(wantTraceName) ||
    !traceText.includes('Demo Entry') ||
    !traceText.includes('Demo Landing') ||
    !traceText.includes('不含未检测段') ||
    (!traceText.includes('Ext->Entry') && !traceText.includes(META.ext_ip))
  ) {
    throw new Error(`3-hop external trace bar missing expected hops/name/note: ${traceText}`)
  }
  await page.screenshot({ path: path.join(SHOT_DIR, 'topoui1-trace-1440.png'), fullPage: true })
  await page.getByRole('button', { name: '清除追踪' }).click()
  await page.waitForTimeout(200)
  console.log('[OK] (f) 3-hop external path trace verified')

  // g) 1440 dark mode & 390 mobile screenshots + no overflow check
  await page.evaluate(() => document.documentElement.classList.add('dark'))
  await page.waitForTimeout(250)
  await waitNoToasts(page)
  await page.screenshot({ path: path.join(SHOT_DIR, 'topoui1-1440-dark.png'), fullPage: true })
  await page.evaluate(() => document.documentElement.classList.remove('dark'))

  await page.setViewportSize({ width: 390, height: 844 })
  await page.waitForTimeout(300)
  await page.locator('[data-testid="topology-mobile-list"]').waitFor({ state: 'visible', timeout: 8000 })
  const mobOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
  )
  if (mobOverflow) throw new Error('390px mobile topology view has horizontal overflow')
  await page.screenshot({ path: path.join(SHOT_DIR, 'topoui1-390.png'), fullPage: true })
  console.log('[OK] (g) 1440 light/dark and 390 mobile screenshots captured with zero overflow')

  assertClean(trackers, 'normal')
  await page.close()
}

async function runFaultPhase(context) {
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })
  const trackers = attachTrackers(page)

  const topoRespP = page.waitForResponse(
    (r) => new URL(r.url()).pathname === '/api/topology' && r.request().method() === 'GET',
    { timeout: 20000 },
  )
  await page.goto(`${BASE_URL}/topology`, { waitUntil: 'load', timeout: 25000 })
  await waitForPageReady(page)
  const topoResp = await topoRespP
  if (topoResp.status() !== 200) throw new Error(`GET /api/topology (fault) status=${topoResp.status()}`)

  await page.locator('[data-testid="topology-graph-card"]').waitFor({ state: 'visible', timeout: 10000 })
  await page.waitForTimeout(300)

  const landCard = page.locator(`[data-testid="server-card-${META.land_id}"]`)
  const landCardText = (await landCard.innerText()) || ''
  if (!landCardText.includes('离线')) {
    throw new Error(`expected Demo Landing card to show 离线 after stop, got: ${landCardText}`)
  }
  if (landCardText.includes('0 连接')) {
    throw new Error(`offline Demo Landing card must show — instead of 0 连接: ${landCardText}`)
  }

  const edgeKey = `${META.entry_id}->${META.land_id}`
  const relayEdge = page.locator(`[data-testid="edge-label-${edgeKey}"]`)
  const edgeStatus = await relayEdge.getAttribute('data-eff-status')
  if (edgeStatus !== 'down') {
    throw new Error(`expected relay edge ${edgeKey} status=down after landing stop, got ${edgeStatus}`)
  }

  await relayEdge.click()
  await page.locator('[data-testid="topology-detail-panel"]').waitFor({ state: 'visible', timeout: 8000 })
  await page.waitForTimeout(300)
  const detailText = (await page.locator('[data-testid="topology-detail-panel"]').innerText()) || ''
  if (!detailText.includes('故障原因') || !detailText.includes('目标服务器 Demo Landing 当前离线')) {
    throw new Error(`expected fault detail panel to show target offline advice, got: ${detailText}`)
  }
  await waitNoToasts(page)
  await page.screenshot({ path: path.join(SHOT_DIR, 'topoui1-fault-1440.png'), fullPage: true })
  console.log('[OK] (e) fault/offline state and reason verified after stopping landing agent')

  assertClean(trackers, 'fault')
  await page.close()
}

async function main() {
  fs.mkdirSync(SHOT_DIR, { recursive: true })
  const browser = await chromium.launch({ headless: true })
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
    await login(context)
    if (PHASE === 'fault') {
      await runFaultPhase(context)
    } else {
      await runNormalPhase(context)
    }
    await context.close()
  } finally {
    await browser.close()
  }
}

main().catch((err) => {
  console.error('TOPOUI1_FAIL:', err)
  process.exit(1)
})
