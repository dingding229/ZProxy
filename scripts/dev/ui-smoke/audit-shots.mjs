// 全站 UI 审计截图脚本（UIPOLISH1 before / after 复用）
// 遍历后台全部页面、每个详情页的每个标签、主要弹窗、用户门户与登录页，
// 截取 1440x900 与 390x844 全页长图，并生成 index.md 索引。
import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { chromium } = require('playwright-core')

const BASE_URL = (process.env.UI_SMOKE_BASE_URL || 'http://zproxy-ui-web:8080').replace(/\/+$/, '')
const ADMIN_USER = process.env.UI_SMOKE_ADMIN_USER || 'admin'
const ADMIN_PASS = process.env.UI_SMOKE_ADMIN_PASS || 'zproxy-ui-smoke-2026'
const PORTAL_USER = process.env.UI_AUDIT_PORTAL_USER || 'ui-user-1'
const PORTAL_PASS = process.env.UI_AUDIT_PORTAL_PASS || 'uiuserpass123'
const SCREENSHOT_DIR = process.env.UI_SMOKE_SCREENSHOT_DIR || '/shots'
const PHASE = process.env.UI_AUDIT_PHASE || 'before'
const SEED_IDS = JSON.parse(process.env.UI_SMOKE_SEED_IDS || '{}')

fs.mkdirSync(SCREENSHOT_DIR, { recursive: true })

async function waitPageSettled(page) {
  await page.waitForLoadState('domcontentloaded').catch(() => {})
  await page.waitForTimeout(350)
  // 等骨架屏消失
  await page
    .locator('[aria-busy="true"], .animate-pulse')
    .first()
    .waitFor({ state: 'hidden', timeout: 8000 })
    .catch(() => {})
  // 等 toast 消失
  await page
    .locator('[data-sonner-toast]')
    .first()
    .waitFor({ state: 'hidden', timeout: 5000 })
    .catch(() => {})
  await page.waitForTimeout(250)
}

async function setTheme(page, theme) {
  await page.evaluate((t) => {
    try {
      localStorage.setItem('zproxy-theme', t)
    } catch {
      // ignore
    }
    const root = document.documentElement
    root.classList.toggle('dark', t === 'dark')
    root.style.colorScheme = t
  }, theme)
  await page.waitForTimeout(150)
}

async function capturePair(page, id, opts = {}) {
  const { fullPage = true, theme = 'light' } = opts
  const record = {
    id,
    group: opts.group || 'pages',
    label: opts.label || id,
    theme,
    file1440: `${id}-1440.png`,
    file390: `${id}-390.png`,
    overflow1440: 0,
    overflow390: 0,
    error: '',
  }

  try {
    await setTheme(page, theme)

    await page.setViewportSize({ width: 1440, height: 900 })
    await page.waitForTimeout(250)
    record.overflow1440 = await page.evaluate(() =>
      Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
    )
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, record.file1440),
      fullPage,
    })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(300)
    record.overflow390 = await page.evaluate(() =>
      Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
    )
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, record.file390),
      fullPage,
    })

    // 还原桌面宽度与浅色
    await page.setViewportSize({ width: 1440, height: 900 })
    if (theme !== 'light') {
      await setTheme(page, 'light')
    }
  } catch (err) {
    record.error = err instanceof Error ? err.message : String(err)
  }

  console.log(
    `[shot] ${record.id} | 1440:+${record.overflow1440}px | 390:+${record.overflow390}px${record.error ? ` | ERR: ${record.error}` : ''}`,
  )
  return record
}

async function loginAdmin(browser) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const page = await ctx.newPage()
  await page.goto(`${BASE_URL}/login`, { waitUntil: 'load', timeout: 25000 })
  await waitPageSettled(page)
  await page.locator('#username').fill(ADMIN_USER)
  await page.locator('#password').fill(ADMIN_PASS)
  await page.locator('button[type="submit"]').click()
  await page.waitForURL((u) => !u.pathname.endsWith('/login'), { timeout: 15000 })
  await waitPageSettled(page)
  await page.close()
  return ctx
}

async function main() {
  const browser = await chromium.launch({ headless: true })
  const records = []
  const nid = SEED_IDS.node_id ?? 1
  const uid = SEED_IDS.user_id ?? 1
  const iid = SEED_IDS.inbound_id ?? 1
  const fid = SEED_IDS.forward_id ?? 1
  const cid = SEED_IDS.certificate_id ?? 1

  try {
    // 1. 未登录页面：登录页 + 用户门户（未登录 & 登录后两个标签）
    {
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
      const page = await ctx.newPage()
      await page.goto(`${BASE_URL}/login`, { waitUntil: 'load', timeout: 25000 })
      await waitPageSettled(page)
      records.push(await capturePair(page, '01-login', { group: '登录与门户', label: '管理员登录页' }))

      await page.goto(`${BASE_URL}/portal`, { waitUntil: 'load', timeout: 25000 })
      await waitPageSettled(page)
      records.push(await capturePair(page, '02-portal-login', { group: '登录与门户', label: '用户门户登录页' }))

      // 登录用户门户
      const userInput = page.locator('input[type="text"], input#portal-username, input[name="username"]').first()
      const passInput = page.locator('input[type="password"]').first()
      if ((await userInput.count()) > 0 && (await passInput.count()) > 0) {
        await userInput.fill(PORTAL_USER)
        await passInput.fill(PORTAL_PASS)
        await page.locator('button[type="submit"]').first().click()
        await page.getByText('概览与订阅').first().waitFor({ state: 'visible', timeout: 10000 }).catch(() => {})
        await waitPageSettled(page)
        records.push(await capturePair(page, '03-portal-overview', { group: '登录与门户', label: '用户门户 · 概览与订阅' }))

        const secBtn = page.getByRole('button', { name: '安全设置' }).first()
        if ((await secBtn.count()) > 0) {
          await secBtn.click()
          await waitPageSettled(page)
          records.push(await capturePair(page, '04-portal-security', { group: '登录与门户', label: '用户门户 · 安全设置' }))
        }
      }
      await ctx.close()
    }

    // 2. 管理员全站页面
    const authCtx = await loginAdmin(browser)
    const page = await authCtx.newPage()

    const topPages = [
      { id: '10-dashboard', path: '/', label: '仪表盘（浅色）', theme: 'light' },
      { id: '10-dashboard-dark', path: '/', label: '仪表盘（深色）', theme: 'dark' },
      { id: '11-nodes', path: '/nodes', label: '节点列表' },
      { id: '12-inbounds', path: '/inbounds', label: '入站列表' },
      { id: '13-forwards', path: '/forwards', label: '转发列表' },
      { id: '14-users', path: '/users', label: '用户列表' },
      { id: '15-plans', path: '/plans', label: '套餐管理' },
      { id: '16-traffic', path: '/traffic', label: '流量统计 · 按服务器' },
      { id: '17-connections', path: '/connections', label: '实时连接' },
      { id: '18-probes', path: '/probes', label: '线路探测' },
      { id: '19-certificates', path: '/certificates', label: '证书管理' },
      { id: '20-routing-outbounds', path: '/routing', label: '出站与分流 · 出站管理' },
      { id: '21-access-rules', path: '/access-rules', label: '访问控制 · 访问规则' },
      { id: '22-ipblock-node-blocks', path: '/access-rules?tab=ip-blocks&sub=node-blocks', label: 'IP 屏蔽 · 节点屏蔽' },
      { id: '23-ipblock-lists', path: '/access-rules?tab=ip-blocks&sub=lists', label: 'IP 屏蔽 · 名单' },
      { id: '24-ipblock-sub-bans', path: '/access-rules?tab=ip-blocks&sub=sub-bans', label: 'IP 屏蔽 · 订阅封禁' },
      { id: '25-ipblock-kicked', path: '/access-rules?tab=ip-blocks&sub=kicked', label: 'IP 屏蔽 · 踢出的 IP' },
      { id: '26-ipblock-candidates', path: '/access-rules?tab=ip-blocks&sub=candidates', label: 'IP 屏蔽 · 待确认' },
      { id: '27-ipblock-settings', path: '/access-rules?tab=ip-blocks&sub=settings', label: 'IP 屏蔽 · 自动屏蔽设置' },
      { id: '28-history', path: '/history', label: '配置变更历史' },
      { id: '29-logs', path: '/logs', label: '审计日志' },
      { id: '30-settings', path: '/settings', label: '系统设置 · 基础与访问（浅色）', theme: 'light' },
      { id: '30-settings-dark', path: '/settings', label: '系统设置 · 基础与访问（深色）', theme: 'dark' },
      { id: '30b-settings-subscription', path: '/settings?tab=subscription', label: '系统设置 · 订阅' },
      { id: '30c-settings-security', path: '/settings?tab=security', label: '系统设置 · 安全' },
      { id: '30d-settings-alerts', path: '/settings?tab=alerts', label: '系统设置 · 通知告警' },
      { id: '30e-settings-nodes', path: '/settings?tab=nodes', label: '系统设置 · 节点与数据' },
      { id: '30f-settings-backup', path: '/settings?tab=backup', label: '系统设置 · 备份与关于' },
    ]

    for (const p of topPages) {
      await page.goto(`${BASE_URL}${p.path}`, { waitUntil: 'load', timeout: 25000 })
      await waitPageSettled(page)
      records.push(
        await capturePair(page, p.id, {
          group: '主导航页面',
          label: p.label,
          theme: p.theme || 'light',
        }),
      )
    }

    // 流量页：访问统计标签
    await page.goto(`${BASE_URL}/traffic`, { waitUntil: 'load', timeout: 25000 })
    await waitPageSettled(page)
    const accessStatsTab = page.getByRole('tab', { name: '访问统计' }).first()
    if ((await accessStatsTab.count()) > 0) {
      await accessStatsTab.click()
      await waitPageSettled(page)
      records.push(await capturePair(page, '16b-traffic-access-stats', { group: '主导航页面', label: '流量统计 · 访问统计' }))
    }

    // 路由页其他标签
    await page.goto(`${BASE_URL}/routing`, { waitUntil: 'load', timeout: 25000 })
    await waitPageSettled(page)
    for (const rt of [
      { id: '20b-routing-route-sets', tab: '路由方案', label: '出站与分流 · 路由方案' },
      { id: '20c-routing-geodata', tab: 'GeoData 与设置', label: '出站与分流 · GeoData 与设置' },
      { id: '20d-routing-history', tab: '变更历史', label: '出站与分流 · 变更历史' },
    ]) {
      const t = page.getByRole('tab', { name: new RegExp(rt.tab) }).first()
      if ((await t.count()) > 0) {
        await t.click()
        await waitPageSettled(page)
        records.push(await capturePair(page, rt.id, { group: '主导航页面', label: rt.label }))
      }
    }

    // 3. 详情页与各标签
    const detailPages = [
      { id: '40-node-overview', path: `/nodes/${nid}`, label: '节点详情 · 概览' },
      { id: '41-node-inbounds', path: `/nodes/${nid}?tab=inbounds`, label: '节点详情 · 入站与转发' },
      { id: '42-node-logs', path: `/nodes/${nid}?tab=logs`, label: '节点详情 · 日志' },
      { id: '43-node-settings', path: `/nodes/${nid}?tab=settings`, label: '节点详情 · 设置（含端口防护）' },
      { id: '44-node-history', path: `/nodes/${nid}?tab=history`, label: '节点详情 · 历史' },
      { id: '45-inbound-overview', path: `/inbounds/${iid}`, label: '入站详情 · 概览' },
      { id: '46-forward-overview', path: `/forwards/${fid}`, label: '转发详情 · 概览' },
      { id: '47-user-overview', path: `/users/${uid}`, label: '用户详情 · 概览' },
      { id: '47c-user-credentials', path: `/users/${uid}?tab=credentials`, label: '用户详情 · 订阅与凭据' },
      { id: '47d-user-limits', path: `/users/${uid}?tab=limits`, label: '用户详情 · 套餐与限制' },
      { id: '48-cert-detail', path: `/certificates/${cid}`, label: '证书详情' },
    ]
    for (const d of detailPages) {
      await page.goto(`${BASE_URL}${d.path}`, { waitUntil: 'load', timeout: 25000 })
      await waitPageSettled(page)
      records.push(await capturePair(page, d.id, { group: '详情页与子标签', label: d.label }))
    }

    // 入站详情 · 历史
    await page.goto(`${BASE_URL}/inbounds/${iid}`, { waitUntil: 'load', timeout: 25000 })
    await waitPageSettled(page)
    const inbHist = page.getByRole('tab', { name: '历史' }).first()
    if ((await inbHist.count()) > 0) {
      await inbHist.click()
      await waitPageSettled(page)
      records.push(await capturePair(page, '45b-inbound-history', { group: '详情页与子标签', label: '入站详情 · 历史' }))
    }

    // 转发详情 · 历史
    await page.goto(`${BASE_URL}/forwards/${fid}`, { waitUntil: 'load', timeout: 25000 })
    await waitPageSettled(page)
    const fwdHist = page.getByRole('tab', { name: '历史' }).first()
    if ((await fwdHist.count()) > 0) {
      await fwdHist.click()
      await waitPageSettled(page)
      records.push(await capturePair(page, '46b-forward-history', { group: '详情页与子标签', label: '转发详情 · 历史' }))
    }

    // 用户详情 · 访问记录
    await page.goto(`${BASE_URL}/users/${uid}`, { waitUntil: 'load', timeout: 25000 })
    await waitPageSettled(page)
    const usrAcc = page.getByRole('tab', { name: '访问记录' }).first()
    if ((await usrAcc.count()) > 0) {
      await usrAcc.click()
      await waitPageSettled(page)
      records.push(await capturePair(page, '47b-user-access', { group: '详情页与子标签', label: '用户详情 · 访问记录' }))
    }

    // 4. 主要弹窗（fullPage: false 便于看清弹窗与底部按钮布局）
    const dialogFlows = [
      { id: '60-dialog-create-node', path: '/nodes', btn: '新建节点', label: '弹窗 · 新建节点' },
      { id: '61-dialog-create-user', path: '/users', btn: '新建用户', label: '弹窗 · 新建用户' },
      { id: '62-dialog-create-inbound', path: '/inbounds', btn: '新建入站', label: '弹窗 · 新建入站' },
      { id: '63-dialog-create-outbound', path: '/routing', btn: '新建出站', label: '弹窗 · 新建出站' },
      { id: '64-dialog-create-rule', path: '/access-rules', btn: '新建规则', label: '弹窗 · 新建访问规则' },
      {
        id: '65-dialog-create-ipblock',
        path: '/access-rules?tab=ip-blocks&sub=node-blocks',
        btn: '添加屏蔽',
        label: '弹窗 · 添加 IP 屏蔽',
      },
      {
        id: '66-dialog-create-iplist',
        path: '/access-rules?tab=ip-blocks&sub=lists',
        btn: '新建名单',
        label: '弹窗 · 新建 IP 名单',
      },
      {
        id: '67-dialog-create-plan',
        path: '/plans',
        btn: '新建套餐',
        label: '弹窗 · 新建套餐',
      },
    ]

    for (const df of dialogFlows) {
      await page.goto(`${BASE_URL}${df.path}`, { waitUntil: 'load', timeout: 25000 })
      await waitPageSettled(page)
      const trigger = page.getByRole('button', { name: new RegExp(df.btn) }).first()
      if ((await trigger.count()) > 0) {
        await trigger.click()
        await page.getByRole('dialog').first().waitFor({ state: 'visible', timeout: 6000 }).catch(() => {})
        await page.waitForTimeout(250)
        records.push(
          await capturePair(page, df.id, {
            group: '主要弹窗',
            label: df.label,
            fullPage: false,
          }),
        )
      }
    }

    // 脏表单弹窗二次确认截图（§3.1）
    await page.goto(`${BASE_URL}/users`, { waitUntil: 'load', timeout: 25000 })
    await waitPageSettled(page)
    const addUserBtn = page.getByRole('button', { name: '新建用户' }).first()
    if ((await addUserBtn.count()) > 0) {
      await addUserBtn.click()
      await page.locator('#uf-name').waitFor({ state: 'visible', timeout: 6000 }).catch(() => {})
      await page.locator('#uf-name').fill('未保存测试用户')
      await page.keyboard.press('Escape')
      await page.getByText('放弃未保存的修改？').waitFor({ state: 'visible', timeout: 5000 }).catch(() => {})
      await page.waitForTimeout(200)
      records.push(
        await capturePair(page, '68-dialog-dirty-confirm', {
          group: '主要弹窗',
          label: '弹窗 · 脏表单放弃确认',
          fullPage: false,
        }),
      )
    }

    await authCtx.close()
  } finally {
    await browser.close()
  }

  // 生成 index.md
  const lines = [
    `# UIPOLISH1 全站截图索引（${PHASE}）`,
    '',
    `- 生成时间：${new Date().toISOString()}`,
    `- 截图总数：${records.length} 组（共 ${records.length * 2} 张，每组含 1440 与 390）`,
    '',
  ]

  const groups = Array.from(new Set(records.map((r) => r.group)))
  for (const g of groups) {
    lines.push(`## ${g}`, '')
    lines.push('| 编号 | 页面 / 场景 | 1440px | 390px | 横向溢出 (1440 / 390) | 备注 |')
    lines.push('|---|---|---|---|---|---|')
    for (const r of records.filter((x) => x.group === g)) {
      const ov = `${r.overflow1440 > 2 ? `⚠️ +${r.overflow1440}px` : 'OK'} / ${r.overflow390 > 2 ? `⚠️ +${r.overflow390}px` : 'OK'}`
      lines.push(
        `| \`${r.id}\` | ${r.label} | [1440](${r.file1440}) | [390](${r.file390}) | ${ov} | ${r.error || '—'} |`,
      )
    }
    lines.push('')
  }

  fs.writeFileSync(path.join(SCREENSHOT_DIR, 'index.md'), lines.join('\n'), 'utf8')
  const errs = records.filter((r) => r.error)
  console.log(`\nAUDIT SHOTS DONE: total=${records.length} errors=${errs.length} index=${path.join(SCREENSHOT_DIR, 'index.md')}`)
  if (errs.length > 0) {
    process.exitCode = 1
  }
}

main().catch((err) => {
  console.error('FATAL:', err)
  process.exit(1)
})
