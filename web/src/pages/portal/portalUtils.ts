import { ApiError } from '@/api/http'
import type { PortalPlan, PortalSubscription } from '@/api/portal'

export type PortalTab = 'overview' | 'subscription' | 'ext-sources' | 'usage' | 'security'

export function parsePortalTab(raw: string | null | undefined): PortalTab {
  if (raw === 'subscription' || raw === 'ext-sources' || raw === 'usage' || raw === 'security') {
    return raw
  }
  return 'overview'
}

export type ClientPlatformId = 'ios' | 'android' | 'windows' | 'mac'

export interface PortalClientDef {
  id: string
  name: string
  recommended?: boolean
  desc: string
  /** Preferred backend target name(s) in order */
  targetNames: string[]
  /** Public URL scheme builder; omit if client has no reliable one-click import scheme */
  buildSchemeUrl?: (subUrl: string) => string
  steps: string[]
}

export interface PortalPlatformDef {
  id: ClientPlatformId
  label: string
  clients: PortalClientDef[]
}

function encodeBase64Utf8(input: string): string {
  try {
    const bytes = new TextEncoder().encode(input)
    let bin = ''
    for (const b of bytes) bin += String.fromCharCode(b)
    return btoa(bin)
  } catch {
    return btoa(unescape(encodeURIComponent(input)))
  }
}

export const PORTAL_PLATFORMS: PortalPlatformDef[] = [
  {
    id: 'ios',
    label: 'iPhone / iPad',
    clients: [
      {
        id: 'shadowrocket',
        name: 'Shadowrocket',
        recommended: true,
        desc: '最省心，一键拉起导入',
        targetNames: ['shadowrocket', 'v2ray', 'base64'],
        buildSchemeUrl: (u) => `shadowrocket://add/sub://${encodeBase64Utf8(u)}`,
        steps: [
          '点击「一键导入」，在浏览器弹窗中点「打开」',
          '软件会自动拉取并保存全部节点',
          '回到软件首页，打开右上角连接开关即可使用',
        ],
      },
      {
        id: 'stash-ios',
        name: 'Stash',
        desc: '界面清爽，支持一键导入',
        targetNames: ['stash', 'clash', 'clash_meta'],
        buildSchemeUrl: (u) => `stash://install-config?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」跳转到 Stash',
          '确认下载配置后，回到首页点击「启动」',
          '如需更换节点，在策略组中自由切换',
        ],
      },
      {
        id: 'surge-ios',
        name: 'Surge',
        desc: '老牌稳定，支持一键导入',
        targetNames: ['surge'],
        buildSchemeUrl: (u) => `surge:///install-config?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」安装托管配置',
          '等待配置下载完成并设为当前配置',
          '回到首页点击「启动」即可连接',
        ],
      },
      {
        id: 'qx-ios',
        name: 'Quantumult X',
        desc: '原生节点订阅，支持一键导入',
        targetNames: ['qx'],
        buildSchemeUrl: (u) =>
          `quantumult-x:///add-resource?remote-resource=${encodeURIComponent(
            JSON.stringify({ server_remote: [`${u}, tag=ZProxy`] }),
          )}`,
        steps: [
          '点击「一键导入」跳转到 Quantumult X',
          '确认添加节点资源并点击右上角保存',
          '回到首页打开右上角开关即可连接',
        ],
      },
      {
        id: 'loon-ios',
        name: 'Loon',
        desc: '原生节点订阅，支持一键导入',
        targetNames: ['loon'],
        buildSchemeUrl: (u) => `loon://import?nodelist=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」跳转到 Loon',
          '确认添加远程节点订阅并保存',
          '在策略组中选择节点后开启连接',
        ],
      },
      {
        id: 'egern-ios',
        name: 'Egern',
        desc: '原生 YAML 订阅，支持一键导入',
        targetNames: ['egern'],
        buildSchemeUrl: (u) => `egern:/subscriptions/new?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」跳转到 Egern',
          '确认保存新订阅并等待节点同步完成',
          '回到首页点击连接开关即可使用',
        ],
      },
      {
        id: 'singbox-ios',
        name: 'sing-box',
        desc: '免费开源，支持全部新协议',
        targetNames: ['singbox', 'sing-box'],
        buildSchemeUrl: (u) => `sing-box://import-remote-profile?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」创建远程配置文件',
          '在 Profiles 中选中刚导入的配置',
          '切回 Dashboard 打开连接开关',
        ],
      },
    ],
  },
  {
    id: 'android',
    label: '安卓手机',
    clients: [
      {
        id: 'flclash',
        name: 'FlClash / Clash Meta',
        recommended: true,
        desc: '推荐，支持一键导入',
        targetNames: ['clash', 'clash_meta', 'mihomo'],
        buildSchemeUrl: (u) => `clash://install-config?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」，选择使用 FlClash / Clash 打开',
          '等待订阅配置下载完成并选中该配置',
          '回到首页点击右下角开关开始连接',
        ],
      },
      {
        id: 'singbox-android',
        name: 'sing-box',
        desc: '轻量省电，支持一键导入',
        targetNames: ['singbox', 'sing-box'],
        buildSchemeUrl: (u) => `sing-box://import-remote-profile?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」保存远程配置',
          '确认选中刚导入的配置文件',
          '回到主页点击连接开关即可使用',
        ],
      },
      {
        id: 'v2rayng',
        name: 'v2rayNG',
        desc: '复制链接或扫码导入',
        targetNames: ['v2ray', 'base64'],
        steps: [
          '点击下方「复制链接」（或用另一台设备扫码）',
          '打开 v2rayNG → 左上角菜单 → 订阅分组设置 → 右上角 + 粘贴保存',
          '返回主页点击右上角「更新订阅」，选一个节点后点底部连接',
        ],
      },
    ],
  },
  {
    id: 'windows',
    label: 'Windows',
    clients: [
      {
        id: 'clash-verge-win',
        name: 'Clash Verge',
        recommended: true,
        desc: '推荐，支持一键导入',
        targetNames: ['clash', 'clash_meta', 'mihomo'],
        buildSchemeUrl: (u) => `clash://install-config?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」，允许浏览器打开 Clash Verge',
          '在「订阅」页等待配置自动下载并选中',
          '到「设置」中打开「系统代理」开关即可使用',
        ],
      },
      {
        id: 'v2rayn',
        name: 'v2rayN',
        desc: '复制链接手动粘贴导入',
        targetNames: ['v2ray', 'base64'],
        steps: [
          '点击「复制链接」获取订阅地址',
          '打开 v2rayN → 订阅分组 → 订阅分组设置 → 添加，粘贴地址并确定',
          '点击「更新订阅（不通过代理）」，选中节点后开启系统代理',
        ],
      },
    ],
  },
  {
    id: 'mac',
    label: 'Mac',
    clients: [
      {
        id: 'clash-verge-mac',
        name: 'Clash Verge',
        recommended: true,
        desc: '推荐，支持一键导入',
        targetNames: ['clash', 'clash_meta', 'mihomo'],
        buildSchemeUrl: (u) => `clash://install-config?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」，允许浏览器打开 Clash Verge',
          '等待订阅配置自动下载并选中',
          '在软件中开启「系统代理」即可上网',
        ],
      },
      {
        id: 'stash-mac',
        name: 'Stash',
        desc: '原生体验，支持一键导入',
        targetNames: ['stash', 'clash', 'clash_meta'],
        buildSchemeUrl: (u) => `stash://install-config?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」跳转到 Stash',
          '确认保存配置并设为当前配置',
          '在顶部菜单栏开启系统代理',
        ],
      },
      {
        id: 'surge-mac',
        name: 'Surge',
        desc: '高性能，支持一键导入',
        targetNames: ['surge'],
        buildSchemeUrl: (u) => `surge:///install-config?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」安装托管配置',
          '等待配置加载完成',
          '在菜单栏打开「设置为系统代理」',
        ],
      },
      {
        id: 'singbox-mac',
        name: 'sing-box',
        desc: 'App Store 可直接下载',
        targetNames: ['singbox', 'sing-box'],
        buildSchemeUrl: (u) => `sing-box://import-remote-profile?url=${encodeURIComponent(u)}`,
        steps: [
          '点击「一键导入」创建远程配置',
          '选中刚导入的配置',
          '打开连接开关即可使用',
        ],
      },
    ],
  },
]

export function detectClientPlatform(): ClientPlatformId {
  if (typeof navigator === 'undefined') return 'windows'
  const ua = (navigator.userAgent || '').toLowerCase()
  if (/iphone|ipad|ipod/.test(ua)) return 'ios'
  if (/android/.test(ua)) return 'android'
  if (/macintosh|mac os x/.test(ua)) return 'mac'
  return 'windows'
}

export function resolveSubUrlForClient(
  sub: PortalSubscription | undefined,
  client: PortalClientDef,
): string {
  if (!sub) return ''
  const targets = sub.targets ?? []
  for (const name of client.targetNames) {
    const found = targets.find((t) => t.implemented && t.name.toLowerCase() === name)
    if (found?.url) return found.url
  }
  return sub.url
}

export function formatPeriodKind(kind: string | null | undefined): string {
  switch ((kind ?? '').toLowerCase()) {
    case 'monthly':
      return '按月重置'
    case 'weekly':
      return '按周重置'
    case 'daily':
      return '按日重置'
    case 'yearly':
      return '按年重置'
    case 'days':
      return '按固定天数重置'
    case 'none':
    case '':
      return ''
    default:
      return kind ?? ''
  }
}

export function formatCNDate(unixSec: number, nowSec = Math.floor(Date.now() / 1000)): string {
  if (!unixSec || unixSec <= 0) return '永久有效'
  const d = new Date(unixSec * 1000)
  const now = new Date(nowSec * 1000)
  const month = d.getMonth() + 1
  const day = d.getDate()
  if (d.getFullYear() !== now.getFullYear()) {
    return `${d.getFullYear()} 年 ${month} 月 ${day} 日`
  }
  return `${month} 月 ${day} 日`
}

export function formatShortDate(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return '永久有效'
  const d = new Date(unixSec * 1000)
  const y = d.getFullYear()
  const m = String(d.getMonth() + 1).padStart(2, '0')
  const day = String(d.getDate()).padStart(2, '0')
  return `${y}-${m}-${day}`
}

export function daysUntil(unixSec: number, nowSec = Math.floor(Date.now() / 1000)): number {
  if (!unixSec || unixSec <= 0) return 0
  return Math.max(0, Math.ceil((unixSec - nowSec) / 86400))
}

export interface PlanForecast {
  tone: 'normal' | 'warning' | 'danger'
  text: string
  actionHint?: string
}

export function computeAvgDailyBytes(
  daily30d: Array<{ ts: number; up: number; down: number }>,
): number {
  if (!daily30d.length) return 0
  const recent = daily30d.slice(-7)
  const sum = recent.reduce((acc, p) => acc + Math.max(0, p.up) + Math.max(0, p.down), 0)
  return sum / 7
}

/**
 * 自洽的余量预测规则（按套餐自身当前周期用量与周期已过天数计算日均消耗，不受其他套餐计费方式/倍率影响）：
 * - 预测用完日晚于下次重置日或到期日 -> 「按最近的用法，重置前用不完」/「到期前用不完」
 * - 预测用完日早于下次重置日/到期日 -> 警示色「按最近的用法，大约 X 月 Y 日用完」
 * - 已到期 / 已用尽 / 已停用 -> 明确告知如何恢复或续期
 * - 无使用记录 -> 引导安装订阅
 */
export function computePlanForecast(
  plan: PortalPlan,
  nowSec = Math.floor(Date.now() / 1000),
): PlanForecast | null {
  if (plan.status === 'disabled') {
    return {
      tone: 'danger',
      text: '套餐已停用',
      actionHint: '请联系管理员恢复后继续使用。',
    }
  }
  if (plan.status === 'expired' || (plan.expires_at > 0 && plan.expires_at <= nowSec)) {
    return {
      tone: 'danger',
      text: `套餐已于 ${formatCNDate(plan.expires_at, nowSec)}到期`,
      actionHint: '请联系管理员续期后继续使用。',
    }
  }
  if (plan.status === 'exhausted' || (plan.quota_bytes > 0 && plan.remaining_bytes <= 0)) {
    const hasReset = plan.next_reset_at > nowSec
    return {
      tone: 'danger',
      text: hasReset
        ? `当前周期额度已用尽，将于 ${formatCNDate(plan.next_reset_at, nowSec)}自动重置`
        : '套餐流量额度已用尽',
      actionHint: hasReset
        ? '等待自动重置即可恢复，急用请联系管理员补充流量。'
        : '请联系管理员补充流量或续期。',
    }
  }
  if (plan.quota_bytes <= 0) return null

  const remPct = (plan.remaining_bytes / plan.quota_bytes) * 100
  const isLow = remPct < 10

  // 按套餐自身当前周期的已用字节与已过天数计算日均消耗（不足 1 天按 1 天计，避免首日瞬时峰值误报）
  const elapsedSec = plan.period_start > 0 ? Math.max(86400, nowSec - plan.period_start) : 0
  const planAvgDailyBytes = elapsedSec > 0 ? (Math.max(0, plan.used_bytes) / elapsedSec) * 86400 : 0

  if (planAvgDailyBytes <= 1024 * 1024) {
    return {
      tone: isLow ? 'warning' : 'normal',
      text: isLow
        ? `剩余不足 10%，请留意用量`
        : '近期还没有明显使用记录，把订阅装到设备上即可开始使用',
      actionHint: isLow ? '如需更多流量可提前联系管理员。' : undefined,
    }
  }

  const runwayDays = Math.floor(plan.remaining_bytes / planAvgDailyBytes)
  const hasReset = plan.next_reset_at > nowSec
  const hasExpiry = plan.expires_at > nowSec
  const resetBeforeExpiry = hasReset && (!hasExpiry || plan.next_reset_at <= plan.expires_at)
  const milestoneTs = resetBeforeExpiry ? plan.next_reset_at : hasExpiry ? plan.expires_at : 0
  const limitDays = milestoneTs > 0 ? daysUntil(milestoneTs, nowSec) : 0

  if (milestoneTs > 0 && runwayDays >= limitDays) {
    return {
      tone: isLow ? 'warning' : 'normal',
      text: resetBeforeExpiry ? '按最近的用法，重置前用不完' : '按最近的用法，到期前用不完',
      actionHint: isLow ? '剩余比例已低于 10%，如有大流量需求请提前联系管理员。' : undefined,
    }
  }

  const outSec = nowSec + Math.max(1, runwayDays) * 86400
  return {
    tone: 'warning',
    text: `按最近的用法，大约 ${formatCNDate(outSec, nowSec)}用完`,
    actionHint: hasReset
      ? `早于下次重置（${formatCNDate(plan.next_reset_at, nowSec)}），建议节省使用或联系管理员加量。`
      : '建议留意用量，提前联系管理员补充流量。',
  }
}

export function parseUserAgent(ua: string | null | undefined): string {
  const s = (ua ?? '').trim()
  if (!s) return '未知设备'

  let browser = '浏览器'
  if (/Edg\//i.test(s)) browser = 'Edge'
  else if (/OPR\/|Opera/i.test(s)) browser = 'Opera'
  else if (/Firefox\//i.test(s)) browser = 'Firefox'
  else if (/Chrome\//i.test(s) && !/Chromium/i.test(s)) browser = 'Chrome'
  else if (/Safari\//i.test(s)) browser = 'Safari'
  else if (/curl\//i.test(s)) browser = 'curl'

  let os = ''
  if (/iPhone/i.test(s)) os = 'iPhone'
  else if (/iPad/i.test(s)) os = 'iPad'
  else if (/Android/i.test(s)) os = 'Android'
  else if (/Windows/i.test(s)) os = 'Windows'
  else if (/Macintosh|Mac OS X/i.test(s)) os = 'macOS'
  else if (/Linux/i.test(s)) os = 'Linux'

  return os ? `${browser} · ${os}` : browser
}

export function mapPortalApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    switch (err.code) {
      case 'invalid_password':
      case 'invalid_credentials':
        return '当前密码不正确'
      case 'invalid_totp':
        return '验证码或恢复码不正确，请重试'
      case 'rate_limited':
        return '操作过于频繁，请稍后再试'
      case 'account_locked':
        return '尝试次数过多，账号已临时锁定，请稍后再试'
      case 'weak_password':
        return '新密码至少需要 8 位'
      case 'password_too_long':
        return '密码长度不能超过 72 字节'
      case 'totp_already_enabled':
        return '两步验证已开启'
      case 'invalid_pending_token':
        return '两步验证会话已过期，请重新登录'
      case 'not_found':
        return '目标记录不存在或已失效'
      case 'unauthorized':
        return '登录状态已失效，请重新登录'
      case 'bad_request':
        return fallback
      default:
        if (err.status === 429) return '操作过于频繁，请稍后再试'
        if (err.status === 403) return err.message || '没有权限执行此操作'
        if (err.status >= 500) {
          return err.requestId && !err.message.includes(err.requestId)
            ? `${fallback}（错误编号 ${err.requestId}）`
            : err.message || fallback
        }
        return fallback
    }
  }
  return fallback
}
