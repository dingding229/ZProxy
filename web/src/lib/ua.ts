/**
 * 将冗长的 User-Agent 字符串精简为「浏览器 · 系统」（如 Chrome · Linux），
 * 完整 UA 可由调用方放在 title 属性中悬停查看。
 */
export function formatShortUA(ua: string | null | undefined): string {
  const raw = (ua ?? '').trim()
  if (!raw) return '未知客户端'

  let browser = ''
  if (/Edg\//i.test(raw)) browser = 'Edge'
  else if (/OPR\/|Opera/i.test(raw)) browser = 'Opera'
  else if (/Firefox\//i.test(raw)) browser = 'Firefox'
  else if (/Chrome\/|Chromium\//i.test(raw)) browser = 'Chrome'
  else if (/Safari\//i.test(raw) && !/Chrome\//i.test(raw)) browser = 'Safari'
  else if (/curl\//i.test(raw)) browser = 'curl'
  else if (/HeadlessChrome/i.test(raw)) browser = 'Headless Chrome'
  else if (/Clash|mihomo|sing-box|Shadowrocket|V2ray|Surge|Quantumult|Loon|Egern|Stash/i.test(raw)) {
    const m = raw.match(/(ClashMeta|mihomo|sing-box|Shadowrocket|Surge|Quantumult|Loon|Egern|Stash|Clash[^\s/]*|V2ray[^\s/]*)/i)
    return m ? m[1] : raw.slice(0, 32)
  }

  let os = ''
  if (/iPhone|iPad|iPod/i.test(raw)) os = 'iOS'
  else if (/Android/i.test(raw)) os = 'Android'
  else if (/Mac OS X|Macintosh/i.test(raw)) os = 'macOS'
  else if (/Windows/i.test(raw)) os = 'Windows'
  else if (/Linux/i.test(raw)) os = 'Linux'

  if (browser && os) return `${browser} · ${os}`
  if (browser) return browser
  return raw.length > 40 ? `${raw.slice(0, 40)}…` : raw
}
