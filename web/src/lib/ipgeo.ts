import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { ApiError, requestJSON } from '@/api/http'

export const ipGeoResultSchema = z.object({
  country: z.string().optional().default(''),
  country_code: z.string().optional(),
  region: z.string().optional().default(''),
  city: z.string().optional().default(''),
  isp: z.string().optional().default(''),
  asn: z.number().int().optional().default(0),
  as_org: z.string().optional().default(''),
  private: z.boolean().default(false),
})
export type IPGeoResult = z.infer<typeof ipGeoResultSchema>

const lookupResponseSchema = z.object({
  results: z
    .record(z.string(), ipGeoResultSchema)
    .nullish()
    .transform((v) => v ?? {}),
})

export const ipGeoSourceInfoSchema = z.object({
  key: z.string(),
  name: z.string(),
  version: z.string().optional().default(''),
  date: z.string().optional().default(''),
  license: z.string().optional().default(''),
  url: z.string().optional().default(''),
  origin: z.string().optional().default(''),
  size_bytes: z.number().int().optional().default(0),
})
export type IPGeoSourceInfo = z.infer<typeof ipGeoSourceInfoSchema>

export const ipGeoInfoSchema = z.object({
  available: z.boolean(),
  version: z.string().optional().default(''),
  auto_update: z.boolean().default(false),
  sources: z
    .array(ipGeoSourceInfoSchema)
    .nullish()
    .transform((v) => v ?? []),
  cache_size: z.number().int().optional().default(0),
  cache_capacity: z.number().int().optional().default(0),
})
export type IPGeoInfo = z.infer<typeof ipGeoInfoSchema>

export const ipGeoKeys = {
  all: ['ipgeo'] as const,
  info: ['ipgeo', 'info'] as const,
  ip: (ip: string) => ['ipgeo', 'ip', ip] as const,
}

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/
const IPV6_RE = /^[0-9a-fA-F:]+$/

/** 从 `ip`、`ip:port` 或 `[ipv6]:port` 中提取纯 IP；域名返回空串 */
export function extractIp(raw: string | null | undefined): string {
  if (!raw) return ''
  let s = raw.trim()
  if (!s) return ''
  if (s.startsWith('[')) {
    const end = s.indexOf(']')
    if (end > 1) s = s.slice(1, end)
  } else {
    const colonCount = (s.match(/:/g) ?? []).length
    if (colonCount === 1) {
      s = s.slice(0, s.indexOf(':'))
    }
  }
  if (IPV4_RE.test(s)) return s
  if (s.includes(':') && IPV6_RE.test(s)) return s
  return ''
}

const COUNTRY_NAME_TO_ISO: Record<string, string> = {
  中国: 'CN',
  中国大陆: 'CN',
  中国香港: 'HK',
  香港: 'HK',
  香港特别行政区: 'HK',
  中国台湾: 'TW',
  中国台湾省: 'TW',
  台湾: 'TW',
  台湾省: 'TW',
  中国澳门: 'MO',
  澳门: 'MO',
  澳门特别行政区: 'MO',
  日本: 'JP',
  美国: 'US',
  新加坡: 'SG',
  韩国: 'KR',
  英国: 'GB',
  德国: 'DE',
  法国: 'FR',
  荷兰: 'NL',
  加拿大: 'CA',
  澳大利亚: 'AU',
  俄罗斯: 'RU',
  印度: 'IN',
  马来西亚: 'MY',
  泰国: 'TH',
  越南: 'VN',
  菲律宾: 'PH',
  印度尼西亚: 'ID',
  巴西: 'BR',
  瑞士: 'CH',
  瑞典: 'SE',
  爱尔兰: 'IE',
  土耳其: 'TR',
  意大利: 'IT',
  西班牙: 'ES',
  波兰: 'PL',
  芬兰: 'FI',
  挪威: 'NO',
  乌克兰: 'UA',
  阿联酋: 'AE',
  以色列: 'IL',
  新西兰: 'NZ',
  墨西哥: 'MX',
  阿根廷: 'AR',
  南非: 'ZA',
  China: 'CN',
  'Hong Kong': 'HK',
  'Hong Kong SAR': 'HK',
  Taiwan: 'TW',
  'Taiwan, Province of China': 'TW',
  Macao: 'MO',
  Macau: 'MO',
  'Macao SAR': 'MO',
  Japan: 'JP',
  'United States': 'US',
  Singapore: 'SG',
  'South Korea': 'KR',
  'United Kingdom': 'GB',
  Germany: 'DE',
  France: 'FR',
  Netherlands: 'NL',
  Canada: 'CA',
  Australia: 'AU',
  Russia: 'RU',
  India: 'IN',
}

function isoToFlag(iso: string): string {
  const code = iso.trim().toUpperCase()
  if (!/^[A-Z]{2}$/.test(code)) return ''
  return String.fromCodePoint(code.charCodeAt(0) + 127397, code.charCodeAt(1) + 127397)
}

export function countryFlag(country: string, region?: string): string {
  if (region && COUNTRY_NAME_TO_ISO[region]) {
    return isoToFlag(COUNTRY_NAME_TO_ISO[region])
  }
  if (!country) return ''
  if (/^[A-Za-z]{2}$/.test(country)) return isoToFlag(country)
  const iso = COUNTRY_NAME_TO_ISO[country]
  return iso ? isoToFlag(iso) : ''
}

/** 判断是否为文档/保留/组播等非内网保留地址段（如 203.0.113.0/24、198.51.100.0/24、192.0.2.0/24、2001:db8::/32） */
export function isReservedNonPrivateIP(raw: string | null | undefined): boolean {
  const ip = extractIp(raw)
  if (!ip) return false

  if (IPV4_RE.test(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return false
    }
    const [a, b, c] = parts
    // 0.0.0.0/8 (This network)
    if (a === 0) return true
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if (a === 192 && b === 0 && c === 0) return true
    // 192.0.2.0/24 (TEST-NET-1, RFC 5737)
    if (a === 192 && b === 0 && c === 2) return true
    // 198.18.0.0/15 (Benchmarking, RFC 2544)
    if (a === 198 && (b === 18 || b === 19)) return true
    // 198.51.100.0/24 (TEST-NET-2, RFC 5737)
    if (a === 198 && b === 51 && c === 100) return true
    // 203.0.113.0/24 (TEST-NET-3, RFC 5737)
    if (a === 203 && b === 0 && c === 113) return true
    // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved / Broadcast)
    if (a >= 224) return true
    return false
  }

  // IPv6
  const lower = ip.toLowerCase()
  if (lower === '::') return true
  const groups = lower.split(':')
  const g0 = groups[0] ? parseInt(groups[0], 16) : 0
  const g1 = groups[1] ? parseInt(groups[1], 16) : 0
  // 2001:db8::/32 (Documentation, RFC 3849)
  if (g0 === 0x2001 && g1 === 0x0db8) return true
  // ff00::/8 (Multicast)
  if (!Number.isNaN(g0) && (g0 & 0xff00) === 0xff00) return true
  return false
}

export function formatGeoLocation(geo: IPGeoResult, ip?: string | null): string {
  if (isReservedNonPrivateIP(ip)) return '保留地址'
  if (geo.private) return '内网'
  const parts: string[] = []
  const pushUnique = (v: string) => {
    const s = v.trim()
    if (!s || s === '0' || parts.includes(s)) return
    parts.push(s)
  }
  pushUnique(geo.country)
  pushUnique(geo.region)
  pushUnique(geo.city)
  const loc = parts.join(' ')
  const isp = geo.isp && geo.isp !== '0' ? geo.isp.trim() : ''
  const flag = countryFlag(geo.country, geo.region)
  const body = loc && isp ? `${loc} · ${isp}` : loc || isp
  if (!body) return ''
  return flag ? `${flag} ${body}` : body
}

export function formatGeoTooltip(geo: IPGeoResult, ip?: string | null): string {
  if (isReservedNonPrivateIP(ip)) return '保留 / 文档地址段'
  if (geo.private) return '私有 / 内网地址'
  const lines: string[] = []
  const loc = formatGeoLocation(geo, ip)
  if (loc) lines.push(loc)
  if (geo.asn > 0 || geo.as_org) {
    lines.push([geo.asn > 0 ? `AS${geo.asn}` : '', geo.as_org].filter(Boolean).join(' · '))
  }
  return lines.join('\n')
}

// ==================== 同一帧批量合并查询（最多 500 / 次，503 静默降级） ====================

type GeoPendingWaiter = {
  resolve: (res: IPGeoResult | null) => void
  reject: (err: unknown) => void
}

const MAX_BATCH = 500
let unavailableUntil = 0
let flushScheduled = false
const pendingQueue = new Map<string, GeoPendingWaiter[]>()

async function flushPendingBatch() {
  flushScheduled = false
  if (pendingQueue.size === 0) return

  const entries = Array.from(pendingQueue.entries())
  pendingQueue.clear()

  if (Date.now() < unavailableUntil) {
    for (const [, waiters] of entries) {
      for (const w of waiters) w.resolve(null)
    }
    return
  }

  for (let i = 0; i < entries.length; i += MAX_BATCH) {
    const chunk = entries.slice(i, i + MAX_BATCH)
    const ips = chunk.map(([ip]) => ip)
    try {
      const res = await requestJSON('api/ipgeo/lookup', lookupResponseSchema, {
        method: 'POST',
        body: { ips },
      })
      for (const [ip, waiters] of chunk) {
        const hit = res.results[ip] ?? null
        for (const w of waiters) w.resolve(hit)
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 503) {
        unavailableUntil = Date.now() + 5 * 60_000
        for (const [, waiters] of chunk) {
          for (const w of waiters) w.resolve(null)
        }
      } else {
        // 瞬时网络/5xx 失败不 resolve(null)，避免被 TanStack Query 当作合法结果缓存 1 小时
        for (const [, waiters] of chunk) {
          for (const w of waiters) w.reject(err)
        }
      }
    }
  }
}

export function lookupIpBatched(ip: string): Promise<IPGeoResult | null> {
  const clean = extractIp(ip)
  if (!clean) return Promise.resolve(null)
  if (Date.now() < unavailableUntil) return Promise.resolve(null)

  return new Promise((resolve, reject) => {
    const list = pendingQueue.get(clean)
    if (list) {
      list.push({ resolve, reject })
    } else {
      pendingQueue.set(clean, [{ resolve, reject }])
    }
    if (!flushScheduled) {
      flushScheduled = true
      // 使用 setTimeout 而非 requestAnimationFrame，避免后台标签页挂起批处理
      setTimeout(() => {
        void flushPendingBatch()
      }, 16)
    }
  })
}

export function useIpGeo(raw: string | null | undefined) {
  const ip = extractIp(raw)
  return useQuery({
    queryKey: ipGeoKeys.ip(ip),
    queryFn: () => lookupIpBatched(ip),
    enabled: Boolean(ip),
    staleTime: 60 * 60_000,
    gcTime: 2 * 60 * 60_000,
    retry: false,
  })
}

export function getIpGeoInfo(): Promise<IPGeoInfo> {
  return requestJSON('api/ipgeo/info', ipGeoInfoSchema)
}

export function updateIpGeoDatabase(): Promise<IPGeoInfo> {
  return requestJSON('api/ipgeo/update', ipGeoInfoSchema, {
    method: 'POST',
    body: {},
  })
}

export function useIpGeoInfo() {
  return useQuery({
    queryKey: ipGeoKeys.info,
    queryFn: getIpGeoInfo,
  })
}

export function useUpdateIpGeo() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: updateIpGeoDatabase,
    onSuccess: (updated) => {
      unavailableUntil = 0
      qc.setQueryData(ipGeoKeys.info, updated)
      void qc.invalidateQueries({ queryKey: ['ipgeo', 'ip'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
