import { countryCodeToFlag } from '@/lib/protocols'

export interface RegionOption {
  code: string
  name: string
  keywords?: string
}

export const COMMON_REGIONS: RegionOption[] = [
  { code: 'JP', name: '日本', keywords: 'japan tokyo osaka' },
  { code: 'HK', name: '中国香港', keywords: 'hong kong' },
  { code: 'TW', name: '中国台湾', keywords: 'taiwan taipei' },
  { code: 'SG', name: '新加坡', keywords: 'singapore' },
  { code: 'KR', name: '韩国', keywords: 'korea seoul' },
  { code: 'US', name: '美国', keywords: 'usa united states america' },
  { code: 'GB', name: '英国', keywords: 'uk united kingdom britain london' },
  { code: 'DE', name: '德国', keywords: 'germany frankfurt' },
  { code: 'NL', name: '荷兰', keywords: 'netherlands amsterdam' },
  { code: 'FR', name: '法国', keywords: 'france paris' },
  { code: 'CA', name: '加拿大', keywords: 'canada' },
  { code: 'AU', name: '澳大利亚', keywords: 'australia sydney' },
  { code: 'RU', name: '俄罗斯', keywords: 'russia moscow' },
  { code: 'IN', name: '印度', keywords: 'india' },
  { code: 'MY', name: '马来西亚', keywords: 'malaysia' },
  { code: 'TH', name: '泰国', keywords: 'thailand' },
  { code: 'VN', name: '越南', keywords: 'vietnam' },
  { code: 'PH', name: '菲律宾', keywords: 'philippines' },
  { code: 'ID', name: '印度尼西亚', keywords: 'indonesia' },
  { code: 'TR', name: '土耳其', keywords: 'turkey' },
  { code: 'AE', name: '阿联酋', keywords: 'uae dubai emirates' },
  { code: 'BR', name: '巴西', keywords: 'brazil' },
  { code: 'CN', name: '中国', keywords: 'china' },
  { code: 'MO', name: '中国澳门', keywords: 'macao macau' },
  { code: 'IT', name: '意大利', keywords: 'italy' },
  { code: 'ES', name: '西班牙', keywords: 'spain' },
  { code: 'CH', name: '瑞士', keywords: 'switzerland' },
  { code: 'SE', name: '瑞典', keywords: 'sweden' },
  { code: 'IE', name: '爱尔兰', keywords: 'ireland' },
  { code: 'PL', name: '波兰', keywords: 'poland' },
  { code: 'UA', name: '乌克兰', keywords: 'ukraine' },
  { code: 'LU', name: '卢森堡', keywords: 'luxembourg' },
  { code: 'NZ', name: '新西兰', keywords: 'new zealand' },
]

const REGION_NAME_BY_CODE: Record<string, string> = Object.fromEntries(
  COMMON_REGIONS.map((r) => [r.code, r.name]),
)

export function formatRegionDisplay(code?: string | null): string {
  const norm = (code ?? '').trim().toUpperCase()
  if (!norm) return ''
  const flag = countryCodeToFlag(norm)
  const name = REGION_NAME_BY_CODE[norm]
  if (flag && name) return `${flag} ${name} (${norm})`
  if (flag) return `${flag} ${norm}`
  return name ? `${name} (${norm})` : norm
}

export function formatRegionShort(code?: string | null): string {
  const norm = (code ?? '').trim().toUpperCase()
  if (!norm) return ''
  const flag = countryCodeToFlag(norm)
  const name = REGION_NAME_BY_CODE[norm]
  if (flag && name) return `${flag} ${name}`
  if (flag) return `${flag} ${norm}`
  return norm
}
