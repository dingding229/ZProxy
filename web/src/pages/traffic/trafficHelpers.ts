import type { DailyUpDown, TrafficIPGeo } from '@/api/traffic'
import { fmtTime } from '@/lib/format'
import { formatGeoLocation } from '@/lib/ipgeo'
import type { SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'

export function fmtTrafficGeo(geo?: TrafficIPGeo): string {
  if (!geo) return '—'
  if (geo.private) return '内网 / 私有地址'
  const loc = formatGeoLocation({
    country: geo.country ?? '',
    region: geo.region ?? '',
    city: geo.city ?? '',
    isp: geo.isp ?? '',
    asn: 0,
    as_org: geo.as_org ?? '',
    private: false,
  })
  const isp = geo.isp || geo.as_org || ''
  return [loc, isp].filter(Boolean).join(' · ') || '—'
}

export function buildDailyBar(daily: DailyUpDown[]): { data: SeriesPoint[]; unit: string } {
  if (!daily.length) return { data: [], unit: 'MiB' }
  const maxVal = Math.max(...daily.map((d) => d.up + d.down), 1)
  const { divisor, unit } = chooseByteUnit(maxVal)
  return {
    unit,
    data: daily.map((d) => ({
      label: fmtTime(d.day, 'md'),
      up: d.up / divisor,
      down: d.down / divisor,
    })),
  }
}
