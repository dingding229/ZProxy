import './style.css'

interface RawServerItem {
  alias?: string
  online?: boolean
  region?: string
  region_label?: string
  cpu?: number
  mem?: number
  disk?: number
  load?: number[]
  load1?: number
  load5?: number
  load15?: number
  uptime?: number
  net_in?: number
  net_out?: number
  traffic_in?: number
  traffic_out?: number
}

interface StatusFields {
  online?: boolean
  cpu?: boolean
  mem?: boolean
  disk?: boolean
  uptime?: boolean
  load?: boolean
  net_speed?: boolean
  traffic?: boolean
  region?: boolean
}

interface RawStatusPayload {
  title?: string
  subtitle?: string
  updated_at?: number
  poll_interval_sec?: number
  fields?: StatusFields
  servers?: RawServerItem[]
}

interface ServerItem {
  alias: string
  online: boolean
  region?: string
  cpu?: number
  mem?: number
  disk?: number
  load?: [number, number, number]
  uptime?: number
  net_in?: number
  net_out?: number
  traffic_in?: number
  traffic_out?: number
}

interface StatusPayload {
  title: string
  subtitle: string
  updated_at: number
  poll_interval_sec: number
  fields: Required<StatusFields>
  servers: ServerItem[]
}

const MAX_SAMPLES = 24
let basePollMs = 5000

const historyMap = new Map<string, { cpu: number[]; mem: number[] }>()
const clusterCpuHist: number[] = []
const clusterBwHist: number[] = []
let lastPayload: StatusPayload | null = null
let consecutiveFailures = 0
let timerId: ReturnType<typeof setTimeout> | null = null
let inflight = false

const elAlert = document.getElementById('alertSlot')!
const elOverview = document.getElementById('overviewGrid')!
const elMatrix = document.getElementById('hostMatrix')!
const elSummary = document.getElementById('matrixSummary')!
const elLegend = document.getElementById('chartLegend')!
const elSyncDot = document.getElementById('syncDot')!
const elSyncText = document.getElementById('syncText')!
const elCadenceTag = document.getElementById('cadenceTag')!
const elPageTitle = document.getElementById('pageTitle')!
const elPageSub = document.getElementById('pageSub')!

function clamp(v: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, v))
}

function esc(str: string): string {
  return String(str).replace(/[&<>"']/g, (c) => {
    switch (c) {
      case '&':
        return '&amp;'
      case '<':
        return '&lt;'
      case '>':
        return '&gt;'
      case '"':
        return '&quot;'
      default:
        return '&#39;'
    }
  })
}

function fmtUptime(sec?: number): string {
  if (!sec || sec <= 0) return '--'
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  if (d > 0) return `${d}天${h}小时`
  if (h > 0) return `${h}小时${m}分钟`
  return `${Math.max(1, m)}分钟`
}

function fmtBytes(n?: number): string {
  if (!n || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let i = 0
  let v = n
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  const fixed = v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)
  return `${fixed} ${units[i]}`
}

function fmtRate(bps?: number): string {
  return `${fmtBytes(bps)}/s`
}

function fmtClock(ts: number): string {
  if (!ts || ts <= 0) return '--:--:--'
  const d = new Date(ts * 1000)
  return [d.getHours(), d.getMinutes(), d.getSeconds()]
    .map((x) => String(x).padStart(2, '0'))
    .join(':')
}

function levelClass(v: number, base: string): string {
  if (v >= 90) return 'crit'
  if (v >= 75) return 'warn'
  return base
}

function normalizePayload(raw: RawStatusPayload): StatusPayload {
  const list = Array.isArray(raw.servers) ? raw.servers : []
  const servers: ServerItem[] = list.map((item) => {
    let load: [number, number, number] | undefined
    if (Array.isArray(item.load) && item.load.length >= 3) {
      load = [Number(item.load[0]) || 0, Number(item.load[1]) || 0, Number(item.load[2]) || 0]
    } else if (
      typeof item.load1 === 'number' ||
      typeof item.load5 === 'number' ||
      typeof item.load15 === 'number'
    ) {
      load = [Number(item.load1) || 0, Number(item.load5) || 0, Number(item.load15) || 0]
    }
    const region = item.region ?? item.region_label
    return {
      alias: typeof item.alias === 'string' && item.alias ? item.alias : '未命名主机',
      online: typeof item.online === 'boolean' ? item.online : true,
      ...(region ? { region } : {}),
      ...(typeof item.cpu === 'number' ? { cpu: item.cpu } : {}),
      ...(typeof item.mem === 'number' ? { mem: item.mem } : {}),
      ...(typeof item.disk === 'number' ? { disk: item.disk } : {}),
      ...(load ? { load } : {}),
      ...(typeof item.uptime === 'number' ? { uptime: item.uptime } : {}),
      ...(typeof item.net_in === 'number' ? { net_in: item.net_in } : {}),
      ...(typeof item.net_out === 'number' ? { net_out: item.net_out } : {}),
      ...(typeof item.traffic_in === 'number' ? { traffic_in: item.traffic_in } : {}),
      ...(typeof item.traffic_out === 'number' ? { traffic_out: item.traffic_out } : {}),
    }
  })

  const pollSec =
    typeof raw.poll_interval_sec === 'number' && raw.poll_interval_sec >= 1
      ? Math.round(raw.poll_interval_sec)
      : 5
  const f = raw.fields ?? {}
  const fields: Required<StatusFields> = {
    online: f.online ?? true,
    cpu: f.cpu ?? servers.some((s) => typeof s.cpu === 'number'),
    mem: f.mem ?? servers.some((s) => typeof s.mem === 'number'),
    disk: f.disk ?? servers.some((s) => typeof s.disk === 'number'),
    uptime: f.uptime ?? servers.some((s) => typeof s.uptime === 'number'),
    load: f.load ?? servers.some((s) => s.load !== undefined),
    net_speed: f.net_speed ?? servers.some((s) => typeof s.net_in === 'number' || typeof s.net_out === 'number'),
    traffic: f.traffic ?? servers.some((s) => typeof s.traffic_in === 'number' || typeof s.traffic_out === 'number'),
    region: f.region ?? servers.some((s) => Boolean(s.region)),
  }

  const rawTitle = typeof raw.title === 'string' ? raw.title.trim() : ''
  return {
    title: rawTitle && rawTitle !== 'Server Status' ? rawTitle : '服务器状态',
    subtitle: typeof raw.subtitle === 'string' ? raw.subtitle.trim() : '',
    updated_at:
      typeof raw.updated_at === 'number' && raw.updated_at > 0
        ? raw.updated_at
        : Math.floor(Date.now() / 1000),
    poll_interval_sec: pollSec,
    fields,
    servers,
  }
}

function recordHistory(payload: StatusPayload): void {
  let cpuSum = 0
  let cpuCount = 0
  let bwSum = 0
  const activeAliases = new Set<string>()

  for (const s of payload.servers) {
    activeAliases.add(s.alias)
    let h = historyMap.get(s.alias)
    if (!h) {
      h = { cpu: [], mem: [] }
      historyMap.set(s.alias, h)
    }
    if (s.online) {
      if (typeof s.cpu === 'number') {
        h.cpu.push(s.cpu)
        cpuSum += s.cpu
        cpuCount++
      }
      if (typeof s.mem === 'number') {
        h.mem.push(s.mem)
      }
      bwSum += (s.net_in ?? 0) + (s.net_out ?? 0)
    } else {
      if (h.cpu.length > 0) h.cpu.push(0)
      if (h.mem.length > 0) h.mem.push(0)
    }
    if (h.cpu.length > MAX_SAMPLES) h.cpu.shift()
    if (h.mem.length > MAX_SAMPLES) h.mem.shift()
  }

  for (const key of historyMap.keys()) {
    if (!activeAliases.has(key)) historyMap.delete(key)
  }

  clusterCpuHist.push(cpuCount > 0 ? cpuSum / cpuCount : 0)
  clusterBwHist.push(bwSum)
  if (clusterCpuHist.length > MAX_SAMPLES) clusterCpuHist.shift()
  if (clusterBwHist.length > MAX_SAMPLES) clusterBwHist.shift()
}

function buildDualSparkline(
  cpuArr: number[],
  memArr: number[],
  isCrit: boolean,
  isWarn: boolean,
): string {
  const w = 240
  const h = 54
  const padY = 6
  const maxVal = 100
  const y50 = (h - padY - 0.5 * (h - padY * 2)).toFixed(1)
  const y90 = (h - padY - 0.9 * (h - padY * 2)).toFixed(1)
  const strokeVar = isCrit ? 'var(--crit)' : isWarn ? 'var(--warn)' : 'var(--cpu)'
  const fillVar = isCrit ? 'var(--crit-dim)' : isWarn ? 'var(--warn-dim)' : 'var(--cpu-fill)'

  const hasCpu = cpuArr.length > 0
  const hasMem = memArr.length > 0

  // Cold start (< 2 samples): show horizontal baseline at current value(s)
  if (cpuArr.length < 2 && memArr.length < 2) {
    const cpuY = hasCpu
      ? (h - padY - (clamp(cpuArr[0], 0, maxVal) / maxVal) * (h - padY * 2)).toFixed(1)
      : null
    const memY = hasMem
      ? (h - padY - (clamp(memArr[0], 0, maxVal) / maxVal) * (h - padY * 2)).toFixed(1)
      : null
    return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <line x1="0" y1="${y90}" x2="${w}" y2="${y90}" stroke="var(--guide)" stroke-dasharray="2 3" stroke-width="1"/>
      <line x1="0" y1="${y50}" x2="${w}" y2="${y50}" stroke="var(--guide)" stroke-width="1"/>
      ${memY !== null ? `<line x1="0" y1="${memY}" x2="${w}" y2="${memY}" stroke="var(--mem)" stroke-width="1.3" stroke-dasharray="3 2.5" opacity="0.75"/>` : ''}
      ${cpuY !== null ? `<line x1="0" y1="${cpuY}" x2="${w}" y2="${cpuY}" stroke="${strokeVar}" stroke-width="1.6" stroke-dasharray="4 3" opacity="0.85"/><circle cx="${w - 4}" cy="${cpuY}" r="2.6" fill="${strokeVar}"/>` : ''}
    </svg>`
  }

  const stepX = w / (MAX_SAMPLES - 1)
  const toPts = (arr: number[]) => {
    const offset = MAX_SAMPLES - arr.length
    return arr.map((v, idx) => {
      const x = ((offset + idx) * stepX).toFixed(1)
      const y = (h - padY - (clamp(v, 0, maxVal) / maxVal) * (h - padY * 2)).toFixed(1)
      return `${x},${y}`
    })
  }

  let cpuSvg = ''
  if (cpuArr.length >= 2) {
    const cpuPts = toPts(cpuArr)
    const lastCpu = cpuPts[cpuPts.length - 1].split(',')
    const firstX = cpuPts[0].split(',')[0]
    const areaPts = `${firstX},${h} ${cpuPts.join(' ')} ${lastCpu[0]},${h}`
    cpuSvg = `
      <polygon points="${areaPts}" fill="${fillVar}"/>
      <polyline points="${cpuPts.join(' ')}" fill="none" stroke="${strokeVar}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>
      <circle cx="${lastCpu[0]}" cy="${lastCpu[1]}" r="2.6" fill="${strokeVar}"/>`
  }

  let memSvg = ''
  if (memArr.length >= 2) {
    const memPts = toPts(memArr)
    memSvg = `<polyline points="${memPts.join(' ')}" fill="none" stroke="var(--mem)" stroke-width="1.3" stroke-dasharray="3 2.5" opacity="0.85"/>`
  }

  return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
    <line x1="0" y1="${y90}" x2="${w}" y2="${y90}" stroke="var(--guide)" stroke-dasharray="2 3" stroke-width="1"/>
    <line x1="0" y1="${y50}" x2="${w}" y2="${y50}" stroke="var(--guide)" stroke-width="1"/>
    ${memSvg}
    ${cpuSvg}
  </svg>`
}

function buildMiniSpark(arr: number[], colorVar: string, dynamicMax: boolean): string {
  if (arr.length < 2) return ''
  const w = 96
  const h = 30
  const pad = 3
  const peak = dynamicMax ? Math.max(...arr, 1) * 1.15 : 100
  const stepX = w / (MAX_SAMPLES - 1)
  const offset = MAX_SAMPLES - arr.length
  const pts = arr.map((v, idx) => {
    const x = ((offset + idx) * stepX).toFixed(1)
    const y = (h - pad - (clamp(v, 0, peak) / peak) * (h - pad * 2)).toFixed(1)
    return `${x},${y}`
  })
  const last = pts[pts.length - 1].split(',')
  return `<svg class="kpi-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
    <polyline points="${pts.join(' ')}" fill="none" stroke="${colorVar}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>
    <circle cx="${last[0]}" cy="${last[1]}" r="2.3" fill="${colorVar}"/>
  </svg>`
}

function renderLoading(): void {
  elSyncDot.className = 'pulse-dot pulse-dot--warn'
  elSyncText.textContent = '连接中…'
  elAlert.innerHTML = ''
  elOverview.innerHTML = Array.from(
    { length: 4 },
    () => `
    <div class="kpi">
      <div class="skel" style="width:45%;height:11px;"></div>
      <div class="skel" style="width:65%;height:26px;margin:10px 0;"></div>
      <div class="skel" style="width:80%;height:10px;"></div>
    </div>`,
  ).join('')
  elSummary.textContent = '主机总览 — 加载中…'
  elMatrix.className = 'matrix'
  elMatrix.innerHTML = Array.from(
    { length: 6 },
    () => `
    <div class="host">
      <div class="skel" style="width:50%;height:16px;"></div>
      <div class="skel" style="width:100%;height:54px;"></div>
      <div class="skel" style="width:100%;height:8px;"></div>
      <div class="skel" style="width:100%;height:8px;"></div>
      <div class="skel" style="width:75%;height:8px;"></div>
    </div>`,
  ).join('')
}

function isServerCrit(s: ServerItem): boolean {
  return (
    (typeof s.cpu === 'number' && s.cpu >= 90) ||
    (typeof s.mem === 'number' && s.mem >= 90) ||
    (typeof s.disk === 'number' && s.disk >= 90)
  )
}

function isServerWarn(s: ServerItem): boolean {
  return (
    (typeof s.cpu === 'number' && s.cpu >= 75) ||
    (typeof s.mem === 'number' && s.mem >= 75) ||
    (typeof s.disk === 'number' && s.disk >= 75)
  )
}

function renderHostCard(s: ServerItem): string {
  const isOff = !s.online
  const isCrit = !isOff && isServerCrit(s)
  const isWarn = !isOff && !isCrit && isServerWarn(s)
  const cardCls = isOff ? 'host host--offline' : isCrit ? 'host host--crit' : 'host'
  const ledCls = isOff
    ? 'led led--off'
    : isCrit
      ? 'led led--crit'
      : isWarn
        ? 'led led--warn'
        : 'led'
  const hist = historyMap.get(s.alias) ?? {
    cpu: typeof s.cpu === 'number' ? [s.cpu] : [],
    mem: typeof s.mem === 'number' ? [s.mem] : [],
  }

  const barRow = (lbl: string, val: number, base: string) => {
    const cls = isOff ? base : levelClass(val, base)
    const valCls = isOff
      ? ''
      : val >= 90
        ? 'metric-val--crit'
        : val >= 75
          ? 'metric-val--warn'
          : ''
    return `<div class="metric-row">
      <span class="metric-lbl">${lbl}</span>
      <div class="bar"><div class="bar-fill bar-fill--${cls}" style="width:${isOff ? 0 : clamp(val, 0, 100)}%"></div></div>
      <span class="metric-val mono ${valCls}">${isOff ? '--' : `${val.toFixed(1)}%`}</span>
    </div>`
  }

  const hasScope = typeof s.cpu === 'number' || typeof s.mem === 'number'
  const bars: string[] = []
  if (typeof s.cpu === 'number') bars.push(barRow('CPU', s.cpu, 'cpu'))
  if (typeof s.mem === 'number') bars.push(barRow('内存', s.mem, 'mem'))
  if (typeof s.disk === 'number') bars.push(barRow('磁盘', s.disk, 'disk'))

  const optParts: string[] = []
  if (typeof s.net_in === 'number' || typeof s.net_out === 'number') {
    optParts.push(
      `<span class="opt-pair mono"><span class="foot-key">网速</span><span>下行 ${isOff ? '--' : fmtRate(s.net_in)}</span><span>上行 ${isOff ? '--' : fmtRate(s.net_out)}</span></span>`,
    )
  }
  if (typeof s.traffic_in === 'number' || typeof s.traffic_out === 'number') {
    optParts.push(
      `<span class="opt-pair mono"><span class="foot-key">累计流量</span><span>下行 ${fmtBytes(s.traffic_in)}</span><span>上行 ${fmtBytes(s.traffic_out)}</span></span>`,
    )
  }

  const hasFooter = s.load !== undefined || s.uptime !== undefined || isOff
  const headRight = isOff
    ? '<span class="state-pill state-pill--off">离线</span>'
    : isCrit
      ? '<span class="state-pill state-pill--crit">高负载</span>'
      : ''

  return `<article class="${cardCls}">
    <div class="host-head">
      <div class="host-id">
        <span class="${ledCls}" aria-hidden="true"></span>
        <span class="host-alias mono">${esc(s.alias)}</span>
        ${s.region ? `<span class="region-tag mono">${esc(s.region)}</span>` : ''}
      </div>
      <div class="host-meta mono">${headRight}</div>
    </div>

    <div class="host-body">
      ${
        hasScope
          ? `${
              !isOff
                ? `<div class="scope-head mono">
                    <span class="scope-head-cpu">${typeof s.cpu === 'number' ? `CPU ${s.cpu.toFixed(1)}%` : ''}</span>
                    <span class="scope-head-mem">${typeof s.mem === 'number' ? `内存 ${s.mem.toFixed(1)}%` : ''}</span>
                  </div>`
                : ''
            }<div class="scope">
              ${
                isOff
                  ? '<div class="scope-offline-msg">离线 · 无信号</div>'
                  : buildDualSparkline(hist.cpu, hist.mem, isCrit, isWarn)
              }
            </div>`
          : ''
      }
      ${bars.length ? `<div class="metrics" style="margin-top:${hasScope ? '10px' : '0'};">${bars.join('')}</div>` : ''}
    </div>

    ${
      hasFooter
        ? `<div class="host-foot mono">
            <span class="load-triplet">
              ${
                s.load !== undefined
                  ? `<span class="foot-key">负载</span><span>${isOff ? '-- / -- / --' : s.load.map((v) => v.toFixed(2)).join(' / ')}</span>`
                  : ''
              }
            </span>
            <span>${isOff ? '当前离线' : typeof s.uptime === 'number' ? `已运行 ${fmtUptime(s.uptime)}` : ''}</span>
          </div>`
        : ''
    }
    ${optParts.length ? `<div class="opt-row">${optParts.join('')}</div>` : ''}
  </article>`
}

function renderData(payload: StatusPayload, isStaleError: boolean): void {
  document.title = payload.title
  elPageTitle.textContent = payload.title
  elPageSub.textContent = payload.subtitle

  const servers = payload.servers
  const total = servers.length
  const onlineList = servers.filter((s) => s.online)
  const offlineCount = total - onlineList.length
  const critList = onlineList.filter((s) => isServerCrit(s))
  const warnList = onlineList.filter((s) => !critList.includes(s) && isServerWarn(s))
  const healthyCount = onlineList.length - critList.length - warnList.length

  const nextSec = Math.round(getNextPollMs() / 1000)
  elCadenceTag.textContent = `每 ${nextSec} 秒`

  // Sync indicator
  if (isStaleError) {
    elSyncDot.className = 'pulse-dot pulse-dot--err'
    elSyncText.textContent = `数据已过期 · ${fmtClock(payload.updated_at)}`
  } else if (offlineCount > 0 || critList.length > 0) {
    elSyncDot.className = 'pulse-dot pulse-dot--warn'
    elSyncText.textContent = `更新于 ${fmtClock(payload.updated_at)}`
  } else {
    elSyncDot.className = 'pulse-dot'
    elSyncText.textContent = `更新于 ${fmtClock(payload.updated_at)}`
  }

  // Alert strip
  if (isStaleError) {
    elAlert.innerHTML = `<div class="alert-strip alert-strip--crit" role="alert">
      <div class="alert-left">
        <span class="alert-badge">数据获取失败</span>
        <span>无法获取最新状态数据，当前展示为上次缓存快照（${fmtClock(payload.updated_at)}）。</span>
      </div>
      <button type="button" class="retry-btn" id="retryBtn">重试</button>
    </div>`
    const rb = document.getElementById('retryBtn')
    if (rb) rb.addEventListener('click', handleManualRetry)
  } else if (offlineCount > 0 || critList.length > 0) {
    const parts: string[] = []
    if (offlineCount > 0) parts.push(`${offlineCount} 台主机离线`)
    if (critList.length > 0) parts.push(`${critList.length} 台主机高负载 (>90%)`)
    elAlert.innerHTML = `<div class="alert-strip ${offlineCount > 0 ? 'alert-strip--crit' : 'alert-strip--warn'}" role="status">
      <div class="alert-left">
        <span class="alert-badge">需要关注</span>
        <span>${parts.join('，')}。请检查异常主机运行状态。</span>
      </div>
      <span class="mono" style="color:var(--text-muted);">在线 ${onlineList.length}/${total}</span>
    </div>`
  } else {
    elAlert.innerHTML = ''
  }

  // Aggregates
  const cpuHosts = onlineList.filter((s) => typeof s.cpu === 'number')
  const memHosts = onlineList.filter((s) => typeof s.mem === 'number')
  const diskHosts = onlineList.filter((s) => typeof s.disk === 'number')
  const loadHosts = onlineList.filter((s) => s.load !== undefined)
  const netEnabled =
    payload.fields.net_speed ||
    servers.some((s) => typeof s.net_in === 'number' || typeof s.net_out === 'number')
  const hasAnyScope =
    payload.fields.cpu ||
    payload.fields.mem ||
    servers.some((s) => typeof s.cpu === 'number' || typeof s.mem === 'number')

  const avgCpu = cpuHosts.length
    ? cpuHosts.reduce((a, s) => a + (s.cpu ?? 0), 0) / cpuHosts.length
    : null
  const avgMem = memHosts.length
    ? memHosts.reduce((a, s) => a + (s.mem ?? 0), 0) / memHosts.length
    : null
  const avgDisk = diskHosts.length
    ? diskHosts.reduce((a, s) => a + (s.disk ?? 0), 0) / diskHosts.length
    : null
  const avgL1 = loadHosts.length
    ? loadHosts.reduce((a, s) => a + (s.load?.[0] ?? 0), 0) / loadHosts.length
    : null
  const avgL5 = loadHosts.length
    ? loadHosts.reduce((a, s) => a + (s.load?.[1] ?? 0), 0) / loadHosts.length
    : null
  const avgL15 = loadHosts.length
    ? loadHosts.reduce((a, s) => a + (s.load?.[2] ?? 0), 0) / loadHosts.length
    : null
  const maxUptime = onlineList.reduce((m, s) => Math.max(m, s.uptime ?? 0), 0)

  const peakHost = onlineList.reduce<ServerItem | null>((best, s) => {
    const score = Math.max(s.cpu ?? -1, s.mem ?? -1)
    if (score < 0) return best
    if (!best) return s
    const bestScore = Math.max(best.cpu ?? -1, best.mem ?? -1)
    return score > bestScore ? s : best
  }, null)

  const availPct = total ? ((onlineList.length / total) * 100).toFixed(1) : '0.0'
  const pct = (c: number) => (total ? ((c / total) * 100).toFixed(1) : '0')

  // 4th KPI adapts to optional net_speed field
  let kpi4Html: string
  if (netEnabled) {
    const totalIn = onlineList.reduce((a, s) => a + (s.net_in ?? 0), 0)
    const totalOut = onlineList.reduce((a, s) => a + (s.net_out ?? 0), 0)
    kpi4Html = `<div class="kpi">
      <div class="kpi-head"><span>总带宽</span><span class="kpi-head-sub kpi-head-sub--hide-sm mono">实时</span></div>
      <div class="kpi-main">
        <div class="kpi-val mono">${fmtRate(totalIn + totalOut)}</div>
        ${buildMiniSpark(clusterBwHist, 'var(--ok)', true)}
      </div>
      <div class="kpi-foot mono">
        <span>下行 ${fmtRate(totalIn)}</span>
        <span>上行 ${fmtRate(totalOut)}</span>
      </div>
    </div>`
  } else {
    kpi4Html = `<div class="kpi">
      <div class="kpi-head"><span>存储与运行</span><span class="kpi-head-sub kpi-head-sub--hide-sm mono">集群</span></div>
      <div class="kpi-main">
        <div class="kpi-val mono">${avgDisk !== null ? `${avgDisk.toFixed(1)}<span class="kpi-val-sub">% 磁盘</span>` : '--'}</div>
      </div>
      <div class="kpi-foot mono">
        <span>最长运行 ${fmtUptime(maxUptime)}</span>
        <span>${onlineList.length} 台在线</span>
      </div>
    </div>`
  }

  elOverview.innerHTML = `
    <div class="kpi">
      <div class="kpi-head"><span>在线主机</span><span class="kpi-head-sub mono">${availPct}%</span></div>
      <div class="kpi-main">
        <div class="kpi-val mono">${onlineList.length}<span class="kpi-val-sub"> / ${total}</span></div>
      </div>
      <div class="seg-bar" aria-hidden="true">
        ${healthyCount ? `<span class="seg-ok" style="width:${pct(healthyCount)}%"></span>` : ''}
        ${warnList.length ? `<span class="seg-warn" style="width:${pct(warnList.length)}%"></span>` : ''}
        ${critList.length ? `<span class="seg-crit" style="width:${pct(critList.length)}%"></span>` : ''}
        ${offlineCount ? `<span class="seg-off" style="width:${pct(offlineCount)}%"></span>` : ''}
      </div>
    </div>
    <div class="kpi">
      <div class="kpi-head"><span>平均负载</span><span class="kpi-head-sub kpi-head-sub--hide-sm mono">1m / 5m / 15m</span></div>
      <div class="kpi-main">
        <div class="kpi-val mono">${avgL1 !== null ? avgL1.toFixed(2) : '--'}</div>
        ${buildMiniSpark(clusterCpuHist, 'var(--cpu)', false)}
      </div>
      <div class="kpi-foot mono">
        <span>5 分钟 ${avgL5 !== null ? avgL5.toFixed(2) : '--'}</span>
        <span>15 分钟 ${avgL15 !== null ? avgL15.toFixed(2) : '--'}</span>
      </div>
    </div>
    <div class="kpi">
      <div class="kpi-head"><span>计算压力</span><span class="kpi-head-sub kpi-head-sub--hide-sm mono">均值</span></div>
      <div class="kpi-main">
        <div class="kpi-val mono">${avgCpu !== null ? `${avgCpu.toFixed(1)}<span class="kpi-val-sub">% CPU</span>` : '--'}</div>
        ${avgMem !== null ? `<div class="kpi-mem mono">${avgMem.toFixed(1)}% 内存</div>` : ''}
      </div>
      <div class="kpi-foot mono">
        <span>${peakHost ? `峰值 ${esc(peakHost.alias)} ${Math.max(peakHost.cpu ?? 0, peakHost.mem ?? 0).toFixed(1)}%` : '暂无在线主机'}</span>
      </div>
    </div>
    ${kpi4Html}`

  const summaryParts = [`主机总览 — 共 ${total} 台`, `${onlineList.length} 台在线`]
  if (offlineCount > 0) summaryParts.push(`${offlineCount} 台离线`)
  if (critList.length > 0) summaryParts.push(`${critList.length} 台高负载`)
  elSummary.textContent = summaryParts.join(' · ')
  elLegend.style.display = hasAnyScope ? '' : 'none'

  if (total === 0) {
    elMatrix.className = 'matrix matrix--empty'
    elMatrix.innerHTML = '<div class="empty-card">暂无已配置的主机</div>'
  } else {
    elMatrix.className = total <= 2 ? 'matrix matrix--compact' : 'matrix'
    elMatrix.innerHTML = servers.map((s) => renderHostCard(s)).join('')
  }
}

function renderColdError(): void {
  const nextSec = Math.round(getNextPollMs() / 1000)
  elSyncDot.className = 'pulse-dot pulse-dot--err'
  elSyncText.textContent = '数据获取失败'
  elCadenceTag.textContent = `${nextSec} 秒后重试`
  elOverview.innerHTML = ''
  elMatrix.innerHTML = ''
  elSummary.textContent = '主机总览 — 数据暂不可用'
  elAlert.innerHTML = `<div class="alert-strip alert-strip--crit" role="alert">
    <div class="alert-left">
      <span class="alert-badge">数据获取失败</span>
      <span>无法连接到状态数据源，请稍后重试。</span>
    </div>
    <button type="button" class="retry-btn" id="retryBtn">重试</button>
  </div>`
  const rb = document.getElementById('retryBtn')
  if (rb) rb.addEventListener('click', handleManualRetry)
}

function getNextPollMs(): number {
  const backoff = [basePollMs, Math.max(10000, basePollMs * 2), 30000]
  const idx = Math.min(consecutiveFailures, backoff.length - 1)
  return backoff[idx]
}

let fatalStopped = false

function stopPolling(): void {
  if (timerId !== null) {
    clearTimeout(timerId)
    timerId = null
  }
}

function scheduleNextPoll(): void {
  stopPolling()
  if (fatalStopped || document.hidden) return
  timerId = setTimeout(() => {
    void pollOnce()
  }, getNextPollMs())
}

async function pollOnce(): Promise<void> {
  if (fatalStopped || inflight) return
  inflight = true
  try {
    const res = await fetch('status.json', {
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    })
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`)
    }
    const raw = (await res.json()) as RawStatusPayload
    const payload = normalizePayload(raw)
    basePollMs = payload.poll_interval_sec * 1000
    consecutiveFailures = 0
    recordHistory(payload)
    lastPayload = payload
    renderData(payload, false)
  } catch {
    consecutiveFailures = Math.min(consecutiveFailures + 1, 2)
    if (lastPayload) {
      renderData(lastPayload, true)
    } else {
      renderColdError()
    }
  } finally {
    inflight = false
    scheduleNextPoll()
  }
}

function handleManualRetry(): void {
  consecutiveFailures = 0
  if (timerId !== null) {
    clearTimeout(timerId)
    timerId = null
  }
  if (!lastPayload) renderLoading()
  void pollOnce()
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden || fatalStopped) {
    stopPolling()
  } else {
    void pollOnce()
  }
})

async function copyWithFallback(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // fallback to execCommand
    }
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.top = '-9999px'
    document.body.appendChild(ta)
    ta.focus()
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

function isIgnorableWindowError(ev: ErrorEvent): boolean {
  const msg = String(ev.message ?? '')
  if (/ResizeObserver loop/i.test(msg)) return true
  if (ev.filename && !ev.filename.startsWith(window.location.origin)) return true
  return false
}

function renderNonFatalBanner(err: unknown): void {
  if (fatalStopped) return
  consecutiveFailures = Math.min(consecutiveFailures + 1, 2)
  const errId = Math.random().toString(16).slice(2, 14).padEnd(12, '0')
  const msg = err instanceof Error ? err.message : String(err ?? '未知异常')
  const stack = err instanceof Error ? err.stack ?? '' : ''
  const detailText = `错误编号: ${errId}\n页面: ${window.location.href}\n信息: ${msg}${stack ? `\n${stack}` : ''}`
  const existing = document.getElementById('zpStatusErrorBanner')
  const banner = existing ?? document.createElement('div')
  banner.id = 'zpStatusErrorBanner'
  banner.style.cssText =
    'position:sticky;top:0;z-index:50;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 16px;font-size:12.5px;border-bottom:1px solid rgba(220,38,38,.3);background:rgba(220,38,38,.1);color:inherit;'
  banner.innerHTML = `
    <span style="min-width:0;word-break:break-all;">页面运行遇到异常（编号 ${esc(errId)}）：${esc(msg)}</span>
    <span style="display:inline-flex;gap:6px;flex-shrink:0;">
      <button id="zpBannerCopy" type="button" style="padding:4px 10px;border-radius:6px;border:1px solid rgba(128,128,128,.35);background:transparent;color:inherit;cursor:pointer;font-size:12px;">复制</button>
      <button id="zpBannerReload" type="button" style="padding:4px 10px;border-radius:6px;border:none;background:#2563eb;color:#fff;cursor:pointer;font-size:12px;">刷新</button>
      <button id="zpBannerClose" type="button" style="padding:4px 8px;border-radius:6px;border:none;background:transparent;color:inherit;cursor:pointer;font-size:12px;">忽略</button>
    </span>`
  if (!existing && document.body) {
    document.body.prepend(banner)
  }
  document.getElementById('zpBannerReload')?.addEventListener('click', () => window.location.reload())
  document.getElementById('zpBannerClose')?.addEventListener('click', () => banner.remove())
  document.getElementById('zpBannerCopy')?.addEventListener('click', (ev) => {
    const btn = ev.currentTarget as HTMLButtonElement | null
    void copyWithFallback(detailText).then((ok) => {
      if (btn) btn.textContent = ok ? '已复制' : '请手动复制'
    })
  })
}

function renderFatalBoundary(err: unknown): void {
  fatalStopped = true
  stopPolling()
  const errId = Math.random().toString(16).slice(2, 14).padEnd(12, '0')
  const msg = err instanceof Error ? err.message : String(err ?? '未知错误')
  const stack = err instanceof Error ? err.stack ?? '' : ''
  const copyText = `错误编号: ${errId}\n页面: ${window.location.href}\n信息: ${msg}${stack ? `\n${stack}` : ''}`
  const host = document.body
  if (!host) return
  host.innerHTML = `
    <div style="min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;font-family:system-ui,sans-serif;">
      <div style="max-width:420px;width:100%;border:1px solid rgba(128,128,128,.25);border-radius:12px;padding:24px;">
        <h2 style="margin:0 0 8px;font-size:17px;">页面出错了</h2>
        <p style="margin:0 0 12px;font-size:13px;opacity:.75;">状态页渲染出现异常，请刷新重试。</p>
        <div style="font-family:monospace;font-size:12px;padding:10px;border-radius:8px;background:rgba(128,128,128,.1);margin-bottom:14px;word-break:break-all;user-select:all;">
          错误编号：${esc(errId)}<br/>${esc(msg)}
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button id="zpStatusReload" style="padding:8px 14px;border-radius:8px;border:none;background:#2563eb;color:#fff;cursor:pointer;">刷新</button>
          <button id="zpStatusCopy" style="padding:8px 14px;border-radius:8px;border:1px solid rgba(128,128,128,.35);background:transparent;color:inherit;cursor:pointer;">复制错误信息</button>
        </div>
      </div>
    </div>`
  document.getElementById('zpStatusReload')?.addEventListener('click', () => window.location.reload())
  document.getElementById('zpStatusCopy')?.addEventListener('click', (ev) => {
    const btn = ev.currentTarget as HTMLButtonElement | null
    void copyWithFallback(copyText).then((ok) => {
      if (btn) btn.textContent = ok ? '已复制' : '请手动选中复制'
    })
  })
}

window.addEventListener('error', (ev) => {
  if (isIgnorableWindowError(ev)) return
  renderNonFatalBanner(ev.error ?? ev.message)
})
window.addEventListener('unhandledrejection', (ev) => {
  renderNonFatalBanner(ev.reason)
})

try {
  renderLoading()
  void pollOnce()
} catch (err) {
  renderFatalBoundary(err)
}
