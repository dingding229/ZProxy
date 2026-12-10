(() => {
  'use strict';

  const MAX_SAMPLES = 24;
  const POLL_MS = 3000;

  const BASE_SERVERS = [
    { alias: 'HK-01',      region: 'HK', cpu: 24.2, mem: 54.8, disk: 38.4, load: [0.44, 0.39, 0.34], uptime: 2841200, net_in: 18400000, net_out: 14200000, traffic_in: 4120890123456, traffic_out: 3891234567890 },
    { alias: 'HK-02',      region: 'HK', cpu: 62.5, mem: 68.1, disk: 51.2, load: [1.62, 1.48, 1.31], uptime: 1924500, net_in: 34200000, net_out: 29800000, traffic_in: 6214567890123, traffic_out: 5987654321098 },
    { alias: 'JP-Tokyo-1', region: 'JP', cpu: 31.8, mem: 47.6, disk: 29.5, load: [0.68, 0.61, 0.55], uptime: 5412800, net_in: 22100000, net_out: 19400000, traffic_in: 8421098765432, traffic_out: 7912345678901 },
    { alias: 'JP-Tokyo-2', region: 'JP', cpu: 41.0, mem: 63.4, disk: 44.0, load: [0.95, 0.88, 0.79], uptime: 1128400, net_in: 15800000, net_out: 12100000, traffic_in: 2345678901234, traffic_out: 2109876543210 },
    { alias: 'SG-Edge',    region: 'SG', cpu: 19.4, mem: 42.3, disk: 33.7, load: [0.31, 0.28, 0.25], uptime: 6821400, net_in: 11200000, net_out: 9800000,  traffic_in: 5123456789012, traffic_out: 4876543210987 },
    { alias: 'US-LAX',     region: 'US', cpu: 48.6, mem: 59.2, disk: 62.8, load: [1.24, 1.18, 1.05], uptime: 3290100, net_in: 27600000, net_out: 25100000, traffic_in: 9123456789012, traffic_out: 8876543210987 },
    { alias: 'US-SJC',     region: 'US', cpu: 27.3, mem: 51.0, disk: 47.9, load: [0.54, 0.49, 0.45], uptime: 4189200, net_in: 14500000, net_out: 13200000, traffic_in: 3789012345678, traffic_out: 3456789012345 },
    { alias: 'DE-FRA',     region: 'DE', cpu: 35.1, mem: 56.7, disk: 41.6, load: [0.78, 0.72, 0.66], uptime: 7412900, net_in: 19300000, net_out: 16700000, traffic_in: 7234567890123, traffic_out: 6890123456789 },
    { alias: 'UK-LON',     region: 'UK', cpu: 21.7, mem: 44.5, disk: 36.2, load: [0.38, 0.35, 0.31], uptime: 2458100, net_in: 9600000,  net_out: 8100000,  traffic_in: 1987654321098, traffic_out: 1765432109876 },
    { alias: 'NL-AMS',     region: 'NL', cpu: 29.8, mem: 49.1, disk: 53.4, load: [0.59, 0.52, 0.48], uptime: 3912000, net_in: 13100000, net_out: 11400000, traffic_in: 4567890123456, traffic_out: 4123456789012 }
  ];

  const state = {
    scenario: 'normal',
    opts: { region: false, net: false, traffic: false },
    theme: 'system',
    sim: [],
    history: new Map(), // alias -> { cpu: [], mem: [] }
    clusterCpuHist: [],
    clusterBwHist: [],
    lastPayload: null,
    timer: null
  };

  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }
  function rnd(span) { return (Math.random() - 0.5) * 2 * span; }

  function initSim(scenario) {
    const list = scenario === 'minimal' ? BASE_SERVERS.slice(0, 2) : BASE_SERVERS;
    state.sim = list.map((s) => ({
      ...s,
      load: [...s.load],
      online: true
    }));

    if (scenario === 'degraded') {
      for (const s of state.sim) {
        if (s.alias === 'US-SJC' || s.alias === 'NL-AMS') {
          s.online = false;
          s.cpu = 0; s.mem = 0; s.load = [0, 0, 0]; s.uptime = 0; s.net_in = 0; s.net_out = 0;
        } else if (s.alias === 'US-LAX') {
          s.cpu = 94.4; s.mem = 87.2; s.load = [6.42, 5.88, 4.91];
        } else if (s.alias === 'JP-Tokyo-2') {
          s.cpu = 82.6; s.mem = 93.1; s.load = [4.18, 3.74, 3.12];
        } else if (s.alias === 'HK-02') {
          s.cpu = 77.8; s.mem = 79.4; s.load = [2.65, 2.31, 1.98];
        }
      }
    }

    state.history.clear();
    state.clusterCpuHist = [];
    state.clusterBwHist = [];

    // Seed 14 recent samples so the oscilloscope traces are immediately legible on load
    for (let i = 0; i < 14; i++) {
      const payload = mockStatus();
      recordHistory(payload);
      state.lastPayload = payload;
    }
  }

  function stepSim() {
    for (const s of state.sim) {
      if (!s.online) continue;
      const hiCpu = state.scenario === 'degraded' && s.alias === 'US-LAX';
      const hiMem = state.scenario === 'degraded' && s.alias === 'JP-Tokyo-2';
      s.cpu = Number(clamp(s.cpu + rnd(hiCpu ? 2.4 : 4.8), hiCpu ? 90.5 : 4, 99.4).toFixed(1));
      s.mem = Number(clamp(s.mem + rnd(hiMem ? 1.2 : 1.8), hiMem ? 90.5 : 15, 98.5).toFixed(1));
      s.disk = Number(clamp(s.disk + rnd(0.05), 10, 96).toFixed(1));
      const l1 = clamp(s.load[0] + rnd(hiCpu ? 0.25 : 0.14), 0.05, 12);
      const l5 = clamp(s.load[1] * 0.92 + l1 * 0.08, 0.05, 12);
      const l15 = clamp(s.load[2] * 0.96 + l5 * 0.04, 0.05, 12);
      s.load = [Number(l1.toFixed(2)), Number(l5.toFixed(2)), Number(l15.toFixed(2))];
      s.uptime += 3;
      s.net_in = Math.max(120000, Math.round(s.net_in * (1 + rnd(0.18))));
      s.net_out = Math.max(100000, Math.round(s.net_out * (1 + rnd(0.18))));
      s.traffic_in += s.net_in * 3;
      s.traffic_out += s.net_out * 3;
    }
  }

  // Matches /status.json contract; omits optional fields when disabled
  function mockStatus() {
    stepSim();
    return {
      title: 'Server Status',
      updated_at: Math.floor(Date.now() / 1000),
      servers: state.sim.map((s) => {
        const item = {
          alias: s.alias,
          online: s.online,
          cpu: s.cpu,
          mem: s.mem,
          disk: s.disk,
          load: [...s.load],
          uptime: s.uptime
        };
        if (state.opts.region) item.region = s.region;
        if (state.opts.net) {
          item.net_in = s.net_in;
          item.net_out = s.net_out;
        }
        if (state.opts.traffic) {
          item.traffic_in = s.traffic_in;
          item.traffic_out = s.traffic_out;
        }
        return item;
      })
    };
  }

  function recordHistory(payload) {
    let cpuSum = 0, onCount = 0, bwSum = 0;
    for (const s of payload.servers) {
      let h = state.history.get(s.alias);
      if (!h) {
        h = { cpu: [], mem: [] };
        state.history.set(s.alias, h);
      }
      if (s.online) {
        h.cpu.push(s.cpu);
        h.mem.push(s.mem);
        cpuSum += s.cpu;
        onCount++;
        bwSum += (s.net_in || 0) + (s.net_out || 0);
      } else {
        h.cpu.push(0);
        h.mem.push(0);
      }
      if (h.cpu.length > MAX_SAMPLES) h.cpu.shift();
      if (h.mem.length > MAX_SAMPLES) h.mem.shift();
    }
    state.clusterCpuHist.push(onCount ? cpuSum / onCount : 0);
    state.clusterBwHist.push(bwSum);
    if (state.clusterCpuHist.length > MAX_SAMPLES) state.clusterCpuHist.shift();
    if (state.clusterBwHist.length > MAX_SAMPLES) state.clusterBwHist.shift();
  }

  // Formatters
  function fmtUptime(sec) {
    if (!sec || sec <= 0) return '--';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${String(h).padStart(2, '0')}h`;
    return `${h}h ${String(m).padStart(2, '0')}m`;
  }

  function fmtBytes(n) {
    if (!n || n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let i = 0, v = n;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
  }

  function fmtRate(bps) {
    return `${fmtBytes(bps)}/s`;
  }

  function fmtClock(ts) {
    const d = new Date(ts * 1000);
    return [d.getHours(), d.getMinutes(), d.getSeconds()].map((x) => String(x).padStart(2, '0')).join(':');
  }

  function esc(str) {
    return String(str).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function levelClass(v, base) {
    if (v >= 90) return 'crit';
    if (v >= 75) return 'warn';
    return base;
  }

  function buildDualSparkline(cpuArr, memArr, maxVal, isCrit, isWarn) {
    const w = 240, h = 54, padY = 6;
    const n = Math.max(cpuArr.length, 2);
    const stepX = w / (MAX_SAMPLES - 1);
    const offset = MAX_SAMPLES - cpuArr.length;

    const toPts = (arr) => arr.map((v, idx) => {
      const x = ((offset + idx) * stepX).toFixed(1);
      const y = (h - padY - (clamp(v, 0, maxVal) / maxVal) * (h - padY * 2)).toFixed(1);
      return `${x},${y}`;
    });

    const cpuPts = toPts(cpuArr);
    const memPts = toPts(memArr);
    const lastCpu = cpuPts[cpuPts.length - 1].split(',');
    const firstX = cpuPts[0].split(',')[0];
    const areaPts = `${firstX},${h} ${cpuPts.join(' ')} ${lastCpu[0]},${h}`;
    const strokeVar = isCrit ? 'var(--crit)' : isWarn ? 'var(--warn)' : 'var(--cpu)';
    const fillVar = isCrit ? 'var(--crit-dim)' : isWarn ? 'var(--warn-dim)' : 'var(--cpu-fill)';

    const y50 = (h - padY - 0.5 * (h - padY * 2)).toFixed(1);
    const y90 = (h - padY - 0.9 * (h - padY * 2)).toFixed(1);

    return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <line x1="0" y1="${y90}" x2="${w}" y2="${y90}" stroke="var(--guide)" stroke-dasharray="2 3" stroke-width="1"/>
      <line x1="0" y1="${y50}" x2="${w}" y2="${y50}" stroke="var(--guide)" stroke-width="1"/>
      <polygon points="${areaPts}" fill="${fillVar}"/>
      <polyline points="${memPts.join(' ')}" fill="none" stroke="var(--mem)" stroke-width="1.3" stroke-dasharray="3 2.5" opacity="0.85"/>
      <polyline points="${cpuPts.join(' ')}" fill="none" stroke="${strokeVar}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>
      <circle cx="${lastCpu[0]}" cy="${lastCpu[1]}" r="2.6" fill="${strokeVar}"/>
    </svg>`;
  }

  function buildMiniSpark(arr, colorVar, dynamicMax) {
    if (!arr.length) return '';
    const w = 96, h = 30, pad = 3;
    const peak = dynamicMax ? Math.max(...arr, 1) * 1.15 : 100;
    const stepX = w / (MAX_SAMPLES - 1);
    const offset = MAX_SAMPLES - arr.length;
    const pts = arr.map((v, idx) => {
      const x = ((offset + idx) * stepX).toFixed(1);
      const y = (h - pad - (clamp(v, 0, peak) / peak) * (h - pad * 2)).toFixed(1);
      return `${x},${y}`;
    });
    const last = pts[pts.length - 1].split(',');
    return `<svg class="kpi-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <polyline points="${pts.join(' ')}" fill="none" stroke="${colorVar}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>
      <circle cx="${last[0]}" cy="${last[1]}" r="2.3" fill="${colorVar}"/>
    </svg>`;
  }

  // Renderers
  const elAlert = document.getElementById('alertSlot');
  const elOverview = document.getElementById('overviewGrid');
  const elMatrix = document.getElementById('hostMatrix');
  const elSummary = document.getElementById('matrixSummary');
  const elSyncDot = document.getElementById('syncDot');
  const elSyncText = document.getElementById('syncText');
  const elPageTitle = document.getElementById('pageTitle');

  function renderLoading() {
    elSyncDot.className = 'pulse-dot pulse-dot--warn';
    elSyncText.textContent = 'CONNECTING…';
    elAlert.innerHTML = '';
    elOverview.innerHTML = Array.from({ length: 4 }, () => `
      <div class="kpi">
        <div class="skel" style="width:45%;height:11px;"></div>
        <div class="skel" style="width:65%;height:26px;margin:10px 0;"></div>
        <div class="skel" style="width:80%;height:10px;"></div>
      </div>`).join('');
    elSummary.textContent = 'HOSTS — LOADING…';
    elMatrix.className = 'matrix';
    elMatrix.innerHTML = Array.from({ length: 6 }, () => `
      <div class="host">
        <div class="skel" style="width:50%;height:16px;"></div>
        <div class="skel" style="width:100%;height:54px;"></div>
        <div class="skel" style="width:100%;height:8px;"></div>
        <div class="skel" style="width:100%;height:8px;"></div>
        <div class="skel" style="width:75%;height:8px;"></div>
      </div>`).join('');
  }

  function renderData(payload, isStaleError) {
    elPageTitle.textContent = payload.title || 'Server Status';
    const servers = payload.servers || [];
    const total = servers.length;
    const onlineList = servers.filter((s) => s.online);
    const offlineCount = total - onlineList.length;
    const critList = onlineList.filter((s) => s.cpu >= 90 || s.mem >= 90 || s.disk >= 90);
    const warnList = onlineList.filter((s) => !critList.includes(s) && (s.cpu >= 75 || s.mem >= 75 || s.disk >= 75));
    const healthyCount = onlineList.length - critList.length - warnList.length;

    // Sync indicator
    if (isStaleError) {
      elSyncDot.className = 'pulse-dot pulse-dot--err';
      elSyncText.textContent = `STALE · ${fmtClock(payload.updated_at)}`;
    } else if (offlineCount > 0 || critList.length > 0) {
      elSyncDot.className = 'pulse-dot pulse-dot--warn';
      elSyncText.textContent = `SYNC ${fmtClock(payload.updated_at)}`;
    } else {
      elSyncDot.className = 'pulse-dot';
      elSyncText.textContent = `SYNC ${fmtClock(payload.updated_at)}`;
    }

    // Alert strip
    if (isStaleError) {
      elAlert.innerHTML = `<div class="alert-strip alert-strip--crit" role="alert">
        <div class="alert-left">
          <span class="alert-badge mono">POLL FAILED</span>
          <span>无法获取最新状态数据，当前展示为上次缓存快照（${fmtClock(payload.updated_at)}）。</span>
        </div>
        <button type="button" class="retry-btn mono" id="retryBtn">重试</button>
      </div>`;
      const rb = document.getElementById('retryBtn');
      if (rb) rb.addEventListener('click', () => setScenario('normal'));
    } else if (offlineCount > 0 || critList.length > 0) {
      const parts = [];
      if (offlineCount > 0) parts.push(`${offlineCount} 台主机离线`);
      if (critList.length > 0) parts.push(`${critList.length} 台主机高负载 (>90%)`);
      elAlert.innerHTML = `<div class="alert-strip ${offlineCount > 0 ? 'alert-strip--crit' : 'alert-strip--warn'}" role="status">
        <div class="alert-left">
          <span class="alert-badge mono">ATTENTION</span>
          <span>${parts.join('，')}。请检查异常主机遥测状态。</span>
        </div>
        <span class="mono" style="color:var(--text-muted);">${onlineList.length}/${total} ONLINE</span>
      </div>`;
    } else {
      elAlert.innerHTML = '';
    }

    // Aggregates
    const nOn = onlineList.length || 1;
    const avgCpu = onlineList.reduce((a, s) => a + s.cpu, 0) / nOn;
    const avgMem = onlineList.reduce((a, s) => a + s.mem, 0) / nOn;
    const avgDisk = onlineList.reduce((a, s) => a + s.disk, 0) / nOn;
    const avgL1 = onlineList.reduce((a, s) => a + (s.load[0] || 0), 0) / nOn;
    const avgL5 = onlineList.reduce((a, s) => a + (s.load[1] || 0), 0) / nOn;
    const avgL15 = onlineList.reduce((a, s) => a + (s.load[2] || 0), 0) / nOn;
    const maxUptime = onlineList.reduce((m, s) => Math.max(m, s.uptime || 0), 0);
    const peakHost = onlineList.reduce((best, s) => (!best || Math.max(s.cpu, s.mem) > Math.max(best.cpu, best.mem) ? s : best), null);
    const availPct = total ? ((onlineList.length / total) * 100).toFixed(1) : '0.0';

    const pct = (c) => (total ? ((c / total) * 100).toFixed(1) : 0);

    // 4th KPI adapts to optional net field
    let kpi4Html;
    if (state.opts.net) {
      const totalIn = onlineList.reduce((a, s) => a + (s.net_in || 0), 0);
      const totalOut = onlineList.reduce((a, s) => a + (s.net_out || 0), 0);
      kpi4Html = `<div class="kpi">
        <div class="kpi-head"><span>TOTAL BANDWIDTH</span><span class="mono">LIVE</span></div>
        <div class="kpi-main">
          <div class="kpi-val mono">${fmtRate(totalIn + totalOut)}</div>
          ${buildMiniSpark(state.clusterBwHist, 'var(--ok)', true)}
        </div>
        <div class="kpi-foot mono">
          <span>↓ ${fmtRate(totalIn)}</span>
          <span>↑ ${fmtRate(totalOut)}</span>
        </div>
      </div>`;
    } else {
      kpi4Html = `<div class="kpi">
        <div class="kpi-head"><span>STORAGE &amp; UPTIME</span><span class="mono">FLEET</span></div>
        <div class="kpi-main">
          <div class="kpi-val mono">${avgDisk.toFixed(1)}<span class="kpi-val-sub">% DISK</span></div>
        </div>
        <div class="kpi-foot mono">
          <span>MAX UP ${fmtUptime(maxUptime)}</span>
          <span>${onlineList.length} ACTIVE</span>
        </div>
      </div>`;
    }

    elOverview.innerHTML = `
      <div class="kpi">
        <div class="kpi-head"><span>HOSTS ONLINE</span><span class="mono">${availPct}%</span></div>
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
        <div class="kpi-head"><span>CLUSTER AVG LOAD</span><span class="mono">1m / 5m / 15m</span></div>
        <div class="kpi-main">
          <div class="kpi-val mono">${avgL1.toFixed(2)}</div>
          ${buildMiniSpark(state.clusterCpuHist, 'var(--cpu)', false)}
        </div>
        <div class="kpi-foot mono">
          <span>5m ${avgL5.toFixed(2)}</span>
          <span>15m ${avgL15.toFixed(2)}</span>
        </div>
      </div>
      <div class="kpi">
        <div class="kpi-head"><span>COMPUTE PRESSURE</span><span class="mono">AVG</span></div>
        <div class="kpi-main">
          <div class="kpi-val mono">${avgCpu.toFixed(1)}<span class="kpi-val-sub">% CPU</span></div>
          <div class="mono" style="font-size:13px;color:var(--mem);font-weight:600;">${avgMem.toFixed(1)}% MEM</div>
        </div>
        <div class="kpi-foot mono">
          <span>${peakHost ? `PEAK ${esc(peakHost.alias)} ${Math.max(peakHost.cpu, peakHost.mem).toFixed(1)}%` : 'NO ACTIVE HOST'}</span>
        </div>
      </div>
      ${kpi4Html}`;

    elSummary.textContent = `HOSTS — ${total} TOTAL · ${onlineList.length} ONLINE${offlineCount ? ` · ${offlineCount} OFFLINE` : ''}${critList.length ? ` · ${critList.length} CRITICAL` : ''}`;

    elMatrix.className = total <= 2 ? 'matrix matrix--compact' : 'matrix';
    elMatrix.innerHTML = servers.map((s) => renderHostCard(s)).join('');
  }

  function renderHostCard(s) {
    const isOff = !s.online;
    const isCrit = !isOff && (s.cpu >= 90 || s.mem >= 90 || s.disk >= 90);
    const isWarn = !isOff && !isCrit && (s.cpu >= 75 || s.mem >= 75 || s.disk >= 75);
    const cardCls = isOff ? 'host host--offline' : isCrit ? 'host host--crit' : 'host';
    const ledCls = isOff ? 'led led--off' : isCrit ? 'led led--crit' : isWarn ? 'led led--warn' : 'led';
    const hist = state.history.get(s.alias) || { cpu: [s.cpu], mem: [s.mem] };

    const barRow = (lbl, val, base) => {
      const cls = isOff ? base : levelClass(val, base);
      const valCls = isOff ? '' : val >= 90 ? 'metric-val--crit' : val >= 75 ? 'metric-val--warn' : '';
      return `<div class="metric-row">
        <span class="metric-lbl mono">${lbl}</span>
        <div class="bar"><div class="bar-fill bar-fill--${cls}" style="width:${isOff ? 0 : clamp(val, 0, 100)}%"></div></div>
        <span class="metric-val mono ${valCls}">${isOff ? '--' : val.toFixed(1) + '%'}</span>
      </div>`;
    };

    const optParts = [];
    if (state.opts.net && s.net_in !== undefined) {
      optParts.push(`<span class="opt-pair mono"><span class="foot-key">NET</span><span>↓ ${isOff ? '--' : fmtRate(s.net_in)}</span><span>↑ ${isOff ? '--' : fmtRate(s.net_out)}</span></span>`);
    }
    if (state.opts.traffic && s.traffic_in !== undefined) {
      optParts.push(`<span class="opt-pair mono"><span class="foot-key">TOT</span><span>↓ ${fmtBytes(s.traffic_in)}</span><span>↑ ${fmtBytes(s.traffic_out)}</span></span>`);
    }

    return `<article class="${cardCls}">
      <div class="host-head">
        <div class="host-id">
          <span class="${ledCls}" aria-hidden="true"></span>
          <span class="host-alias mono">${esc(s.alias)}</span>
          ${state.opts.region && s.region ? `<span class="region-tag mono">${esc(s.region)}</span>` : ''}
        </div>
        <div class="host-meta mono">
          ${isOff ? '<span class="state-pill state-pill--off">OFFLINE</span>'
            : isCrit ? '<span class="state-pill state-pill--crit">HIGH LOAD</span>'
            : `<span>UP ${fmtUptime(s.uptime)}</span>`}
        </div>
      </div>

      <div class="host-body">
        <div class="scope">
          ${isOff
            ? `<div class="scope-offline-msg mono">NO SIGNAL</div>`
            : `<div class="scope-labels mono"><span>CPU ${s.cpu.toFixed(1)}%</span><span>MEM ${s.mem.toFixed(1)}%</span></div>
               ${buildDualSparkline(hist.cpu, hist.mem, 100, isCrit, isWarn)}`}
        </div>

        <div class="metrics" style="margin-top:10px;">
          ${barRow('CPU', s.cpu, 'cpu')}
          ${barRow('MEM', s.mem, 'mem')}
          ${barRow('DISK', s.disk, 'disk')}
        </div>
      </div>

      <div class="host-foot mono">
        <span class="load-triplet">
          <span class="foot-key">LOAD</span>
          <span>${isOff ? '-- / -- / --' : s.load.map((v) => v.toFixed(2)).join(' / ')}</span>
        </span>
        <span>${isOff ? 'LAST SEEN >5m' : `UP ${fmtUptime(s.uptime)}`}</span>
      </div>
      ${optParts.length ? `<div class="opt-row">${optParts.join('')}</div>` : ''}
    </article>`;
  }

  function tick() {
    if (state.scenario === 'loading') {
      renderLoading();
      return;
    }
    if (state.scenario === 'error') {
      if (state.lastPayload) {
        renderData(state.lastPayload, true);
      } else {
        elOverview.innerHTML = '';
        elMatrix.innerHTML = '';
        elAlert.innerHTML = `<div class="alert-strip alert-strip--crit">
          <div class="alert-left"><span class="alert-badge mono">OFFLINE</span><span>无法连接到数据源。</span></div>
          <button type="button" class="retry-btn mono" id="retryBtn">重试</button>
        </div>`;
      }
      return;
    }
    const payload = mockStatus();
    recordHistory(payload);
    state.lastPayload = payload;
    renderData(payload, false);
  }

  function startPolling() {
    if (state.timer) clearInterval(state.timer);
    state.timer = setInterval(tick, POLL_MS);
  }

  function setScenario(sc) {
    state.scenario = sc;
    document.querySelectorAll('#scenarioChips .chip').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.scenario === sc);
    });
    if (sc === 'normal' || sc === 'degraded' || sc === 'minimal') {
      initSim(sc);
      renderData(state.lastPayload, false);
    } else if (sc === 'loading') {
      renderLoading();
    } else if (sc === 'error') {
      if (!state.lastPayload) initSim('normal');
      renderData(state.lastPayload, true);
    }
  }

  function setTheme(t) {
    state.theme = t;
    const root = document.documentElement;
    if (t === 'system') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', t);
    document.querySelectorAll('#themeChips .chip').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.theme === t);
    });
  }

  // Preview Controls Wiring
  const previewBtn = document.getElementById('previewToggle');
  const previewPanel = document.getElementById('previewPanel');
  previewBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const open = previewPanel.classList.toggle('open');
    previewBtn.setAttribute('aria-expanded', String(open));
  });
  document.addEventListener('click', (e) => {
    if (previewPanel.classList.contains('open') && !previewPanel.contains(e.target) && e.target !== previewBtn) {
      previewPanel.classList.remove('open');
      previewBtn.setAttribute('aria-expanded', 'false');
    }
  });

  document.querySelectorAll('#scenarioChips .chip').forEach((btn) => {
    btn.addEventListener('click', () => setScenario(btn.dataset.scenario));
  });
  document.querySelectorAll('#themeChips .chip').forEach((btn) => {
    btn.addEventListener('click', () => setTheme(btn.dataset.theme));
  });

  const bindOpt = (id, key) => {
    const cb = document.getElementById(id);
    cb.addEventListener('change', () => {
      state.opts[key] = cb.checked;
      if (state.scenario !== 'loading' && state.scenario !== 'error') {
        const payload = mockStatus();
        state.lastPayload = payload;
        renderData(payload, false);
      } else if (state.scenario === 'error' && state.lastPayload) {
        renderData(state.lastPayload, true);
      }
    });
  };
  bindOpt('optRegion', 'region');
  bindOpt('optNet', 'net');
  bindOpt('optTraffic', 'traffic');

  // Support URL query params for direct state inspection
  const qs = new URLSearchParams(location.search);
  if (qs.get('region') === '1') { state.opts.region = true; document.getElementById('optRegion').checked = true; }
  if (qs.get('net') === '1') { state.opts.net = true; document.getElementById('optNet').checked = true; }
  if (qs.get('traffic') === '1') { state.opts.traffic = true; document.getElementById('optTraffic').checked = true; }
  if (['dark', 'light', 'system'].includes(qs.get('theme'))) setTheme(qs.get('theme'));
  const initSc = ['normal', 'degraded', 'minimal', 'loading', 'error'].includes(qs.get('scenario')) ? qs.get('scenario') : 'normal';

  setScenario(initSc);
  startPolling();
})();
