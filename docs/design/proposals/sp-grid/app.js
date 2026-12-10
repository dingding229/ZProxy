/* sp-grid — Precision Card Grid + Arc Gauges Prototype
 * Pure vanilla JS, zero external dependencies.
 */
(() => {
  'use strict';

  const REGION_NAMES = {
    HK: 'Hong Kong',
    JP: 'Japan',
    SG: 'Singapore',
    US: 'United States',
    EU: 'Europe',
  };

  // Base fleet (10 servers)
  const BASE_FLEET = [
    { alias: 'HK-01',      region: 'HK', online: true,  cpu: 24.6, mem: 58.2, disk: 41.3, load: [0.42, 0.38, 0.31], uptime: 1842310, net_in: 1420000, net_out: 980000,  traffic_in: 142839102400, traffic_out: 98120345600 },
    { alias: 'HK-02',      region: 'HK', online: true,  cpu: 93.8, mem: 84.5, disk: 62.0, load: [4.86, 4.12, 3.65], uptime: 912040,  net_in: 8420000, net_out: 7910000, traffic_in: 612490123400, traffic_out: 584102345600 },
    { alias: 'JP-Tokyo-1', region: 'JP', online: true,  cpu: 31.2, mem: 49.0, disk: 35.8, load: [0.64, 0.59, 0.52], uptime: 2678400, net_in: 2150000, net_out: 1890000, traffic_in: 284910234500, traffic_out: 241092384100 },
    { alias: 'JP-Tokyo-2', region: 'JP', online: true,  cpu: 74.1, mem: 71.8, disk: 54.4, load: [2.14, 1.96, 1.72], uptime: 1296000, net_in: 4120000, net_out: 3750000, traffic_in: 391204918200, traffic_out: 355102938400 },
    { alias: 'JP-Osaka',   region: 'JP', online: false, cpu: 0,    mem: 0,    disk: 0,    load: [0, 0, 0],          uptime: 0,       net_in: 0,       net_out: 0,       traffic_in: 84120394810,  traffic_out: 72910238410 },
    { alias: 'SG-Edge-1',  region: 'SG', online: true,  cpu: 18.4, mem: 44.6, disk: 29.5, load: [0.28, 0.31, 0.29], uptime: 3456120, net_in: 960000,  net_out: 840000,  traffic_in: 198401293800, traffic_out: 175902384100 },
    { alias: 'SG-Core-2',  region: 'SG', online: true,  cpu: 41.5, mem: 63.1, disk: 48.9, load: [0.95, 0.88, 0.80], uptime: 1520800, net_in: 2840000, net_out: 2510000, traffic_in: 310293847100, traffic_out: 289102384900 },
    { alias: 'US-LAX',     region: 'US', online: true,  cpu: 27.9, mem: 52.3, disk: 66.2, load: [0.51, 0.47, 0.44], uptime: 4120900, net_in: 1680000, net_out: 1410000, traffic_in: 445102938400, traffic_out: 402918273600 },
    { alias: 'US-SJC',     region: 'US', online: true,  cpu: 68.4, mem: 92.6, disk: 73.1, load: [3.42, 3.18, 2.94], uptime: 604800,  net_in: 5910000, net_out: 5120000, traffic_in: 521093847200, traffic_out: 478102938400 },
    { alias: 'DE-FRA-1',   region: 'EU', online: true,  cpu: 14.8, mem: 36.4, disk: 22.7, load: [0.19, 0.22, 0.20], uptime: 5184200, net_in: 620000,  net_out: 540000,  traffic_in: 129384710200, traffic_out: 114928374100 },
  ];

  // Runtime mutable state
  const state = {
    scenario: 'mixed', // 'mixed' | 'normal' | 'compact' | 'loading' | 'error'
    fields: {
      region: false,
      net: false,
      traffic: false,
    },
    theme: 'system', // 'system' | 'light' | 'dark'
    fleet: BASE_FLEET.map((s) => ({ ...s, load: [...s.load] })),
    lastSnapshot: null,
  };

  const clamp = (v, min, max) => Math.max(min, Math.min(max, v));
  const drift = (v, step, min, max) => Number(clamp(v + (Math.random() - 0.5) * step * 2, min, max).toFixed(1));

  function stepFleet() {
    for (const s of state.fleet) {
      if (!s.online) continue;
      const isHigh = state.scenario === 'mixed' && (s.alias === 'HK-02' || s.alias === 'US-SJC');
      if (isHigh && s.alias === 'HK-02') {
        s.cpu = drift(s.cpu, 2.2, 90.5, 98.4);
        s.mem = drift(s.mem, 1.4, 80.0, 89.0);
      } else if (isHigh && s.alias === 'US-SJC') {
        s.cpu = drift(s.cpu, 3.0, 60.0, 82.0);
        s.mem = drift(s.mem, 1.2, 90.8, 96.5);
      } else {
        s.cpu = drift(s.cpu, 3.2, 6.0, 78.0);
        s.mem = drift(s.mem, 1.1, 24.0, 76.0);
      }
      s.disk = drift(s.disk, 0.05, 18.0, 88.0);
      const l1 = clamp(s.load[0] + (Math.random() - 0.5) * 0.16, 0.08, 6.5);
      const l5 = clamp(s.load[1] * 0.85 + l1 * 0.15, 0.08, 6.5);
      const l15 = clamp(s.load[2] * 0.92 + l5 * 0.08, 0.08, 6.5);
      s.load = [Number(l1.toFixed(2)), Number(l5.toFixed(2)), Number(l15.toFixed(2))];
      s.uptime += 3;
      s.net_in = Math.round(clamp(s.net_in * (0.88 + Math.random() * 0.24), 120000, 18000000));
      s.net_out = Math.round(clamp(s.net_out * (0.88 + Math.random() * 0.24), 100000, 16000000));
      s.traffic_in += s.net_in * 3;
      s.traffic_out += s.net_out * 3;
    }
  }

  // Matches /status.json contract from STATUSPAGE-brief.md
  function mockStatus() {
    let list = state.fleet.map((s) => ({ ...s, load: [...s.load] }));

    if (state.scenario === 'normal') {
      list = list.map((s) => {
        if (!s.online) {
          return { ...s, online: true, cpu: 22.4, mem: 46.8, disk: 33.2, load: [0.35, 0.32, 0.30], uptime: 1123400, net_in: 910000, net_out: 740000 };
        }
        if (s.cpu > 85) return { ...s, cpu: 48.2, mem: 61.5, load: [1.12, 1.04, 0.96] };
        if (s.mem > 85) return { ...s, cpu: 39.6, mem: 64.1, load: [0.88, 0.82, 0.79] };
        return s;
      });
    } else if (state.scenario === 'compact') {
      list = list.slice(0, 2).map((s, idx) =>
        idx === 1 ? { ...s, alias: 'JP-Tokyo-1', region: 'JP', cpu: 36.4, mem: 54.2, disk: 38.1, load: [0.68, 0.62, 0.55] } : s
      );
    }

    const servers = list.map((s) => {
      const item = {
        alias: s.alias,
        online: s.online,
        cpu: s.cpu,
        mem: s.mem,
        disk: s.disk,
        load: s.load,
        uptime: s.uptime,
      };
      if (state.fields.region) item.region = s.region;
      if (state.fields.net) {
        item.net_in = s.net_in;
        item.net_out = s.net_out;
      }
      if (state.fields.traffic) {
        item.traffic_in = s.traffic_in;
        item.traffic_out = s.traffic_out;
      }
      return item;
    });

    return {
      title: 'Server Status',
      subtitle: 'Live infrastructure telemetry',
      updated_at: Math.floor(Date.now() / 1000),
      servers,
    };
  }

  // ---------- Formatters ----------
  function formatUptime(sec) {
    if (!sec || sec <= 0) return '—';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function formatRate(bps) {
    if (!bps || bps <= 0) return '0 B/s';
    const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
    let i = 0;
    let v = bps;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
  }

  function formatBytes(b) {
    if (!b || b <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let v = b;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
  }

  function formatTime(ts) {
    const d = new Date(ts * 1000);
    return d.toTimeString().slice(0, 8);
  }

  function severity(pct) {
    if (pct >= 90) return 'crit';
    if (pct >= 70) return 'warn';
    return 'ok';
  }

  // 240° open horseshoe arc geometry (center 42,42, radius 30)
  // Arc spans from 150° to 390° (240° sweep). Circumference = 2π*30 ≈ 188.496; 240/360 = 125.664
  const ARC_LEN = 125.664;
  const ARC_PATH = 'M 16.02 57 A 30 30 0 1 1 67.98 57';

  function renderGauge(label, pct, online) {
    const clamped = online ? clamp(pct, 0, 100) : 0;
    const offset = ARC_LEN * (1 - clamped / 100);
    const tone = online ? severity(clamped) : 'off';
    const valStr = online ? Math.round(clamped) : '—';
    return `
      <div class="gauge">
        <svg class="gauge-svg" viewBox="0 0 84 68" aria-label="${label} ${online ? clamped + '%' : 'offline'}">
          <path class="gauge-track" d="${ARC_PATH}" />
          <path class="gauge-fill ${tone}" d="${ARC_PATH}"
            stroke-dasharray="${ARC_LEN}"
            stroke-dashoffset="${offset.toFixed(2)}" />
          <text class="gauge-val" x="42" y="47">${valStr}${online ? '<tspan class="gauge-unit">%</tspan>' : ''}</text>
        </svg>
        <span class="gauge-label">${label}</span>
      </div>
    `;
  }

  function renderCard(s, stale) {
    const high = s.online && (s.cpu >= 90 || s.mem >= 90 || s.disk >= 90);
    const cls = ['card'];
    if (!s.online) cls.push('is-offline');
    else if (high) cls.push('is-high');
    if (stale) cls.push('is-stale');

    const chipClass = !s.online ? 'off' : high ? 'crit' : 'ok';
    const chipLabel = !s.online ? 'Offline' : high ? 'High Load' : 'Online';
    const dotClass = !s.online ? 'off' : high ? 'crit' : 'pulse';

    const loadText = s.online
      ? s.load.map((n) => n.toFixed(2)).join(' / ')
      : '— / — / —';

    const hasNet = typeof s.net_in === 'number' && typeof s.net_out === 'number';
    const hasTraffic = typeof s.traffic_in === 'number' && typeof s.traffic_out === 'number';

    let extraHTML = '';
    if (hasNet || hasTraffic) {
      extraHTML = '<div class="card-extra">';
      if (hasNet) {
        extraHTML += `
          <div class="meta-item">
            <span class="meta-k">Network</span>
            <span class="io-pair">
              <span class="io-up">${s.online ? formatRate(s.net_out) : '—'}</span>
              <span class="io-dn">${s.online ? formatRate(s.net_in) : '—'}</span>
            </span>
          </div>`;
      }
      if (hasTraffic) {
        extraHTML += `
          <div class="meta-item ${hasNet ? 'align-right' : ''}">
            <span class="meta-k">Traffic</span>
            <span class="io-pair" style="${hasNet ? 'justify-content:flex-end' : ''}">
              <span class="io-up">${formatBytes(s.traffic_out)}</span>
              <span class="io-dn">${formatBytes(s.traffic_in)}</span>
            </span>
          </div>`;
      }
      extraHTML += '</div>';
    }

    return `
      <article class="${cls.join(' ')}">
        <div class="card-head">
          <div class="card-id">
            <span class="dot ${dotClass}"></span>
            <span class="card-alias" title="${s.alias}">${s.alias}</span>
            ${s.region ? `<span class="region-badge">${s.region}</span>` : ''}
          </div>
          <span class="status-chip ${chipClass}">${chipLabel}</span>
        </div>
        <div class="gauges">
          ${renderGauge('CPU', s.cpu, s.online)}
          ${renderGauge('MEM', s.mem, s.online)}
          ${renderGauge('DISK', s.disk, s.online)}
        </div>
        <div class="card-meta">
          <div class="meta-item">
            <span class="meta-k">Uptime</span>
            <span class="meta-v">${formatUptime(s.uptime)}</span>
          </div>
          <div class="meta-item align-right">
            <span class="meta-k">Load (1 / 5 / 15m)</span>
            <span class="meta-v">${loadText}</span>
          </div>
        </div>
        ${extraHTML}
      </article>
    `;
  }

  function renderSkeleton() {
    const cards = Array.from({ length: 6 }, () => `
      <div class="card">
        <div class="card-head">
          <div class="skel skel-line" style="width:42%"></div>
          <div class="skel skel-line" style="width:54px;border-radius:999px"></div>
        </div>
        <div class="gauges">
          <div class="skel skel-circle"></div>
          <div class="skel skel-circle"></div>
          <div class="skel skel-circle"></div>
        </div>
        <div class="card-meta">
          <div class="skel skel-line" style="width:65%"></div>
          <div class="skel skel-line" style="width:80%;margin-left:auto"></div>
        </div>
      </div>
    `).join('');
    return `<div class="card-grid">${cards}</div>`;
  }

  function gridClassFor(count) {
    if (count === 1) return 'card-grid compact-1';
    if (count === 2) return 'card-grid compact-2';
    return 'card-grid';
  }

  function render() {
    const groupsEl = document.getElementById('groups');
    const summaryEl = document.getElementById('summary-pill');
    const updatedEl = document.getElementById('updated-pill');
    const alertEl = document.getElementById('alert-banner');

    if (state.scenario === 'loading') {
      alertEl.hidden = true;
      summaryEl.innerHTML = '<span class="dot off"></span><span>Loading telemetry…</span>';
      updatedEl.textContent = 'Syncing…';
      groupsEl.innerHTML = renderSkeleton();
      return;
    }

    const isError = state.scenario === 'error';
    const data = isError && state.lastSnapshot ? state.lastSnapshot : mockStatus();
    if (!isError) state.lastSnapshot = data;

    alertEl.hidden = !isError;

    const total = data.servers.length;
    const online = data.servers.filter((s) => s.online).length;
    const highCount = data.servers.filter((s) => s.online && (s.cpu >= 90 || s.mem >= 90 || s.disk >= 90)).length;

    let dotCls = 'pulse';
    if (isError || online < total) dotCls = 'warn';
    if (online === 0) dotCls = 'off';

    summaryEl.innerHTML = `
      <span class="dot ${dotCls}"></span>
      <span><strong class="mono">${online}/${total}</strong> Online${highCount > 0 ? ` · <strong class="mono">${highCount}</strong> High` : ''}</span>
    `;
    updatedEl.textContent = isError
      ? `Last sync ${formatTime(data.updated_at)}`
      : `Updated ${formatTime(data.updated_at)}`;

    // Group by region when region field is present; otherwise flat alphabetical grid
    const hasRegion = data.servers.some((s) => Boolean(s.region));
    if (!hasRegion) {
      const sorted = [...data.servers].sort((a, b) => a.alias.localeCompare(b.alias));
      groupsEl.innerHTML = `
        <section>
          <div class="${gridClassFor(sorted.length)}">
            ${sorted.map((s) => renderCard(s, isError)).join('')}
          </div>
        </section>
      `;
      return;
    }

    const map = new Map();
    for (const s of data.servers) {
      const key = s.region || 'OTHER';
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(s);
    }

    let html = '';
    for (const [code, list] of map.entries()) {
      list.sort((a, b) => a.alias.localeCompare(b.alias));
      const regionOnline = list.filter((x) => x.online).length;
      const title = REGION_NAMES[code] || code;
      html += `
        <section>
          <div class="group-header">
            <span class="group-tag">${code}</span>
            <span class="group-title">${title}</span>
            <span class="group-count mono">${regionOnline}/${list.length}</span>
            <span class="group-line"></span>
          </div>
          <div class="card-grid">
            ${list.map((s) => renderCard(s, isError)).join('')}
          </div>
        </section>
      `;
    }
    groupsEl.innerHTML = html;
  }

  // ---------- Preview Switcher Wiring ----------
  function applyTheme(theme) {
    state.theme = theme;
    if (theme === 'system') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', theme);
    }
  }

  function initPreviewControls() {
    const toggle = document.getElementById('preview-toggle');
    const panel = document.getElementById('preview-panel');
    if (!toggle || !panel) return;

    toggle.addEventListener('click', () => {
      const open = panel.hidden;
      panel.hidden = !open;
      toggle.setAttribute('aria-expanded', String(open));
    });

    document.addEventListener('click', (e) => {
      if (!panel.hidden && !e.target.closest('.preview-dock')) {
        panel.hidden = true;
        toggle.setAttribute('aria-expanded', 'false');
      }
    });

    panel.querySelectorAll('[data-scenario]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.scenario = btn.dataset.scenario;
        panel.querySelectorAll('[data-scenario]').forEach((b) => b.classList.toggle('active', b === btn));
        render();
      });
    });

    panel.querySelectorAll('[data-theme-btn]').forEach((btn) => {
      btn.addEventListener('click', () => {
        applyTheme(btn.dataset.themeBtn);
        panel.querySelectorAll('[data-theme-btn]').forEach((b) => b.classList.toggle('active', b === btn));
      });
    });

    panel.querySelectorAll('[data-field]').forEach((chk) => {
      chk.addEventListener('change', () => {
        state.fields[chk.dataset.field] = chk.checked;
        render();
      });
    });

    const retryBtn = document.getElementById('retry-btn');
    if (retryBtn) {
      retryBtn.addEventListener('click', () => {
        state.scenario = 'mixed';
        panel.querySelectorAll('[data-scenario]').forEach((b) =>
          b.classList.toggle('active', b.dataset.scenario === 'mixed')
        );
        render();
      });
    }
  }

  // Support URL query params (?scenario=compact&region=1&net=1&traffic=1&theme=dark) for easy direct inspection
  function applyQueryParams() {
    const q = new URLSearchParams(window.location.search);
    if (q.has('scenario')) {
      const sc = q.get('scenario');
      if (['mixed', 'normal', 'compact', 'loading', 'error'].includes(sc)) state.scenario = sc;
    }
    if (q.get('region') === '1') state.fields.region = true;
    if (q.get('net') === '1') state.fields.net = true;
    if (q.get('traffic') === '1') state.fields.traffic = true;
    if (q.has('theme') && ['system', 'light', 'dark'].includes(q.get('theme'))) {
      applyTheme(q.get('theme'));
    }

    const panel = document.getElementById('preview-panel');
    if (!panel) return;
    panel.querySelectorAll('[data-scenario]').forEach((b) =>
      b.classList.toggle('active', b.dataset.scenario === state.scenario)
    );
    panel.querySelectorAll('[data-theme-btn]').forEach((b) =>
      b.classList.toggle('active', b.dataset.themeBtn === state.theme)
    );
    panel.querySelectorAll('[data-field]').forEach((chk) => {
      chk.checked = Boolean(state.fields[chk.dataset.field]);
    });
  }

  initPreviewControls();
  applyQueryParams();
  render();

  setInterval(() => {
    if (state.scenario === 'loading' || state.scenario === 'error') return;
    stepFleet();
    render();
  }, 3000);
})();
