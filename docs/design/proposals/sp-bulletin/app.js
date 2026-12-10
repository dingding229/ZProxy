(() => {
  "use strict";

  const POLL_MS = 3000;

  const REGION_NAMES = {
    HK: "Hong Kong",
    JP: "Japan",
    SG: "Singapore",
    US: "United States",
    DE: "Germany",
    NL: "Netherlands",
    UK: "United Kingdom",
  };

  // Internal mutable fleet state for smooth 3s random-walk simulation
  const BASE_FLEET = [
    { alias: "HK-01", region: "HK", cpu: 23.5, mem: 61.2, disk: 40.1, load: [0.42, 0.38, 0.30], uptime: 1234567, net_in: 1240000, net_out: 860000, traffic_in: 123456789012, traffic_out: 98765432101 },
    { alias: "HK-02", region: "HK", cpu: 31.8, mem: 54.0, disk: 36.4, load: [0.65, 0.58, 0.52], uptime: 2489120, net_in: 980000, net_out: 740000, traffic_in: 210456789012, traffic_out: 184765432101 },
    { alias: "JP-Tokyo-1", region: "JP", cpu: 18.2, mem: 47.6, disk: 52.3, load: [0.31, 0.29, 0.27], uptime: 3890112, net_in: 2150000, net_out: 1620000, traffic_in: 412345678901, traffic_out: 398123456789 },
    { alias: "JP-Tokyo-2", region: "JP", cpu: 44.1, mem: 68.4, disk: 48.9, load: [0.92, 0.84, 0.79], uptime: 912440, net_in: 3420000, net_out: 2910000, traffic_in: 188234567890, traffic_out: 172345678901 },
    { alias: "SG-Edge", region: "SG", cpu: 52.6, mem: 76.2, disk: 63.5, load: [1.18, 1.05, 0.94], uptime: 1756200, net_in: 4120000, net_out: 3650000, traffic_in: 523456789012, traffic_out: 491234567890 },
    { alias: "SG-Core", region: "SG", cpu: 14.9, mem: 38.5, disk: 29.0, load: [0.22, 0.24, 0.21], uptime: 5120340, net_in: 640000, net_out: 510000, traffic_in: 142345678901, traffic_out: 118765432109 },
    { alias: "US-LAX", region: "US", cpu: 28.4, mem: 59.1, disk: 44.7, load: [0.54, 0.51, 0.48], uptime: 2901234, net_in: 1870000, net_out: 1490000, traffic_in: 334567890123, traffic_out: 298765432109 },
    { alias: "US-SJC", region: "US", cpu: 19.7, mem: 42.3, disk: 31.8, load: [0.36, 0.34, 0.31], uptime: 1984320, net_in: 1120000, net_out: 920000, traffic_in: 195678901234, traffic_out: 174567890123 },
    { alias: "US-NYC", region: "US", cpu: 36.2, mem: 64.8, disk: 57.2, load: [0.78, 0.72, 0.66], uptime: 842100, net_in: 1540000, net_out: 1210000, traffic_in: 267890123456, traffic_out: 245678901234 },
    { alias: "DE-FRA-1", region: "DE", cpu: 21.3, mem: 49.5, disk: 38.6, load: [0.41, 0.39, 0.35], uptime: 4321098, net_in: 1380000, net_out: 1090000, traffic_in: 309876543210, traffic_out: 287654321098 },
    { alias: "NL-AMS", region: "NL", cpu: 16.5, mem: 44.2, disk: 33.4, load: [0.28, 0.30, 0.29], uptime: 3112450, net_in: 890000, net_out: 720000, traffic_in: 178901234567, traffic_out: 162345678901 },
    { alias: "UK-LON", region: "UK", cpu: 25.9, mem: 52.7, disk: 41.9, load: [0.47, 0.45, 0.43], uptime: 2654321, net_in: 1050000, net_out: 840000, traffic_in: 223456789012, traffic_out: 201234567890 },
  ];

  const state = {
    scenario: "normal", // normal | issues | small | loading | error
    fields: {
      region: false,
      net: false,
      traffic: false,
    },
    theme: "auto", // auto | light | dark
    fleet: BASE_FLEET.map((s) => ({ ...s, load: [...s.load] })),
    lastUpdatedAt: Math.floor(Date.now() / 1000),
  };

  function clamp(v, min, max) {
    return Math.min(max, Math.max(min, v));
  }

  function stepFleet() {
    for (const s of state.fleet) {
      s.cpu = Number(clamp(s.cpu + (Math.random() - 0.49) * 5.2, 2.0, 86.0).toFixed(1));
      s.mem = Number(clamp(s.mem + (Math.random() - 0.5) * 2.1, 18.0, 84.0).toFixed(1));
      s.disk = Number(clamp(s.disk + (Math.random() - 0.48) * 0.08, 12.0, 92.0).toFixed(1));
      const l1 = Number(clamp(s.load[0] + (Math.random() - 0.5) * 0.14, 0.05, 3.8).toFixed(2));
      const l5 = Number((s.load[1] * 0.85 + l1 * 0.15).toFixed(2));
      const l15 = Number((s.load[2] * 0.92 + l5 * 0.08).toFixed(2));
      s.load = [l1, l5, l15];
      s.uptime += Math.round(POLL_MS / 1000);
      s.net_in = Math.max(40000, Math.round(s.net_in + (Math.random() - 0.5) * 420000));
      s.net_out = Math.max(30000, Math.round(s.net_out + (Math.random() - 0.5) * 360000));
      s.traffic_in += Math.round(s.net_in * (POLL_MS / 1000));
      s.traffic_out += Math.round(s.net_out * (POLL_MS / 1000));
    }
  }

  /**
   * Simulates GET /status.json following the exact public schema.
   * Optional fields (region, net_*, traffic_*) are omitted when disabled.
   */
  function mockStatus() {
    const now = Math.floor(Date.now() / 1000);
    let list = state.fleet;
    if (state.scenario === "small") {
      list = state.fleet.slice(0, 2);
    }

    const servers = list.map((s) => {
      let online = true;
      let cpu = s.cpu;
      let mem = s.mem;
      let disk = s.disk;
      let load = [...s.load];

      if (state.scenario === "issues") {
        if (s.alias === "HK-02" || s.alias === "US-NYC") {
          online = false;
        } else if (s.alias === "JP-Tokyo-2") {
          cpu = Number(clamp(93.8 + (Math.random() - 0.5) * 3.2, 91.2, 98.4).toFixed(1));
          load = [4.62, 4.18, 3.74];
        } else if (s.alias === "SG-Edge") {
          mem = Number(clamp(92.4 + (Math.random() - 0.5) * 2.0, 90.8, 96.5).toFixed(1));
          cpu = Number(clamp(82.0 + (Math.random() - 0.5) * 4.0, 76.0, 88.5).toFixed(1));
          load = [3.15, 2.94, 2.61];
        }
      }

      const item = {
        alias: s.alias,
        online,
        cpu: online ? cpu : 0,
        mem: online ? mem : 0,
        disk: online ? disk : 0,
        load: online ? load : [0, 0, 0],
        uptime: online ? s.uptime : 0,
      };

      if (state.fields.region) {
        item.region = s.region;
      }
      if (state.fields.net) {
        item.net_in = online ? s.net_in : 0;
        item.net_out = online ? s.net_out : 0;
      }
      if (state.fields.traffic) {
        item.traffic_in = s.traffic_in;
        item.traffic_out = s.traffic_out;
      }
      return item;
    });

    return {
      title: "Server Status",
      updated_at: now,
      servers,
    };
  }

  function isHighLoad(s) {
    return s.online && (s.cpu >= 90 || s.mem >= 90 || s.disk >= 90);
  }

  function metricClass(v) {
    if (v >= 90) return "is-high";
    if (v >= 75) return "is-warn";
    return "";
  }

  function fmtUptime(sec) {
    if (!sec || sec <= 0) return "—";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function fmtRate(bytesPerSec) {
    if (bytesPerSec < 1024) return `${bytesPerSec} B/s`;
    if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(0)} KB/s`;
    if (bytesPerSec < 1024 * 1024 * 1024) return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
    return `${(bytesPerSec / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
  }

  function fmtBytes(bytes) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let v = bytes;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
  }

  function fmtClock(ts) {
    const d = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderLoading() {
    const liveDot = document.getElementById("live-dot");
    const liveText = document.getElementById("live-text");
    liveDot.className = "pulse-dot is-loading";
    liveText.textContent = "Fetching status…";
    document.getElementById("foot-right").textContent = "Waiting for initial response";

    const rows = Array.from({ length: 5 }, () => `
      <div class="skel-row">
        <div>
          <div class="skel" style="height:14px;width:110px;margin-bottom:7px;"></div>
          <div class="skel" style="height:11px;width:72px;"></div>
        </div>
        <div class="metrics-bars">
          <div class="skel" style="height:24px;"></div>
          <div class="skel" style="height:24px;"></div>
          <div class="skel" style="height:24px;"></div>
        </div>
        <div style="justify-self:end;">
          <div class="skel" style="height:12px;width:118px;margin-bottom:6px;"></div>
          <div class="skel" style="height:12px;width:86px;margin-left:auto;"></div>
        </div>
      </div>
    `).join("");

    document.getElementById("main-content").innerHTML = `
      <section class="banner">
        <div class="banner-main" style="width:100%;">
          <div class="skel" style="height:11px;width:110px;margin-bottom:10px;"></div>
          <div class="skel" style="height:22px;width:280px;max-width:85%;margin-bottom:8px;"></div>
          <div class="skel" style="height:13px;width:220px;max-width:70%;"></div>
        </div>
      </section>
      <section class="group-section">
        <div class="group-header">
          <div class="skel" style="height:12px;width:120px;"></div>
          <div class="skel" style="height:12px;width:84px;"></div>
        </div>
        ${rows}
      </section>
    `;
  }

  function renderError() {
    const liveDot = document.getElementById("live-dot");
    const liveText = document.getElementById("live-text");
    liveDot.className = "pulse-dot is-error";
    liveText.textContent = "Feed unavailable";
    document.getElementById("foot-right").textContent = "Last check failed · Retrying automatically";

    document.getElementById("main-content").innerHTML = `
      <section class="banner state-err" role="alert">
        <div class="banner-main">
          <div class="banner-eyebrow">Telemetry Unavailable</div>
          <h2 class="banner-headline">Unable to retrieve current server status</h2>
          <p class="banner-desc">The status endpoint did not respond in time (HTTP 503). Automatic polling will retry every 3 seconds.</p>
        </div>
        <div class="banner-counts">
          <button type="button" class="btn-retry" id="btn-retry-now">Retry now</button>
        </div>
      </section>
      <section class="group-section">
        <div class="group-header">
          <h3 class="group-title">System Bulletin</h3>
          <span class="group-summary is-err">Connection lost</span>
        </div>
        <div class="server-row" style="text-align:center;padding:42px 24px;color:var(--ink-2);">
          No recent telemetry snapshot is available in this session. Keep this tab open to resume automatically once connectivity returns.
        </div>
      </section>
    `;

    const btn = document.getElementById("btn-retry-now");
    if (btn) {
      btn.addEventListener("click", () => {
        state.scenario = "normal";
        syncPreviewControls();
        render();
      });
    }
  }

  function renderBar(label, val, online) {
    if (!online) {
      return `
        <div class="bar-item">
          <div class="bar-head">
            <span class="bar-label">${label}</span>
            <span class="bar-val is-off">—</span>
          </div>
          <div class="bar-track is-off"></div>
        </div>
      `;
    }
    const cls = metricClass(val);
    const pct = clamp(val, 0, 100);
    return `
      <div class="bar-item">
        <div class="bar-head">
          <span class="bar-label">${label}</span>
          <span class="bar-val ${cls}">${val.toFixed(1)}%</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill ${cls}" style="width:${pct}%"></div>
        </div>
      </div>
    `;
  }

  function renderServerRow(s) {
    const high = isHighLoad(s);
    const beaconCls = !s.online ? "off" : high ? "warn" : "ok";
    const statusLabel = !s.online ? "Offline" : high ? "High load" : "Operational";
    const statusCls = !s.online ? "is-err" : high ? "is-warn" : "is-ok";
    const regionBadge = s.region ? `<span class="region-tag">${esc(s.region)}</span>` : "";

    const loadText = s.online
      ? s.load.map((n) => n.toFixed(2)).join(" / ")
      : "—";

    const extras = [];
    if (typeof s.net_in === "number" && typeof s.net_out === "number") {
      extras.push(
        s.online
          ? `<span class="extra-item"><span class="ekey">Network</span>↓ ${fmtRate(s.net_in)} · ↑ ${fmtRate(s.net_out)}</span>`
          : `<span class="extra-item"><span class="ekey">Network</span>—</span>`
      );
    }
    if (typeof s.traffic_in === "number" && typeof s.traffic_out === "number") {
      extras.push(
        `<span class="extra-item"><span class="ekey">Traffic</span>↓ ${fmtBytes(s.traffic_in)} · ↑ ${fmtBytes(s.traffic_out)}</span>`
      );
    }

    const extraHTML = extras.length > 0 ? `<div class="extra-strip">${extras.join("")}</div>` : "";

    return `
      <li class="server-row${s.online ? "" : " is-offline"}">
        <div class="server-top">
          <div class="host-id">
            <span class="status-beacon ${beaconCls}" aria-hidden="true"></span>
            <div class="host-meta">
              <div class="host-line">
                <span class="host-name">${esc(s.alias)}</span>
                ${regionBadge}
              </div>
              <div class="status-text ${statusCls}">${statusLabel}</div>
            </div>
          </div>
          <div class="metrics-bars">
            ${renderBar("CPU", s.cpu, s.online)}
            ${renderBar("MEM", s.mem, s.online)}
            ${renderBar("DISK", s.disk, s.online)}
          </div>
          <div class="sys-stats">
            <div><span class="stat-label">Load</span>${loadText}</div>
            <div><span class="stat-label">Uptime</span>${fmtUptime(s.uptime)}</div>
          </div>
        </div>
        ${extraHTML}
      </li>
    `;
  }

  function buildGroups(servers) {
    const hasRegions = servers.some((s) => Boolean(s.region));
    if (hasRegions) {
      const map = new Map();
      for (const s of servers) {
        const key = s.region || "OTHER";
        if (!map.has(key)) map.set(key, []);
        map.get(key).push(s);
      }
      return Array.from(map.entries()).map(([code, items]) => ({
        title: REGION_NAMES[code] ? `${REGION_NAMES[code]} · ${code}` : code,
        items,
      }));
    }

    const attention = servers.filter((s) => !s.online || isHighLoad(s));
    const healthy = servers.filter((s) => s.online && !isHighLoad(s));
    if (attention.length > 0 && healthy.length > 0) {
      return [
        { title: "Attention Required", items: attention },
        { title: "Operational Hosts", items: healthy },
      ];
    }
    return [{ title: "Compute Fleet", items: servers }];
  }

  function renderData(payload) {
    const servers = payload.servers || [];
    const total = servers.length;
    const offlineCount = servers.filter((s) => !s.online).length;
    const highCount = servers.filter((s) => isHighLoad(s)).length;
    const okCount = total - offlineCount - highCount;

    const onlineServers = servers.filter((s) => s.online);
    const avgLoad = onlineServers.length > 0
      ? (onlineServers.reduce((acc, s) => acc + s.load[0], 0) / onlineServers.length).toFixed(2)
      : "—";
    const avgCpu = onlineServers.length > 0
      ? (onlineServers.reduce((acc, s) => acc + s.cpu, 0) / onlineServers.length).toFixed(1)
      : "—";

    let bannerState = "state-ok";
    let eyebrow = "All Systems Operational";
    let headline = "All monitored servers are operating normally";
    let desc = `${total} of ${total} hosts reporting · Mean 1m load ${avgLoad}`;

    if (offlineCount > 0) {
      bannerState = "state-err";
      eyebrow = "Partial Service Disruption";
      headline = offlineCount === 1
        ? "1 server is currently unreachable"
        : `${offlineCount} servers are currently unreachable`;
      desc = `${total - offlineCount} of ${total} hosts online` + (highCount > 0 ? ` · ${highCount} experiencing elevated load (>90%)` : "");
    } else if (highCount > 0) {
      bannerState = "state-warn";
      eyebrow = "Elevated Resource Usage";
      headline = highCount === 1
        ? "1 server is operating under high load"
        : `${highCount} servers are operating under high load`;
      desc = `${okCount} normal · ${highCount} above 90% utilization · Mean 1m load ${avgLoad}`;
    }

    const pills = [
      `<span class="count-pill"><span class="dot dot-ok"></span>${okCount} Normal</span>`,
    ];
    if (highCount > 0) {
      pills.push(`<span class="count-pill"><span class="dot dot-warn"></span>${highCount} High Load</span>`);
    }
    if (offlineCount > 0) {
      pills.push(`<span class="count-pill"><span class="dot dot-err"></span>${offlineCount} Offline</span>`);
    }

    const compactFleet = total > 0 && total <= 2;
    const summaryStrip = compactFleet
      ? `
        <div class="fleet-summary-strip">
          <div class="summary-card">
            <div class="summary-card-label">Availability</div>
            <div class="summary-card-val">${onlineServers.length} / ${total}</div>
          </div>
          <div class="summary-card">
            <div class="summary-card-label">Average CPU</div>
            <div class="summary-card-val">${avgCpu === "—" ? "—" : avgCpu + "%"}</div>
          </div>
          <div class="summary-card">
            <div class="summary-card-label">Mean Load (1m)</div>
            <div class="summary-card-val">${avgLoad}</div>
          </div>
        </div>
      `
      : "";

    const groups = buildGroups(servers);
    const groupsHTML = groups.map((g) => {
      const gOff = g.items.filter((s) => !s.online).length;
      const gHigh = g.items.filter((s) => isHighLoad(s)).length;
      let sumText = `${g.items.length}/${g.items.length} Operational`;
      let sumCls = "";
      if (gOff > 0) {
        sumText = `${gOff} Offline` + (gHigh > 0 ? ` · ${gHigh} High Load` : "");
        sumCls = "is-err";
      } else if (gHigh > 0) {
        sumText = `${gHigh} High Load`;
        sumCls = "is-warn";
      }
      return `
        <section class="group-section">
          <div class="group-header">
            <h3 class="group-title">${esc(g.title)}</h3>
            <span class="group-summary ${sumCls}">${sumText}</span>
          </div>
          <ul class="server-list">
            ${g.items.map(renderServerRow).join("")}
          </ul>
        </section>
      `;
    }).join("");

    document.getElementById("page-title").textContent = payload.title || "Server Status";
    document.getElementById("live-dot").className = "pulse-dot";
    document.getElementById("live-text").textContent = `Updated ${fmtClock(payload.updated_at)}`;
    document.getElementById("foot-right").textContent = `Last poll ${fmtClock(payload.updated_at)}`;

    const main = document.getElementById("main-content");
    main.className = compactFleet ? "is-compact-fleet" : "";
    main.innerHTML = `
      <section class="banner ${bannerState}">
        <div class="banner-main">
          <div class="banner-eyebrow">${eyebrow}</div>
          <h2 class="banner-headline">${headline}</h2>
          <p class="banner-desc">${desc}</p>
        </div>
        <div class="banner-counts">${pills.join("")}</div>
      </section>
      ${summaryStrip}
      <div class="groups">${groupsHTML}</div>
    `;
  }

  function render() {
    if (state.scenario === "loading") {
      renderLoading();
      return;
    }
    if (state.scenario === "error") {
      renderError();
      return;
    }
    const payload = mockStatus();
    state.lastUpdatedAt = payload.updated_at;
    renderData(payload);
  }

  function applyTheme(mode) {
    state.theme = mode;
    if (mode === "auto") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", mode);
    }
  }

  function syncPreviewControls() {
    document.querySelectorAll("#pv-scenarios .pv-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.scenario === state.scenario);
    });
    document.querySelectorAll("#pv-themes .pv-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.theme === state.theme);
    });
    document.getElementById("opt-region").checked = state.fields.region;
    document.getElementById("opt-net").checked = state.fields.net;
    document.getElementById("opt-traffic").checked = state.fields.traffic;
  }

  function applyQueryParams() {
    const q = new URLSearchParams(window.location.search);
    const sc = q.get("scenario") || q.get("state");
    if (sc && ["normal", "issues", "small", "loading", "error"].includes(sc)) {
      state.scenario = sc;
    }
    const fields = q.get("fields");
    if (fields) {
      const set = new Set(fields.split(",").map((s) => s.trim()));
      state.fields.region = set.has("region");
      state.fields.net = set.has("net");
      state.fields.traffic = set.has("traffic");
    }
    const th = q.get("theme");
    if (th && ["auto", "light", "dark"].includes(th)) {
      applyTheme(th);
    }
  }

  function initControls() {
    const dock = document.getElementById("preview-dock");
    document.getElementById("preview-toggle").addEventListener("click", () => {
      dock.classList.toggle("open");
    });

    document.querySelectorAll("#pv-scenarios .pv-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.scenario = btn.dataset.scenario;
        syncPreviewControls();
        render();
      });
    });

    document.querySelectorAll("#pv-themes .pv-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyTheme(btn.dataset.theme);
        syncPreviewControls();
      });
    });

    document.getElementById("opt-region").addEventListener("change", (e) => {
      state.fields.region = e.target.checked;
      render();
    });
    document.getElementById("opt-net").addEventListener("change", (e) => {
      state.fields.net = e.target.checked;
      render();
    });
    document.getElementById("opt-traffic").addEventListener("change", (e) => {
      state.fields.traffic = e.target.checked;
      render();
    });
  }

  // Expose mockStatus for inspection/debugging
  window.mockStatus = mockStatus;

  applyQueryParams();
  initControls();
  syncPreviewControls();
  render();

  window.setInterval(() => {
    if (state.scenario === "normal" || state.scenario === "issues" || state.scenario === "small") {
      stepFleet();
      render();
    }
  }, POLL_MS);
})();
