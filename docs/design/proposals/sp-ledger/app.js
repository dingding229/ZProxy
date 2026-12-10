/* sp-ledger prototype controller & realistic /status.json mock */
(function () {
  "use strict";

  const POLL_MS = 3000;
  const WARN_PCT = 75;
  const CRIT_PCT = 90;

  // Base fleet seed (11 realistic hosts across regions)
  const BASE_FLEET = [
    { alias: "HK-01",       region: "HK", online: true,  cpu: 24.3, mem: 58.4, disk: 41.2, load: [0.48, 0.42, 0.36], uptime: 2483120, net_in: 1840000,  net_out: 1420000, traffic_in: 412890123456, traffic_out: 389120456789 },
    { alias: "HK-02",       region: "HK", online: true,  cpu: 31.8, mem: 64.1, disk: 38.7, load: [0.74, 0.68, 0.61], uptime: 1924800, net_in: 2450000,  net_out: 1980000, traffic_in: 528910345612, traffic_out: 492310234512 },
    { alias: "JP-Tokyo-1",  region: "JP", online: true,  cpu: 18.6, mem: 47.9, disk: 52.0, load: [0.31, 0.29, 0.27], uptime: 3819200, net_in: 1120000,  net_out: 890000,  traffic_in: 618230129384, traffic_out: 571920384712 },
    { alias: "JP-Osaka-2",  region: "JP", online: true,  cpu: 42.1, mem: 71.5, disk: 49.3, load: [1.18, 1.04, 0.92], uptime: 1184210, net_in: 3680000,  net_out: 2940000, traffic_in: 298340129834, traffic_out: 274120983412 },
    { alias: "SG-Edge-1",   region: "SG", online: true,  cpu: 54.7, mem: 76.2, disk: 63.8, load: [1.62, 1.49, 1.38], uptime: 1642010, net_in: 5120000,  net_out: 4610000, traffic_in: 782340918234, traffic_out: 749120384912 },
    { alias: "SG-Edge-2",   region: "SG", online: true,  cpu: 12.4, mem: 39.0, disk: 28.4, load: [0.19, 0.22, 0.25], uptime: 4218400, net_in: 620000,   net_out: 510000,  traffic_in: 184920384123, traffic_out: 162340912834 },
    { alias: "US-LAX-01",   region: "US", online: true,  cpu: 29.5, mem: 53.8, disk: 44.6, load: [0.64, 0.59, 0.54], uptime: 2891040, net_in: 2150000,  net_out: 1740000, traffic_in: 492018234912, traffic_out: 441920384129 },
    { alias: "US-SJC-02",   region: "US", online: true,  cpu: 15.2, mem: 44.3, disk: 35.1, load: [0.24, 0.28, 0.31], uptime: 982410,  net_in: 940000,   net_out: 760000,  traffic_in: 142093841234, traffic_out: 128394012834 },
    { alias: "DE-FRA-01",   region: "DE", online: true,  cpu: 37.9, mem: 62.7, disk: 57.4, load: [0.89, 0.84, 0.78], uptime: 3102940, net_in: 1580000,  net_out: 1320000, traffic_in: 364920184920, traffic_out: 339120498123 },
    { alias: "UK-LON-01",   region: "UK", online: true,  cpu: 21.0, mem: 49.5, disk: 33.9, load: [0.35, 0.33, 0.30], uptime: 1529400, net_in: 870000,   net_out: 720000,  traffic_in: 219834012938, traffic_out: 198234019283 },
    { alias: "KR-ICN-01",   region: "KR", online: false, cpu: 0,    mem: 0,    disk: 0,    load: [0, 0, 0],          uptime: 0,       net_in: 0,        net_out: 0,       traffic_in: 94820193841,  traffic_out: 87234019283 }
  ];

  // State
  const state = {
    scenario: "normal", // normal | degraded | minimal | loading | error
    fields: {
      region: false,
      net: false,
      traffic: false
    },
    theme: "auto", // auto | light | dark
    fleet: cloneFleet(BASE_FLEET),
    lastPayload: null,
    pollTimer: null
  };

  function cloneFleet(src) {
    return src.map(function (h) {
      return {
        alias: h.alias,
        region: h.region,
        online: h.online,
        cpu: h.cpu,
        mem: h.mem,
        disk: h.disk,
        load: h.load.slice(),
        uptime: h.uptime,
        net_in: h.net_in,
        net_out: h.net_out,
        traffic_in: h.traffic_in,
        traffic_out: h.traffic_out
      };
    });
  }

  function applyScenarioSeed(name) {
    const f = cloneFleet(BASE_FLEET);
    if (name === "degraded") {
      // 2 offline + 2 high-load (>90%) hosts
      f[1].cpu = 94.6;
      f[1].mem = 88.2;
      f[1].load = [5.84, 5.12, 4.41];
      f[1].net_in = 14800000;
      f[1].net_out = 12900000;

      f[4].cpu = 82.4;
      f[4].mem = 93.8;
      f[4].disk = 91.5;
      f[4].load = [4.26, 3.91, 3.45];

      f[7].online = false;
      f[7].cpu = 0; f[7].mem = 0; f[7].disk = 0;
      f[7].load = [0, 0, 0]; f[7].uptime = 0;
      f[7].net_in = 0; f[7].net_out = 0;

      f[10].online = false;
    } else if (name === "minimal") {
      return [f[0], f[2]];
    }
    return f;
  }

  function clamp(v, lo, hi) {
    return Math.max(lo, Math.min(hi, v));
  }

  function jitter(v, delta, lo, hi) {
    return clamp(v + (Math.random() * 2 - 1) * delta, lo, hi);
  }

  function stepFleet() {
    for (let i = 0; i < state.fleet.length; i++) {
      const h = state.fleet[i];
      if (!h.online) continue;
      const isCritHost = state.scenario === "degraded" && (h.alias === "HK-02" || h.alias === "SG-Edge-1");
      h.cpu = round1(jitter(h.cpu, isCritHost ? 2.8 : 4.2, isCritHost ? 80 : 3.5, 99.4));
      h.mem = round1(jitter(h.mem, 0.9, isCritHost ? 86 : 18, 98.5));
      h.disk = round1(jitter(h.disk, 0.08, 12, 96.0));
      const l1 = round2(jitter(h.load[0], isCritHost ? 0.35 : 0.14, 0.05, 8.5));
      const l5 = round2(h.load[1] * 0.85 + l1 * 0.15);
      const l15 = round2(h.load[2] * 0.92 + l5 * 0.08);
      h.load = [l1, l5, l15];
      h.uptime += Math.round(POLL_MS / 1000);
      h.net_in = Math.round(jitter(h.net_in, h.net_in * 0.22 + 80000, 12000, 35000000));
      h.net_out = Math.round(jitter(h.net_out, h.net_out * 0.22 + 60000, 10000, 32000000));
      h.traffic_in += h.net_in * 3;
      h.traffic_out += h.net_out * 3;
    }
  }

  /**
   * Simulates GET /status.json following the exact draft schema.
   * Optional fields (region, net_*, traffic_*) are omitted when disabled.
   */
  function mockStatus() {
    const servers = state.fleet.map(function (h) {
      const row = {
        alias: h.alias,
        online: h.online,
        cpu: h.cpu,
        mem: h.mem,
        disk: h.disk,
        load: h.load.slice(),
        uptime: h.uptime
      };
      if (state.fields.region) {
        row.region = h.region;
      }
      if (state.fields.net) {
        row.net_in = h.net_in;
        row.net_out = h.net_out;
      }
      if (state.fields.traffic) {
        row.traffic_in = h.traffic_in;
        row.traffic_out = h.traffic_out;
      }
      return row;
    });

    return {
      title: "Server Status",
      updated_at: Math.floor(Date.now() / 1000),
      servers: servers
    };
  }

  // ---------- Formatters ----------

  function round1(n) {
    return Math.round(n * 10) / 10;
  }

  function round2(n) {
    return Math.round(n * 100) / 100;
  }

  function fmtPct(v) {
    return v.toFixed(1) + "%";
  }

  function fmtUptime(sec) {
    if (!sec || sec <= 0) return "—";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return d + "d " + String(h).padStart(2, "0") + "h";
    if (h > 0) return h + "h " + String(m).padStart(2, "0") + "m";
    return m + "m";
  }

  function fmtRate(bps) {
    if (!bps || bps <= 0) return "0 B/s";
    if (bps >= 1e9) return (bps / 1e9).toFixed(2) + " G/s";
    if (bps >= 1e6) return (bps / 1e6).toFixed(1) + " M/s";
    if (bps >= 1e3) return (bps / 1e3).toFixed(0) + " K/s";
    return bps + " B/s";
  }

  function fmtBytes(b) {
    if (!b || b <= 0) return "0 B";
    if (b >= 1e12) return (b / 1e12).toFixed(2) + " TB";
    if (b >= 1e9) return (b / 1e9).toFixed(1) + " GB";
    if (b >= 1e6) return (b / 1e6).toFixed(1) + " MB";
    if (b >= 1e3) return (b / 1e3).toFixed(0) + " KB";
    return b + " B";
  }

  function fmtTimeUTC(ts) {
    const d = new Date(ts * 1000);
    const hh = String(d.getUTCHours()).padStart(2, "0");
    const mm = String(d.getUTCMinutes()).padStart(2, "0");
    const ss = String(d.getUTCSeconds()).padStart(2, "0");
    return hh + ":" + mm + ":" + ss + " UTC";
  }

  function isHostHigh(h) {
    return h.online && (h.cpu >= CRIT_PCT || h.mem >= CRIT_PCT || h.disk >= CRIT_PCT);
  }

  function levelClass(v) {
    if (v >= CRIT_PCT) return "is-crit";
    if (v >= WARN_PCT) return "is-warn";
    return "";
  }

  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ---------- DOM refs ----------

  const elSheet = document.getElementById("sheet");
  const elTitle = document.getElementById("siteTitle");
  const elPulse = document.getElementById("pulseDot");
  const elUpdated = document.getElementById("updatedAt");
  const elSummaryItems = document.getElementById("summaryItems");
  const elSummaryMeta = document.getElementById("summaryMeta");
  const elNoticeBar = document.getElementById("noticeBar");
  const elNoticeText = document.getElementById("noticeText");
  const elHead = document.getElementById("ledgerHead");
  const elBody = document.getElementById("ledgerBody");
  const elMobile = document.getElementById("mobileLedger");
  const elFooterLeft = document.getElementById("footerLeft");
  const elFooterRight = document.getElementById("footerRight");

  // ---------- Renderers ----------

  function renderLoading() {
    elSheet.classList.remove("is-compact-count");
    elPulse.className = "pulse-dot is-loading";
    elUpdated.textContent = "loading...";
    elNoticeBar.classList.remove("is-visible");

    elSummaryItems.innerHTML =
      '<span class="summary-kv"><span class="summary-k">Hosts</span><span class="summary-v">—</span></span>' +
      '<span class="summary-kv"><span class="summary-k">Avg CPU</span><span class="summary-v">—</span></span>' +
      '<span class="summary-kv"><span class="summary-k">Avg Mem</span><span class="summary-v">—</span></span>' +
      '<span class="summary-kv"><span class="summary-k">Load 1m</span><span class="summary-v">—</span></span>';
    elSummaryMeta.textContent = "awaiting telemetry";

    renderTableHead(state.fields);

    const colCount = 7 + (state.fields.region ? 1 : 0) + (state.fields.net ? 1 : 0) + (state.fields.traffic ? 1 : 0);
    let rows = "";
    for (let i = 0; i < 6; i++) {
      rows += '<tr class="skeleton-row">';
      for (let c = 0; c < colCount; c++) {
        const w = c === 0 ? 86 : 48;
        rows += '<td><span class="skel" style="width:' + w + 'px"></span></td>';
      }
      rows += "</tr>";
    }
    elBody.innerHTML = rows;

    let mRows = "";
    for (let i = 0; i < 5; i++) {
      mRows +=
        '<div class="m-row">' +
          '<div class="m-line1"><span class="skel" style="width:96px"></span><span class="skel" style="width:52px"></span></div>' +
          '<div class="m-line2"><span class="skel" style="width:170px"></span></div>' +
        "</div>";
    }
    elMobile.innerHTML = mRows;
    elFooterRight.textContent = "connecting";
  }

  function renderTableHead(f) {
    let html = "<tr>";
    html += '<th class="col-left">Host</th>';
    if (f.region) html += '<th class="col-left">Region</th>';
    html += '<th class="col-left">State</th>';
    html += "<th>CPU</th>";
    html += "<th>Mem</th>";
    html += "<th>Disk</th>";
    html += "<th>Load (1/5/15)</th>";
    html += "<th>Uptime</th>";
    if (f.net) html += "<th>Net (In / Out)</th>";
    if (f.traffic) html += "<th>Traffic (In / Out)</th>";
    html += "</tr>";
    elHead.innerHTML = html;
  }

  function renderMetricCell(val) {
    const cls = levelClass(val);
    const pct = clamp(val, 0, 100).toFixed(1);
    return (
      '<span class="metric-cell">' +
        '<span class="metric-val ' + cls + '">' + fmtPct(val) + "</span>" +
        '<span class="hbar" aria-hidden="true"><span class="hbar-fill ' + cls + '" style="width:' + pct + '%"></span></span>' +
      "</span>"
    );
  }

  function renderPayload(data, isStaleError) {
    elTitle.textContent = data.title || "Server Status";
    document.title = elTitle.textContent;

    const servers = data.servers || [];
    const hasRegion = servers.some(function (s) { return typeof s.region === "string"; });
    const hasNet = servers.some(function (s) { return typeof s.net_in === "number"; });
    const hasTraffic = servers.some(function (s) { return typeof s.traffic_in === "number"; });
    const vis = { region: hasRegion, net: hasNet, traffic: hasTraffic };

    // Responsive container sizing
    const extraCols = (hasRegion ? 1 : 0) + (hasNet ? 1 : 0) + (hasTraffic ? 1 : 0);
    elSheet.classList.toggle("is-wide", extraCols >= 2 && servers.length > 2);
    elSheet.classList.toggle("is-compact-count", servers.length <= 2);

    // Aggregate summary
    let onlineCount = 0;
    let highCount = 0;
    let sumCpu = 0;
    let sumMem = 0;
    let sumLoad1 = 0;
    let sumNetIn = 0;
    let sumNetOut = 0;

    for (let i = 0; i < servers.length; i++) {
      const s = servers[i];
      if (s.online) {
        onlineCount++;
        sumCpu += s.cpu;
        sumMem += s.mem;
        sumLoad1 += (s.load && s.load[0]) || 0;
        if (hasNet) {
          sumNetIn += s.net_in || 0;
          sumNetOut += s.net_out || 0;
        }
        if (isHostHigh(s)) highCount++;
      }
    }
    const offlineCount = servers.length - onlineCount;

    // Header status dot
    if (isStaleError) {
      elPulse.className = "pulse-dot is-error";
      elUpdated.textContent = "stale · " + fmtTimeUTC(data.updated_at);
    } else if (offlineCount > 0 || highCount > 0) {
      elPulse.className = "pulse-dot is-degraded";
      elUpdated.textContent = fmtTimeUTC(data.updated_at);
    } else {
      elPulse.className = "pulse-dot";
      elUpdated.textContent = fmtTimeUTC(data.updated_at);
    }

    // Error notice bar
    if (isStaleError) {
      elNoticeText.textContent = "Polling failed (GET /status.json) — showing last snapshot from " + fmtTimeUTC(data.updated_at);
      elNoticeBar.classList.add("is-visible");
    } else {
      elNoticeBar.classList.remove("is-visible");
    }

    // Top single-line summary
    const avgCpu = onlineCount > 0 ? fmtPct(sumCpu / onlineCount) : "—";
    const avgMem = onlineCount > 0 ? fmtPct(sumMem / onlineCount) : "—";
    const avgLoad = onlineCount > 0 ? (sumLoad1 / onlineCount).toFixed(2) : "—";
    const onlineCls = offlineCount === 0 ? "is-ok" : (onlineCount === 0 ? "is-crit" : "is-warn");

    let sumHtml =
      '<span class="summary-kv"><span class="summary-k">Online</span><span class="summary-v ' + onlineCls + '">' +
        onlineCount + "/" + servers.length +
      "</span></span>";

    if (highCount > 0) {
      sumHtml +=
        '<span class="summary-kv"><span class="summary-k">High Load</span><span class="summary-v is-crit">' +
          highCount +
        "</span></span>";
    }
    if (offlineCount > 0) {
      sumHtml +=
        '<span class="summary-kv"><span class="summary-k">Offline</span><span class="summary-v is-warn">' +
          offlineCount +
        "</span></span>";
    }

    sumHtml +=
      '<span class="summary-kv"><span class="summary-k">Avg CPU</span><span class="summary-v">' + avgCpu + "</span></span>" +
      '<span class="summary-kv"><span class="summary-k">Avg Mem</span><span class="summary-v">' + avgMem + "</span></span>" +
      '<span class="summary-kv"><span class="summary-k">Avg Load</span><span class="summary-v">' + avgLoad + "</span></span>";

    if (hasNet) {
      sumHtml +=
        '<span class="summary-kv"><span class="summary-k">Net</span><span class="summary-v">' +
          "↓" + fmtRate(sumNetIn) + " ↑" + fmtRate(sumNetOut) +
        "</span></span>";
    }

    elSummaryItems.innerHTML = sumHtml;
    elSummaryMeta.textContent = servers.length + (servers.length === 1 ? " host" : " hosts");

    // Table head & rows
    renderTableHead(vis);

    let bodyHtml = "";
    let mobileHtml = "";

    for (let i = 0; i < servers.length; i++) {
      const s = servers[i];
      const high = isHostHigh(s);
      const rowCls = !s.online ? "is-offline" : (high ? "is-high" : "");
      const markCls = !s.online ? "is-down" : (high ? "is-high" : "");
      const pillCls = !s.online ? "is-down" : (high ? "is-high" : "is-up");
      const pillTxt = !s.online ? "DOWN" : (high ? "HIGH" : "UP");

      // Desktop row
      bodyHtml += '<tr class="' + rowCls + '">';
      bodyHtml +=
        '<td class="col-left"><span class="host-cell">' +
          '<span class="state-mark ' + markCls + '" aria-hidden="true"></span>' +
          '<span class="host-alias">' + esc(s.alias) + "</span>" +
        "</span></td>";

      if (vis.region) {
        bodyHtml += '<td class="col-left"><span class="region-tag">' + esc(s.region || "—") + "</span></td>";
      }

      bodyHtml += '<td class="col-left"><span class="state-pill ' + pillCls + '">' + pillTxt + "</span></td>";

      if (s.online) {
        const l0 = ((s.load && s.load[0]) || 0).toFixed(2);
        const l1 = ((s.load && s.load[1]) || 0).toFixed(2);
        const l2 = ((s.load && s.load[2]) || 0).toFixed(2);
        const loadCls = ((s.load && s.load[0]) || 0) >= 4 ? "is-crit" : "";

        bodyHtml += "<td>" + renderMetricCell(s.cpu) + "</td>";
        bodyHtml += "<td>" + renderMetricCell(s.mem) + "</td>";
        bodyHtml += "<td>" + renderMetricCell(s.disk) + "</td>";
        bodyHtml += '<td class="load-val ' + loadCls + '"><strong>' + l0 + "</strong> / " + l1 + " / " + l2 + "</td>";
        bodyHtml += '<td class="uptime-val">' + fmtUptime(s.uptime) + "</td>";
        if (vis.net) {
          bodyHtml +=
            '<td class="net-pair"><span class="arrow">↓</span>' + fmtRate(s.net_in) +
            '<span class="sep">/</span><span class="arrow">↑</span>' + fmtRate(s.net_out) + "</td>";
        }
        if (vis.traffic) {
          bodyHtml +=
            '<td class="traffic-pair"><span class="arrow">↓</span>' + fmtBytes(s.traffic_in) +
            '<span class="sep">/</span><span class="arrow">↑</span>' + fmtBytes(s.traffic_out) + "</td>";
        }
      } else {
        bodyHtml += '<td class="dash">—</td><td class="dash">—</td><td class="dash">—</td>';
        bodyHtml += '<td class="dash">—</td><td class="dash">—</td>';
        if (vis.net) bodyHtml += '<td class="dash">—</td>';
        if (vis.traffic) {
          bodyHtml +=
            '<td class="traffic-pair"><span class="arrow">↓</span>' + fmtBytes(s.traffic_in) +
            '<span class="sep">/</span><span class="arrow">↑</span>' + fmtBytes(s.traffic_out) + "</td>";
        }
      }
      bodyHtml += "</tr>";

      // Mobile compact two-line entry
      mobileHtml += '<article class="m-row ' + rowCls + '">';
      mobileHtml +=
        '<div class="m-line1">' +
          '<div class="m-line1-left">' +
            '<span class="state-mark ' + markCls + '" aria-hidden="true"></span>' +
            '<span class="host-alias">' + esc(s.alias) + "</span>" +
            (vis.region && s.region ? '<span class="region-tag">' + esc(s.region) + "</span>" : "") +
          "</div>" +
          '<div class="m-line1-right">' +
            (s.online ? "<span>" + fmtUptime(s.uptime) + "</span>" : "") +
            '<span class="state-pill ' + pillCls + '">' + pillTxt + "</span>" +
          "</div>" +
        "</div>";

      if (s.online) {
        const l0 = ((s.load && s.load[0]) || 0).toFixed(2);
        mobileHtml +=
          '<div class="m-line2">' +
            '<div class="m-metrics">' +
              '<span class="m-kv"><span class="m-k">CPU</span><span class="m-v ' + levelClass(s.cpu) + '">' + fmtPct(s.cpu) + "</span></span>" +
              '<span class="m-kv"><span class="m-k">MEM</span><span class="m-v ' + levelClass(s.mem) + '">' + fmtPct(s.mem) + "</span></span>" +
              '<span class="m-kv"><span class="m-k">DSK</span><span class="m-v ' + levelClass(s.disk) + '">' + fmtPct(s.disk) + "</span></span>" +
            "</div>" +
            '<span class="m-kv"><span class="m-k">LD</span><span class="m-v">' + l0 + "</span></span>" +
          "</div>";

        if (vis.net || vis.traffic) {
          mobileHtml += '<div class="m-extra">';
          if (vis.net) {
            mobileHtml += "<span>NET ↓" + fmtRate(s.net_in) + " ↑" + fmtRate(s.net_out) + "</span>";
          }
          if (vis.traffic) {
            mobileHtml += "<span>SUM ↓" + fmtBytes(s.traffic_in) + " ↑" + fmtBytes(s.traffic_out) + "</span>";
          }
          mobileHtml += "</div>";
        }
      } else {
        mobileHtml +=
          '<div class="m-line2"><span>unreachable · no recent heartbeat</span>' +
          (vis.traffic ? "<span>SUM ↓" + fmtBytes(s.traffic_in) + "</span>" : "") +
          "</div>";
      }
      mobileHtml += "</article>";
    }

    elBody.innerHTML = bodyHtml;
    elMobile.innerHTML = mobileHtml;
    elFooterLeft.textContent = "polling " + (POLL_MS / 1000) + "s · tabular utc";
    elFooterRight.textContent = isStaleError
      ? "status: degraded (fetch error)"
      : (offlineCount === 0 && highCount === 0 ? "all monitored hosts nominal" : (offlineCount + " offline · " + highCount + " high load"));
  }

  function tick() {
    if (state.scenario === "loading") {
      renderLoading();
      return;
    }
    if (state.scenario === "error") {
      if (!state.lastPayload) {
        state.lastPayload = mockStatus();
      }
      renderPayload(state.lastPayload, true);
      return;
    }
    stepFleet();
    state.lastPayload = mockStatus();
    renderPayload(state.lastPayload, false);
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(tick, POLL_MS);
  }

  // ---------- Preview Controls & URL Params ----------

  function setScenario(name) {
    state.scenario = name;
    if (name === "normal" || name === "degraded" || name === "minimal") {
      state.fleet = applyScenarioSeed(name);
      state.lastPayload = mockStatus();
      renderPayload(state.lastPayload, false);
    } else if (name === "loading") {
      renderLoading();
    } else if (name === "error") {
      if (!state.lastPayload) {
        state.fleet = applyScenarioSeed("normal");
        state.lastPayload = mockStatus();
      }
      renderPayload(state.lastPayload, true);
    }
    syncButtons();
  }

  function setTheme(t) {
    state.theme = t;
    if (t === "auto") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", t);
    }
    syncButtons();
  }

  function syncButtons() {
    document.querySelectorAll("#scenarioBtns .p-btn").forEach(function (b) {
      b.classList.toggle("is-active", b.getAttribute("data-scenario") === state.scenario);
    });
    document.querySelectorAll("#themeBtns .p-btn").forEach(function (b) {
      b.classList.toggle("is-active", b.getAttribute("data-theme") === state.theme);
    });
    document.getElementById("optRegion").checked = state.fields.region;
    document.getElementById("optNet").checked = state.fields.net;
    document.getElementById("optTraffic").checked = state.fields.traffic;
  }

  function initControls() {
    const toggle = document.getElementById("previewToggle");
    const drawer = document.getElementById("previewDrawer");
    toggle.addEventListener("click", function () {
      const open = drawer.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", String(open));
    });

    document.getElementById("scenarioBtns").addEventListener("click", function (e) {
      const btn = e.target.closest("[data-scenario]");
      if (btn) setScenario(btn.getAttribute("data-scenario"));
    });

    document.getElementById("themeBtns").addEventListener("click", function (e) {
      const btn = e.target.closest("[data-theme]");
      if (btn) setTheme(btn.getAttribute("data-theme"));
    });

    document.getElementById("optRegion").addEventListener("change", function (e) {
      state.fields.region = e.target.checked;
      refreshNow();
    });
    document.getElementById("optNet").addEventListener("change", function (e) {
      state.fields.net = e.target.checked;
      refreshNow();
    });
    document.getElementById("optTraffic").addEventListener("change", function (e) {
      state.fields.traffic = e.target.checked;
      refreshNow();
    });

    document.getElementById("retryBtn").addEventListener("click", function () {
      setScenario("normal");
    });
  }

  function refreshNow() {
    if (state.scenario === "loading") {
      renderLoading();
      return;
    }
    state.lastPayload = mockStatus();
    renderPayload(state.lastPayload, state.scenario === "error");
  }

  function applyQueryParams() {
    const p = new URLSearchParams(window.location.search);
    const sc = p.get("scenario");
    const th = p.get("theme");
    const fl = p.get("fields");
    if (fl) {
      const set = fl.split(",");
      state.fields.region = set.indexOf("region") !== -1;
      state.fields.net = set.indexOf("net") !== -1;
      state.fields.traffic = set.indexOf("traffic") !== -1;
    }
    if (th === "light" || th === "dark" || th === "auto") {
      setTheme(th);
    }
    if (sc && ["normal", "degraded", "minimal", "loading", "error"].indexOf(sc) !== -1) {
      setScenario(sc);
      return;
    }
    setScenario("normal");
  }

  initControls();
  applyQueryParams();
  startPolling();
})();
