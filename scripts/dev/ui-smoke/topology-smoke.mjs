import path from 'node:path'

// 逐字段严格对齐 internal/master/server/topology_types.go 的固定模拟响应
// 所有时间戳均为 Unix 秒整数（基于当前时间减几秒），仅使用虚构名称与 RFC 5737 文档保留地址
function buildTopologyMock(tick = 1) {
  const nowSec = Math.floor(Date.now() / 1000)
  const ts = nowSec - Math.max(1, 6 - Math.min(5, tick))
  return {
    collected_at: ts,
    stale: false,
    partial_nodes: [],
    servers: [
      {
        id: 1,
        name: 'Demo GZ 入口 1',
        country_code: 'CN',
        address: '203.0.113.11',
        online: true,
        last_seen: ts,
        agent_version: '1.0.12',
        cpu_percent: 28,
        mem_percent: 44,
        up_bps: 15800 * 1024,
        down_bps: 25400 * 1024,
        connections: 680,
        role: 'entry',
        depth: 0,
        alerts: [],
        can_probe: true,
      },
      {
        id: 2,
        name: 'Demo BJ 入口 4',
        country_code: 'CN',
        address: '203.0.113.14',
        online: false,
        last_seen: nowSec - 180,
        agent_version: '1.0.9',
        cpu_percent: null,
        mem_percent: null,
        up_bps: null,
        down_bps: null,
        connections: 0,
        role: 'entry',
        depth: 0,
        alerts: [{ code: 'offline', text: '离线' }],
        can_probe: false,
      },
      {
        id: 3,
        name: 'Demo SH 入口 2',
        country_code: 'CN',
        address: '203.0.113.12',
        online: true,
        last_seen: ts,
        agent_version: '1.0.9',
        cpu_percent: 21,
        mem_percent: 38,
        up_bps: 8900 * 1024,
        down_bps: 14300 * 1024,
        connections: 390,
        role: 'entry',
        depth: 0,
        alerts: [{ code: 'quota_warn', text: '流量额度将满' }],
        can_probe: false,
      },
      {
        id: 4,
        name: 'Demo HK 中转 1',
        country_code: 'HK',
        address: '198.51.100.21',
        online: true,
        last_seen: ts,
        agent_version: '1.0.12',
        cpu_percent: 32,
        mem_percent: 49,
        up_bps: 14100 * 1024,
        down_bps: 22900 * 1024,
        connections: 540,
        role: 'relay',
        depth: 1,
        alerts: [{ code: 'portguard', text: '端口防护触发' }],
        can_probe: true,
      },
      {
        id: 5,
        name: 'Demo SG 中转 1',
        country_code: 'SG',
        address: '198.51.100.24',
        online: true,
        last_seen: ts,
        agent_version: '1.0.12',
        cpu_percent: 19,
        mem_percent: 36,
        up_bps: 6400 * 1024,
        down_bps: 10200 * 1024,
        connections: 280,
        role: 'relay',
        depth: 1,
        alerts: [{ code: 'config_unsync', text: '配置未同步' }],
        can_probe: true,
      },
      {
        id: 6,
        name: 'Demo US 落地 1',
        country_code: 'US',
        address: '203.0.113.101',
        online: true,
        last_seen: ts,
        agent_version: '1.0.12',
        cpu_percent: 31,
        mem_percent: 52,
        up_bps: 11200 * 1024,
        down_bps: 18400 * 1024,
        connections: 460,
        role: 'landing',
        depth: 2,
        alerts: [],
        can_probe: true,
      },
      {
        id: 7,
        name: 'Demo JP 落地 1',
        country_code: 'JP',
        address: '203.0.113.102',
        online: true,
        last_seen: ts,
        agent_version: '1.0.12',
        cpu_percent: 24,
        mem_percent: 41,
        up_bps: 7600 * 1024,
        down_bps: 12100 * 1024,
        connections: 340,
        role: 'landing',
        depth: 2,
        alerts: [],
        can_probe: true,
      },
      {
        id: 8,
        name: 'Demo TW 直连 1',
        country_code: 'TW',
        address: '203.0.113.108',
        online: true,
        last_seen: ts,
        agent_version: '1.0.12',
        cpu_percent: 11,
        mem_percent: 26,
        up_bps: 1600 * 1024,
        down_bps: 2400 * 1024,
        connections: 92,
        role: 'standalone',
        depth: 0,
        alerts: [],
        can_probe: true,
      },
      // 只有外部入口的直连落地服务器（验证 #7：必须画成卡片并显示外部入口条！）
      {
        id: 9,
        name: 'Demo KR 外部直连',
        country_code: 'KR',
        address: '203.0.113.109',
        online: true,
        last_seen: ts,
        agent_version: '1.0.12',
        cpu_percent: 14,
        mem_percent: 29,
        up_bps: 2100 * 1024,
        down_bps: 3300 * 1024,
        connections: 64,
        role: 'landing',
        depth: 2,
        alerts: [],
        can_probe: true,
      },
    ],
    links: [
      {
        id: 'fwd:1',
        kind: 'relay',
        name: '粤港主力中转',
        enabled: true,
        from: { server_id: 1, ext_entry_id: null, port: 20001, outbound_name: null },
        to: { server_id: 4, host: '198.51.100.21', port: 443, inbound_id: 10, forward_id: null },
        network: 'tcp_udp',
        balance: 'round_robin',
        listen_ip: '0.0.0.0',
        egress_ip: '203.0.113.11',
        status: 'down',
        reason: 'refused',
        reason_text: '目标拒绝连接',
        latency_ms: null,
        loss_percent: null,
        jitter_ms: null,
        metric_source: 'probe',
        up_bps: 0,
        down_bps: 0,
        connections: 0,
        checked_at: ts,
        targets: [
          { addr: '198.51.100.21:443', ok: false, error: 'refused', latency_ms: null, checked_at: ts },
          { addr: '198.51.100.21:8443', ok: false, error: 'refused', latency_ms: null, checked_at: ts },
        ],
        sub_node_ids: [101, 102],
        user_count: 18,
      },
      {
        id: 'fwd:2',
        kind: 'forward',
        name: '粤港 Snell 端口转发',
        enabled: true,
        from: { server_id: 1, ext_entry_id: null, port: 20002, outbound_name: null },
        to: { server_id: 4, host: '198.51.100.21', port: 50001, inbound_id: 11, forward_id: null },
        network: 'tcp_udp',
        balance: null,
        listen_ip: '0.0.0.0',
        egress_ip: null,
        status: 'ok',
        reason: null,
        reason_text: null,
        latency_ms: 26,
        loss_percent: 0,
        jitter_ms: 2.1,
        metric_source: 'probe',
        up_bps: 5400 * 1024,
        down_bps: 8900 * 1024,
        connections: 245,
        checked_at: ts,
        targets: [{ addr: '198.51.100.21:50001', ok: true, error: null, latency_ms: 26, checked_at: ts }],
        sub_node_ids: [103],
        user_count: 9,
      },
      {
        id: 'fwd:3',
        kind: 'forward',
        name: '粤港纯 UDP 规则',
        enabled: true,
        from: { server_id: 1, ext_entry_id: null, port: 20003, outbound_name: null },
        to: { server_id: 4, host: '198.51.100.21', port: 50002, inbound_id: null, forward_id: null },
        network: 'udp',
        balance: null,
        listen_ip: '0.0.0.0',
        egress_ip: null,
        status: 'unknown',
        reason: 'no_probe',
        reason_text: '未开启健康检查且无匹配的 TCPing 探测',
        latency_ms: null,
        loss_percent: null,
        jitter_ms: null,
        metric_source: null,
        up_bps: 0,
        down_bps: 0,
        connections: 0,
        checked_at: null,
        targets: [{ addr: '198.51.100.21:50002', ok: null, error: null, latency_ms: null, checked_at: null }],
        sub_node_ids: [],
        user_count: 0,
      },
      {
        id: 'fwd:4',
        kind: 'forward',
        name: '京港备用入口',
        enabled: true,
        from: { server_id: 2, ext_entry_id: null, port: 20021, outbound_name: null },
        to: { server_id: 4, host: '198.51.100.21', port: 443, inbound_id: 10, forward_id: null },
        network: 'tcp',
        balance: null,
        listen_ip: '0.0.0.0',
        egress_ip: null,
        status: 'down',
        reason: 'source_offline',
        reason_text: '上游服务器离线',
        latency_ms: null,
        loss_percent: null,
        jitter_ms: null,
        metric_source: 'health',
        up_bps: 0,
        down_bps: 0,
        connections: 0,
        checked_at: nowSec - 180,
        targets: [{ addr: '198.51.100.21:443', ok: false, error: 'source_offline', latency_ms: null, checked_at: nowSec - 180 }],
        sub_node_ids: [104],
        user_count: 4,
      },
      {
        id: 'fwd:6',
        kind: 'forward',
        name: '沪新多跳转发（旧 Agent）',
        enabled: true,
        from: { server_id: 3, ext_entry_id: null, port: 20012, outbound_name: null },
        to: { server_id: 5, host: '198.51.100.24', port: 20443, inbound_id: 12, forward_id: null },
        network: 'tcp_udp',
        balance: 'weighted',
        listen_ip: '0.0.0.0',
        egress_ip: '203.0.113.12',
        status: 'degraded',
        reason: 'packet_loss',
        reason_text: '链路存在丢包',
        latency_ms: 168,
        loss_percent: 1.4,
        jitter_ms: 24,
        metric_source: 'probe',
        up_bps: 5100 * 1024,
        down_bps: 8200 * 1024,
        connections: 210,
        checked_at: ts,
        targets: [{ addr: '198.51.100.24:20443', ok: true, error: null, latency_ms: 168, checked_at: ts }],
        sub_node_ids: [105],
        user_count: 11,
      },
      {
        id: 'out:5:4',
        kind: 'chain_outbound',
        name: '港美链式出站',
        enabled: true,
        from: { server_id: 4, ext_entry_id: null, port: null, outbound_name: '美国落地' },
        to: { server_id: 6, host: '203.0.113.101', port: 443, inbound_id: 20, forward_id: null },
        network: 'tcp_udp',
        balance: null,
        listen_ip: null,
        egress_ip: '198.51.100.21',
        status: 'ok',
        reason: null,
        reason_text: null,
        latency_ms: 68,
        loss_percent: null,
        jitter_ms: null,
        metric_source: 'manual',
        up_bps: 9200 * 1024,
        down_bps: 15200 * 1024,
        connections: 395,
        checked_at: ts,
        targets: [{ addr: '203.0.113.101:443', ok: true, error: null, latency_ms: 68, checked_at: ts }],
        sub_node_ids: [101],
        user_count: 16,
      },
      {
        id: 'fwd:8',
        kind: 'forward',
        name: '港日中转链路',
        enabled: true,
        from: { server_id: 4, ext_entry_id: null, port: 50001, outbound_name: null },
        to: { server_id: 7, host: '203.0.113.102', port: 50004, inbound_id: 21, forward_id: null },
        network: 'tcp_udp',
        balance: null,
        listen_ip: '198.51.100.21',
        egress_ip: null,
        status: 'ok',
        reason: null,
        reason_text: null,
        latency_ms: 44,
        loss_percent: 0,
        jitter_ms: 1.5,
        metric_source: 'probe',
        up_bps: 4900 * 1024,
        down_bps: 7700 * 1024,
        connections: 215,
        checked_at: ts,
        targets: [{ addr: '203.0.113.102:50004', ok: true, error: null, latency_ms: 44, checked_at: ts }],
        sub_node_ids: [103],
        user_count: 12,
      },
      {
        id: 'out:6:5',
        kind: 'chain_outbound',
        name: '新日链式出站',
        enabled: true,
        from: { server_id: 5, ext_entry_id: null, port: null, outbound_name: '日本落地' },
        to: { server_id: 7, host: '203.0.113.102', port: 1080, inbound_id: 22, forward_id: null },
        network: 'tcp',
        balance: null,
        listen_ip: null,
        egress_ip: null,
        status: 'unknown',
        reason: 'no_probe',
        reason_text: '未开启健康检查且无匹配的 TCPing 探测',
        latency_ms: null,
        loss_percent: null,
        jitter_ms: null,
        metric_source: null,
        up_bps: 2600 * 1024,
        down_bps: 4100 * 1024,
        connections: 125,
        checked_at: null,
        targets: [{ addr: '203.0.113.102:1080', ok: null, error: null, latency_ms: null, checked_at: null }],
        sub_node_ids: [105],
        user_count: 6,
      },
      // 转发到外部第三方地址的规则（to.server_id = null，验证 #8）
      {
        id: 'fwd:9',
        kind: 'forward',
        name: '外网业务转发',
        enabled: true,
        from: { server_id: 1, ext_entry_id: null, port: 28080, outbound_name: null },
        to: { server_id: null, host: '198.51.100.200', port: 8443, inbound_id: null, forward_id: null },
        network: 'tcp',
        balance: 'round_robin',
        listen_ip: '0.0.0.0',
        egress_ip: null,
        status: 'down',
        reason: 'timeout',
        reason_text: '连接超时',
        latency_ms: null,
        loss_percent: null,
        jitter_ms: null,
        metric_source: 'health',
        up_bps: 0,
        down_bps: 0,
        connections: 0,
        checked_at: ts,
        targets: [{ addr: '198.51.100.200:8443', ok: false, error: 'timeout', latency_ms: null, checked_at: ts }],
        sub_node_ids: [],
        user_count: 0,
      },
      {
        id: 'ext:1',
        kind: 'ext_entry',
        name: '外部入口 A → 粤港中转',
        enabled: true,
        from: { server_id: null, ext_entry_id: 1, port: 30001, outbound_name: null },
        to: { server_id: 1, host: '203.0.113.11', port: 20001, inbound_id: null, forward_id: 1 },
        network: 'tcp_udp',
        balance: null,
        listen_ip: '203.0.113.5',
        egress_ip: null,
        status: 'unknown',
        reason: 'ext_no_agent',
        reason_text: '外部服务器没有 Agent，无法检测',
        latency_ms: null,
        loss_percent: null,
        jitter_ms: null,
        metric_source: null,
        up_bps: null,
        down_bps: null,
        connections: null,
        checked_at: null,
        targets: [{ addr: '203.0.113.11:20001', ok: null, error: null, latency_ms: null, checked_at: null }],
        sub_node_ids: [102],
        user_count: 6,
      },
      {
        id: 'ext:2',
        kind: 'ext_entry',
        name: '外部入口 B → 韩国直连',
        enabled: true,
        from: { server_id: null, ext_entry_id: 2, port: 30002, outbound_name: null },
        to: { server_id: 9, host: '203.0.113.109', port: 50004, inbound_id: 30, forward_id: null },
        network: 'tcp_udp',
        balance: null,
        listen_ip: '203.0.113.6',
        egress_ip: null,
        status: 'unknown',
        reason: 'ext_no_agent',
        reason_text: '外部服务器没有 Agent，无法检测',
        latency_ms: null,
        loss_percent: null,
        jitter_ms: null,
        metric_source: null,
        up_bps: null,
        down_bps: null,
        connections: null,
        checked_at: null,
        targets: [{ addr: '203.0.113.109:50004', ok: null, error: null, latency_ms: null, checked_at: null }],
        sub_node_ids: [106],
        user_count: 5,
      },
    ],
    paths: [
      {
        sub_node_id: 101,
        name: 'Demo 粤港美 AnyTLS 01',
        kind: 'relay',
        hops: [
          { server_id: 1, ext_entry_id: null, link_id: 'fwd:1', port: 20001 },
          { server_id: 4, ext_entry_id: null, link_id: 'out:5:4', port: null },
          { server_id: 6, ext_entry_id: null, link_id: null, port: 443 },
        ],
      },
      {
        sub_node_id: 103,
        name: 'Demo 粤港日 Snell 05',
        kind: 'relay',
        hops: [
          { server_id: 1, ext_entry_id: null, link_id: 'fwd:2', port: 20002 },
          { server_id: 4, ext_entry_id: null, link_id: 'fwd:8', port: 50001 },
          { server_id: 7, ext_entry_id: null, link_id: null, port: 50004 },
        ],
      },
      {
        sub_node_id: 106,
        name: 'Demo 外部 B → 韩国直连',
        kind: 'external',
        hops: [
          { server_id: null, ext_entry_id: 2, link_id: 'ext:2', port: 30002 },
          { server_id: 9, ext_entry_id: null, link_id: null, port: 50004 },
        ],
      },
    ],
    ext_entries: [
      {
        id: 1,
        name: 'Demo 外部入口 A',
        host: '203.0.113.5',
        port: 30001,
        target_server_id: 1,
        target_link_id: 'fwd:1',
        target_port: 20001,
      },
      {
        id: 2,
        name: 'Demo 外部入口 B',
        host: '203.0.113.6',
        port: 30002,
        target_server_id: 9,
        target_link_id: null,
        target_port: 50004,
      },
    ],
    summary: {
      servers_online: 8,
      servers_total: 9,
      links_ok: 3,
      links_degraded: 1,
      links_down: 3,
      links_unknown: 2, // ext_entry 不计入 summary.links_unknown
      affected_sub_nodes: 4,
      landing_bps: 58700 * 1024,
      connections: 956,
    },
  }
}

function buildSourcesMock() {
  const nowSec = Math.floor(Date.now() / 1000)
  return {
    collected_at: nowSec - 3,
    partial_nodes: [],
    total_connections: 956,
    total_bps: 58700 * 1024,
    users: [
      {
        user_id: 1,
        username: 'demo-user-01',
        connections: 360,
        bps: 22000 * 1024,
        via: 'relay',
        sources: [
          {
            ip: null,
            country_code: '',
            region: '',
            isp: '',
            connections: 360,
            bps: 22000 * 1024,
            first_start: nowSec - 1200,
            last_seen_at: null,
            kind: 'unknown_relay',
            sub_node_ids: [101],
          },
        ],
        routes: [
          {
            first_server_id: 4,
            landing_server_id: 6,
            link_ids: [],
            ambiguous: true,
            connections: 360,
            bps: 22000 * 1024,
          },
        ],
      },
      {
        user_id: 2,
        username: 'demo-user-02',
        connections: 280,
        bps: 17300 * 1024,
        via: 'relay',
        sources: [
          {
            ip: '203.0.113.81',
            country_code: 'CN',
            region: '中国广东',
            isp: '中国电信',
            connections: null,
            bps: null,
            first_start: null,
            last_seen_at: nowSec - 8,
            kind: 'recent',
            sub_node_ids: [103],
          },
        ],
        routes: [
          {
            first_server_id: 1,
            landing_server_id: 7,
            link_ids: ['fwd:2', 'fwd:8'],
            ambiguous: false,
            connections: 280,
            bps: 17300 * 1024,
          },
        ],
      },
      // via=mixed 多路径用户（直连 + 外部入口 ext:2 + 不确定中转，验证 #12 与 ext:<id> 高亮）
      {
        user_id: 4,
        username: 'demo-user-04',
        connections: 316,
        bps: 19400 * 1024,
        via: 'mixed',
        sources: [
          {
            ip: '198.51.100.71',
            country_code: 'US',
            region: '美国加州',
            isp: '海外宽带',
            connections: 180,
            bps: 11000 * 1024,
            first_start: nowSec - 2400,
            last_seen_at: null,
            kind: 'live',
            sub_node_ids: [101],
          },
          {
            ip: null,
            country_code: '',
            region: '',
            isp: '',
            connections: 64,
            bps: 5400 * 1024,
            first_start: nowSec - 600,
            last_seen_at: null,
            kind: 'hidden_ext',
            sub_node_ids: [106],
          },
          {
            ip: null,
            country_code: '',
            region: '',
            isp: '',
            connections: 72,
            bps: 3000 * 1024,
            first_start: nowSec - 400,
            last_seen_at: null,
            kind: 'unknown_relay',
            sub_node_ids: [101],
          },
        ],
        routes: [
          {
            first_server_id: 6,
            landing_server_id: 6,
            link_ids: [],
            ambiguous: false,
            connections: 180,
            bps: 11000 * 1024,
          },
          {
            first_server_id: 9,
            landing_server_id: 9,
            link_ids: ['ext:2'],
            ambiguous: false,
            connections: 64,
            bps: 5400 * 1024,
          },
          {
            first_server_id: 4,
            landing_server_id: 6,
            link_ids: [],
            ambiguous: true,
            connections: 72,
            bps: 3000 * 1024,
          },
        ],
      },
    ],
  }
}

export async function runInteractionTopology(authCtx, { baseUrl, screenshotDir, waitForPageReady }) {
  const name = 'interaction:topology'
  const issues = []
  const page = await authCtx.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })

  const consoleErrors = []
  const pageErrors = []
  page.on('pageerror', (err) => pageErrors.push(err.message || String(err)))
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text()
      if (!txt.includes('429')) consoleErrors.push(txt)
    }
  })

  let topoFetchCount = 0
  let probeCallCount = 0
  let emptyMode = false

  await page.route(/\/api\/topology(\/|$|\?)/, async (route) => {
    const req = route.request()
    const url = new URL(req.url())
    const pathname = url.pathname
    const nowSec = Math.floor(Date.now() / 1000)

    if (pathname.endsWith('/api/topology')) {
      topoFetchCount += 1
      if (emptyMode) {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            collected_at: nowSec,
            stale: false,
            partial_nodes: [],
            servers: [],
            links: [],
            paths: [],
            ext_entries: [],
            summary: {
              servers_online: 0,
              servers_total: 0,
              links_ok: 0,
              links_degraded: 0,
              links_down: 0,
              links_unknown: 0,
              affected_sub_nodes: 0,
              landing_bps: 0,
              connections: 0,
            },
          }),
        })
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(buildTopologyMock(topoFetchCount)),
      })
    }

    if (pathname.endsWith('/api/topology/sources')) {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(buildSourcesMock()),
      })
    }

    if (pathname.endsWith('/api/topology/destinations')) {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          collected_at: nowSec - 2,
          partial_nodes: [],
          items: [
            { host: 'example.com', connections: 310, bps: 22400 * 1024, landing_server_ids: [6, 7] },
            { host: 'cdn.example.net', connections: 190, bps: 14200 * 1024, landing_server_ids: [6] },
          ],
          other: { connections: 456, bps: 22100 * 1024 },
        }),
      })
    }

    if (pathname.includes('/api/topology/links/') && pathname.endsWith('/probe') && req.method() === 'POST') {
      probeCallCount += 1
      if (probeCallCount === 1) {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            link_id: 'fwd:1',
            checked_at: nowSec,
            status: 'ok',
            reason: null,
            reason_text: null,
            latency_ms: 28,
            loss_percent: 0,
            jitter_ms: 1.2,
            targets: [
              {
                addr: '198.51.100.21:443',
                success: 3,
                failed: 0,
                ok: true,
                min_ms: 26,
                avg_ms: 28,
                max_ms: 31,
                error: null,
                checked_at: nowSec,
              },
            ],
          }),
        })
      }
      return route.fulfill({
        status: 429,
        contentType: 'application/json',
        body: JSON.stringify({ code: 'rate_limited', error: '检测过于频繁，请 5 秒后再试' }),
      })
    }

    if (pathname.includes('/api/topology/links/')) {
      const id = decodeURIComponent(pathname.split('/api/topology/links/')[1] || '')
      const mock = buildTopologyMock(topoFetchCount)
      const link = mock.links.find((l) => l.id === id) || mock.links[0]
      // sibling_links 不含当前链路自己（与真实后端 topology_types.go 一致）
      const siblingLinks = mock.links.filter(
        (l) =>
          l.id !== link.id &&
          l.from.server_id != null &&
          l.to.server_id != null &&
          l.from.server_id === link.from.server_id &&
          l.to.server_id === link.to.server_id,
      )
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          collected_at: nowSec - 2,
          partial_nodes: [],
          link,
          sibling_links: siblingLinks,
          probe_series: {
            '1h': [
              { node_id: 1, target_id: 10, ts: nowSec - 3000, sent: 5, lost: 0, loss_pct: 0, min_ms: 22, avg_ms: 24, max_ms: 27, jitter_ms: 1.5 },
              { node_id: 1, target_id: 10, ts: nowSec - 2000, sent: 5, lost: 1, loss_pct: 20, min_ms: 24, avg_ms: 31, max_ms: 39, jitter_ms: 4.2 },
              { node_id: 1, target_id: 10, ts: nowSec - 1000, sent: 5, lost: 5, loss_pct: 100, min_ms: 0, avg_ms: 0, max_ms: 0, jitter_ms: 0, error: 'timeout' },
              { node_id: 1, target_id: 10, ts: nowSec - 60, sent: 5, lost: 0, loss_pct: 0, min_ms: 25, avg_ms: 28, max_ms: 30, jitter_ms: 1.8 },
            ],
            '24h': [
              { node_id: 1, target_id: 10, ts: nowSec - 43200, sent: 5, lost: 0, loss_pct: 0, min_ms: 20, avg_ms: 23, max_ms: 26, jitter_ms: 1.4 },
              { node_id: 1, target_id: 10, ts: nowSec - 60, sent: 5, lost: 0, loss_pct: 0, min_ms: 25, avg_ms: 28, max_ms: 30, jitter_ms: 1.8 },
            ],
          },
          connections: [
            {
              id: 'conn-1',
              node_id: 1,
              inbound_tag: 'fwd-1',
              user_id: 2,
              username: 'demo-user-02',
              network: 'tcp',
              source: '203.0.113.81:51234',
              dest: 'example.com:443',
              up: 12 * 1024 * 1024,
              down: 30 * 1024 * 1024,
              up_bps: 120 * 1024,
              down_bps: 480 * 1024,
              start: nowSec - 300,
            },
          ],
          sub_nodes: link.sub_node_ids.map((sid) => ({
            id: sid,
            name: `Demo 订阅节点 ${sid}`,
            kind: 'relay',
            visible: true,
          })),
          users: [{ user_id: 2, username: 'demo-user-02' }],
        }),
      })
    }

    return route.continue()
  })

  try {
    // 1. Default 1440 Light view (includes direct landing server 9 with ONLY ext:2 + external-target forward on server 1)
    await page.goto(`${baseUrl}/topology`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    await page.locator('[data-testid="topology-graph-card"]').waitFor({ state: 'visible', timeout: 10000 })
    await page.waitForTimeout(350)

    const defaultCheck = await page.evaluate(() => {
      const stage = document.querySelector('[data-testid="topology-graph-stage"]')
      const sr = stage ? stage.getBoundingClientRect() : null
      const clippedCols = []
      const clippedCards = []
      document.querySelectorAll('[data-testid^="server-card-"]').forEach((card) => {
        const cr = card.getBoundingClientRect()
        if (sr && (cr.left < sr.left - 2 || cr.right > sr.right + 2)) {
          clippedCols.push(card.getAttribute('data-testid'))
        }
        card.querySelectorAll('div, button').forEach((child) => {
          const r = child.getBoundingClientRect()
          if (r.height > 0 && (r.top < cr.top - 1 || r.bottom > cr.bottom + 1)) {
            clippedCards.push(card.getAttribute('data-testid'))
          }
        })
      })
      const labelOverflows = []
      const splitNumbers = []
      document.querySelectorAll('[data-testid^="edge-label-"]').forEach((g) => {
        const rects = g.querySelectorAll('rect')
        const rect = rects[rects.length - 1]
        const text = g.querySelector('text')
        if (!rect || !text) return
        const rr = rect.getBoundingClientRect()
        const tr = text.getBoundingClientRect()
        if (tr.left < rr.left - 1 || tr.right > rr.right + 1) {
          labelOverflows.push({ id: g.getAttribute('data-testid'), text: text.textContent })
        }
        if (/\d…/.test(text.textContent || '')) {
          splitNumbers.push(text.textContent)
        }
      })
      const hasKrExtCard = Boolean(document.querySelector('[data-testid="server-card-9"] [data-testid="ext-attach-2"]'))
      const hasExtTargetStrip = Boolean(document.querySelector('[data-testid="ext-target-strip-1"]'))
      const updatedText = document.querySelector('[data-testid="topo-updated-at"]')?.textContent || ''
      const mergedLbl = document.querySelector('[data-testid="edge-label-1->4"]')?.textContent || ''
      return {
        clippedCols,
        clippedCards: [...new Set(clippedCards)],
        labelOverflows,
        splitNumbers,
        hasKrExtCard,
        hasExtTargetStrip,
        updatedText,
        mergedLbl,
      }
    })
    if (defaultCheck.clippedCols.length > 0) {
      issues.push(`default 1440 server columns clipped: ${JSON.stringify(defaultCheck.clippedCols)}`)
    }
    if (defaultCheck.clippedCards.length > 0) {
      issues.push(`default 1440 card vertical clipping: ${JSON.stringify(defaultCheck.clippedCards)}`)
    }
    if (defaultCheck.labelOverflows.length > 0) {
      issues.push(`edge label overflowed pill rect: ${JSON.stringify(defaultCheck.labelOverflows)}`)
    }
    if (defaultCheck.splitNumbers.length > 0) {
      issues.push(`edge label split digits: ${JSON.stringify(defaultCheck.splitNumbers)}`)
    }
    if (!defaultCheck.hasKrExtCard) {
      issues.push('direct landing server 9 with only ext:2 was not rendered as card with ext-attach-2')
    }
    if (!defaultCheck.hasExtTargetStrip) {
      issues.push('server 1 missing external-target forward strip')
    }
    if (defaultCheck.updatedText.includes('小时')) {
      issues.push(`unexpected stale relative timestamp: ${defaultCheck.updatedText}`)
    }
    if (!defaultCheck.mergedLbl.includes('3 条规则') || !defaultCheck.mergedLbl.includes('1 条故障')) {
      issues.push(`unexpected merged edge label: ${defaultCheck.mergedLbl}`)
    }
    await page.screenshot({ path: path.join(screenshotDir, 'topo-default-1440-light.png') })

    // 2. Click external-target forward strip on server 1 (fwd:9, to.server_id = null)
    await page.locator('[data-testid="ext-target-strip-1"]').click()
    await page.locator('[data-testid="topology-detail-panel"]').waitFor({ state: 'visible', timeout: 8000 })
    await page.waitForTimeout(200)
    const extTargetDpText = await page.locator('[data-testid="topology-detail-panel"]').innerText()
    if (!extTargetDpText.includes('外网业务转发') || !extTargetDpText.includes('198.51.100.200:8443')) {
      issues.push(`external-target link detail panel missing expected content: ${extTargetDpText.slice(0, 120)}`)
    }
    await page.screenshot({ path: path.join(screenshotDir, 'topo-ext-target-detail-1440.png') })

    // 3. Click fault edge 1->4 -> Detail Panel (sibling_links merged + Probe Now states)
    await page.locator('[data-testid="edge-label-1->4"]').click()
    await page.waitForTimeout(250)
    const dpText = await page.locator('[data-testid="topology-detail-panel"]').innerText()
    if (!dpText.includes('合并规则（3 条）') || !dpText.includes('轮询')) {
      issues.push('detail panel missing sibling_links merge or balance=round_robin->轮询')
    }
    await page.screenshot({ path: path.join(screenshotDir, 'topo-fault-detail-1440.png') })

    // Probe Now: 1st call -> success
    await page.locator('[data-testid="btn-probe-now"]').click()
    await page.locator('[data-testid="probe-feedback"]').waitFor({ state: 'visible', timeout: 8000 })
    const fb1 = await page.locator('[data-testid="probe-feedback"]').innerText()
    if (!fb1.includes('检测完成')) issues.push(`probe success feedback missing: ${fb1}`)

    // Probe Now: 2nd call -> 429 rate limited
    await page.locator('[data-testid="btn-probe-now"]').click()
    await page.waitForTimeout(300)
    const fb2 = await page.locator('[data-testid="probe-feedback"]').innerText()
    if (!fb2.includes('频繁')) issues.push(`probe rate-limit feedback missing: ${fb2}`)

    // Switch to pure UDP rule (fwd:3) -> disabled + neutral 状态说明 (NOT 故障原因)
    await page.locator('[data-testid="topology-detail-panel"] button', { hasText: '粤港纯 UDP 规则' }).click()
    await page.waitForTimeout(200)
    const udpDisabled = await page.locator('[data-testid="btn-probe-now"]').isDisabled()
    const udpDp = await page.locator('[data-testid="topology-detail-panel"]').innerText()
    if (!udpDisabled || !udpDp.includes('状态说明') || udpDp.includes('故障原因')) {
      issues.push('unknown UDP rule should show 状态说明 and disable probe')
    }

    // Click old Agent edge (3->5, fwd:6) -> disabled with upgrade hint
    await page.locator('[data-testid="edge-label-3->5"]').click()
    await page.waitForTimeout(250)
    const oldDisabled = await page.locator('[data-testid="btn-probe-now"]').isDisabled()
    const oldHint = await page.locator('[data-testid="probe-disabled-hint"]').innerText()
    if (!oldDisabled || !oldHint.includes('升级')) issues.push(`old Agent probe disable check failed: ${oldHint}`)

    // 4. Auto-refresh keeps selection open
    const beforeRefreshCount = topoFetchCount
    await page.waitForTimeout(5400)
    if (topoFetchCount <= beforeRefreshCount) issues.push('5s auto-refresh did not trigger')
    if (!(await page.locator('[data-testid="topology-detail-panel"]').isVisible())) {
      issues.push('selection lost after auto-refresh')
    }
    await page.keyboard.press('Escape')
    await page.waitForTimeout(200)

    // 5. Visitor Sources: demo-user-02 + mixed user demo-user-04 (multi-routes + ext:2 highlight)
    await page.getByRole('switch', { name: '显示访客来源' }).click()
    await page.locator('[data-testid="source-user-2"]').waitFor({ state: 'visible', timeout: 8000 })
    await page.locator('[data-testid="source-user-2"]').click()
    await page.waitForTimeout(250)
    const u2Edge = await page.evaluate(() => {
      const g = document.querySelector('[data-testid="edge-label-1->4"]')
      return { status: g?.getAttribute('data-eff-status'), text: g?.textContent || '' }
    })
    if (u2Edge.status !== 'ok' || !u2Edge.text.includes(':20002')) {
      issues.push(`selecting demo-user-02 did not switch edge 1->4 to ok/:20002: ${JSON.stringify(u2Edge)}`)
    }
    await page.screenshot({ path: path.join(screenshotDir, 'topo-sources-1440.png') })

    // Select via=mixed user demo-user-04 -> lists all 3 routes
    await page.locator('[data-testid="source-user-4"]').click()
    await page.waitForTimeout(250)
    const routesVisible = await page.locator('[data-testid="user-routes-list"]').isVisible()
    if (!routesVisible) issues.push('via=mixed user demo-user-04 did not render user-routes-list')
    await page.screenshot({ path: path.join(screenshotDir, 'topo-mixed-user-1440.png') })

    await page.getByRole('switch', { name: '显示访客来源' }).click()
    await page.keyboard.press('Escape')
    await page.waitForTimeout(200)

    // 6. Path Trace -> no unrelated servers shown in standalone strip
    await page.locator('button[aria-label="按订阅节点路径追踪"]').click()
    await page.locator('[role="option"]', { hasText: 'Demo 粤港美 AnyTLS 01' }).click()
    await page.locator('[data-testid="topology-trace-bar"]').waitFor({ state: 'visible', timeout: 5000 })
    await page.waitForTimeout(200)
    const hasStandaloneDuringTrace = await page.getByText('独立服务器（无转发链路）').isVisible().catch(() => false)
    if (hasStandaloneDuringTrace) {
      issues.push('unrelated servers should not appear in standalone strip during path trace')
    }
    await page.screenshot({ path: path.join(screenshotDir, 'topo-trace-1440.png') })
    await page.getByRole('button', { name: '清除追踪' }).click()
    await page.waitForTimeout(200)

    // 7. Links Table view
    await page.getByRole('button', { name: '链路表' }).click()
    await page.waitForTimeout(250)
    await page.screenshot({ path: path.join(screenshotDir, 'topo-table-1440.png') })
    await page.getByRole('button', { name: '拓扑图' }).click()
    await page.waitForTimeout(250)

    // 8. Dark Mode (1440 dark)
    await page.evaluate(() => document.documentElement.classList.add('dark'))
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(screenshotDir, 'topo-dark-1440.png') })
    await page.evaluate(() => document.documentElement.classList.remove('dark'))

    // 9. 390px Mobile list view
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(250)
    await page.locator('[data-testid="topology-mobile-list"]').waitFor({ state: 'visible', timeout: 5000 })
    const mobOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
    )
    if (mobOverflow) issues.push('390px mobile view has horizontal overflow')
    await page.screenshot({ path: path.join(screenshotDir, 'topo-mobile-390.png') })

    // 10. Empty state (0 servers)
    await page.setViewportSize({ width: 1440, height: 900 })
    // Verify IPv4 addresses on server cards are NOT truncated
    const ipv4Clipped = await page.evaluate(() => {
      const clipped = []
      for (const el of document.querySelectorAll('[data-testid^="server-addr-"]')) {
        const txt = (el.textContent || '').trim()
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(txt) && el.scrollWidth > el.clientWidth + 1) {
          clipped.push(`${txt} (${el.scrollWidth}>${el.clientWidth})`)
        }
      }
      return clipped
    })
    if (ipv4Clipped.length > 0) {
      issues.push(`IPv4 address truncated on server cards: ${ipv4Clipped.join(', ')}`)
    }
    emptyMode = true
    await page.getByRole('button', { name: '刷新' }).click()
    await page.getByText('尚无服务器').waitFor({ state: 'visible', timeout: 8000 })
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(screenshotDir, 'topo-empty-1440.png') })
    await captureTopologyLanes(page, baseUrl, screenshotDir)

    if (consoleErrors.length > 0) issues.push(`consoleErrors: ${consoleErrors.join(' | ')}`)
    if (pageErrors.length > 0) issues.push(`pageErrors: ${pageErrors.join(' | ')}`)
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

/**
 * Unmocked real-API assertion against the live ui-smoke backend:
 * verifies /topology loads with zero 4xx/5xx or console errors, renders graph or empty state,
 * and opens a real link detail panel from the links table.
 */
export async function runInteractionTopologyReal(context, { baseUrl, waitForPageReady }) {
  const name = 'interaction:topology-real'
  const issues = []
  const page = await context.newPage()
  await page.setViewportSize({ width: 1440, height: 900 })

  const consoleErrors = []
  const pageErrors = []
  const badHTTP = []
  page.on('console', (m) => {
    if (m.type() === 'error') consoleErrors.push(m.text())
  })
  page.on('pageerror', (e) => pageErrors.push(e.message || String(e)))
  page.on('response', (resp) => {
    if ((resp.headers()['content-type'] || '').includes('text/event-stream')) return
    if (resp.status() >= 400) {
      badHTTP.push(`${resp.status()} ${resp.request().method()} ${new URL(resp.url()).pathname}`)
    }
  })

  try {
    const topoRespP = page.waitForResponse(
      (r) => new URL(r.url()).pathname === '/api/topology' && r.request().method() === 'GET',
      { timeout: 15000 },
    )
    await page.goto(`${baseUrl}/topology`, { waitUntil: 'load', timeout: 25000 })
    await waitForPageReady(page)
    const topoResp = await topoRespP
    if (topoResp.status() !== 200) {
      issues.push(`GET /api/topology returned ${topoResp.status()}`)
    }
    const topoData = await topoResp.json()
    if (!Array.isArray(topoData.servers) || !Array.isArray(topoData.links)) {
      issues.push('GET /api/topology response missing servers/links arrays')
    }

    // Either graph card or empty state must render
    const graphVisible = await page
      .locator('[data-testid="topology-graph-card"]')
      .isVisible()
      .catch(() => false)
    const emptyVisible = await page
      .getByText(/尚无服务器|暂无转发或中转链路/)
      .first()
      .isVisible()
      .catch(() => false)
    if (!graphVisible && !emptyVisible) {
      issues.push('neither topology graph card nor empty state is visible on real /topology')
    }

    // Open links table and click a real link to verify GET /api/topology/links/{id}
    if (Array.isArray(topoData.links) && topoData.links.length > 0) {
      await page.getByRole('button', { name: '链路表' }).click()
      await page.waitForTimeout(250)
      const firstRow = page.locator('tbody tr').first()
      await firstRow.waitFor({ state: 'visible', timeout: 8000 })
      const detailRespP = page.waitForResponse(
        (r) =>
          new URL(r.url()).pathname.startsWith('/api/topology/links/') &&
          r.request().method() === 'GET',
        { timeout: 15000 },
      )
      await firstRow.click()
      const detailResp = await detailRespP
      if (detailResp.status() !== 200) {
        issues.push(`GET /api/topology/links/{id} returned ${detailResp.status()}`)
      }
      const panel = page.locator('[data-testid="topology-detail-panel"]')
      await panel.waitFor({ state: 'visible', timeout: 8000 })
      const detailData = await detailResp.json()
      const panelText = (await panel.innerText()) || ''
      if (detailData.link?.name && !panelText.includes(detailData.link.name)) {
        issues.push(`detail panel missing real link name "${detailData.link.name}"`)
      }
    }

    if (badHTTP.length > 0) issues.push(`badHTTP: ${badHTTP.join(' | ')}`)
    if (consoleErrors.length > 0) issues.push(`consoleErrors: ${consoleErrors.join(' | ')}`)
    if (pageErrors.length > 0) issues.push(`pageErrors: ${pageErrors.join(' | ')}`)
  } catch (err) {
    issues.push(err.message || String(err))
  } finally {
    await page.close()
  }

  return { name, ok: issues.length === 0, issues }
}

// Dense graph fixture, independent of the live installation and its addresses.
async function captureTopologyLanes(page, baseUrl, screenshotDir) {
  const mock = buildTopologyMock()
  const pairs = [[1, 14], [1, 10], [2, 13], [2, 16], [3, 8], [4, 9], [4, 14],
    [5, 11], [5, 15], [6, 10], [6, 13], [7, 9], [8, 12], [8, 15]]
  const servers = Array.from({ length: 16 }, (_, i) => {
    const id = i + 1, depth = id < 8 ? 0 : id === 8 ? 1 : 2
    return { ...mock.servers[0], id, name: `Demo ${['HK', 'SG', 'JP'][depth]} ${id}`,
      role: ['entry', 'relay', 'landing'][depth], depth, country_code: ['HK', 'SG', 'JP'][depth],
      address: `203.0.113.${id}`, connections: 12 + i, up_bps: 32000 * id, down_bps: 48000 * id }
  })
  const links = pairs.map(([a, b], i) => ({ ...mock.links[0], id: `relay:${i + 1}`, name: `Demo HK ${i + 1}`,
    from: { ...mock.links[0].from, server_id: a, port: 20001 + i },
    to: { ...mock.links[0].to, server_id: b, host: servers[b - 1].address },
    status: 'ok', reason: null, reason_text: null, latency_ms: 20 + i, up_bps: 48000 * (i + 1),
    connections: i + 1, targets: [], sub_node_ids: [] }))
  const users = links.slice(0, 12).map((link, i) => ({ ...buildSourcesMock().users[0],
    user_id: i + 1, username: `demo-user-${i + 1}`, connections: 12, bps: 96000 * (12 - i),
    sources: [{ ...buildSourcesMock().users[0].sources[0], kind: 'live', country_code: 'CN',
      ip: `198.51.100.${100 + i}`, region: ['浙江省', '四川省', '内蒙古自治区'][i % 3], connections: 12 }],
    routes: [{ first_server_id: link.from.server_id, landing_server_id: link.to.server_id,
      link_ids: [link.id], ambiguous: false, connections: 12, bps: 96000 * (12 - i) }] }))
  const responses = {
    '/api/topology': { ...mock, servers, links, paths: [], ext_entries: [], summary: { ...mock.summary,
      servers_online: 16, servers_total: 16, links_ok: 14, links_degraded: 0, links_down: 0, links_unknown: 0, affected_sub_nodes: 0 } },
    '/api/topology/sources': { ...buildSourcesMock(), users, total_connections: 144 },
    '/api/topology/destinations': { collected_at: mock.collected_at, partial_nodes: [],
      items: servers.slice(8).map(s => ({ host: `demo${s.id}.example.com`, connections: s.connections,
        bps: s.down_bps, landing_server_ids: [s.id] })), other: { connections: 0, bps: 0 } },
  }
  await page.route(/\/api\/topology(\/|$|\?)/, route => {
    const json = responses[new URL(route.request().url()).pathname]
    return json ? route.fulfill({ json }) : route.fallback()
  })
  for (const width of [1440, 1920, 390]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : width === 1440 ? 900 : 1080 })
    await page.goto(`${baseUrl}/topology?sources=1&dests=1`)
    const mobile = width === 390
    const graph = page.getByTestId(mobile ? 'topology-mobile-list' : 'topology-graph-card')
    await graph.waitFor({ state: 'visible' })
    if (!mobile) await page.getByTestId('source-user-1').waitFor({ state: 'visible' })
    await page.evaluate(() => document.fonts.ready)
    const shot = async (state) => {
      await page.mouse.move(0, 0)
      if (state === 'hover') {
        const pt = await page.getByTestId('edge-hit-1->14').evaluate(p => {
          const pos = p.getPointAtLength(16).matrixTransform(p.getScreenCTM())
          return { x: pos.x, y: pos.y }
        })
        await page.mouse.move(pt.x, pt.y)
        await page.locator('[data-testid="edge-label-2->13"]:not([opacity="1"])').waitFor({ state: 'attached', timeout: 4000 })
        if (await page.getByTestId('edge-label-1->14').getAttribute('opacity') !== '1') throw new Error('hover missed the intended curve')
      }
      for (const theme of ['light', 'dark']) {
        await page.evaluate(dark => document.documentElement.classList.toggle('dark', dark), theme === 'dark')
        // A stitched element screenshot would stamp the fixed mobile navigation over row 9.
        if (mobile) {
          await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }))
          await page.screenshot({ path: path.join(screenshotDir, `topolane-${width}-viewport-${theme}.png`), animations: 'disabled' })
        }
        await graph.screenshot({
          path: path.join(screenshotDir, `topolane-${width}-${state}-${theme}.png`),
          animations: 'disabled',
          style: mobile ? 'header.sticky, nav.fixed { visibility: hidden !important }' : '',
        })
      }
    }
    if (!mobile) await graph.evaluate(el => el.scrollIntoView({ block: 'start' }))
    if (mobile) {
      await shot('list')
      continue
    }
    await shot('panels')
    await page.getByRole('switch', { name: '显示访客来源' }).click()
    await page.getByRole('switch', { name: '显示目的服务' }).click()
    await page.getByTestId('source-user-1').waitFor({ state: 'hidden' })
    await shot('graph')
    await shot('hover')
    await page.getByTestId('server-card-8').click({ position: { x: 20, y: 12 } })
    await page.getByTestId('topology-detail-panel').waitFor({ state: 'visible' })
    await shot('selected')
    for (const key of ['3->8', '8->12', '8->15']) {
      if (await page.getByTestId(`edge-label-${key}`).getAttribute('opacity') !== '1') throw new Error(`relay lost ${key}`)
    }
    await page.keyboard.press('Escape')
    await page.getByTestId('topology-detail-panel').waitFor({ state: 'hidden' })
    await page.keyboard.press('Tab')
    await page.getByTestId('edge-label-3->8').focus()
    await page.locator('[data-testid="edge-label-2->13"]:not([opacity="1"])').waitFor({ state: 'attached', timeout: 4000 })
    if (await page.getByTestId('edge-label-8->12').getAttribute('opacity') !== '1') throw new Error('keyboard focus lost downstream link')
  }
}
