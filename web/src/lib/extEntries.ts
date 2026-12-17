export interface NftablesForwardParams {
  extPort: number
  previousExtPort?: number
  targetAddress: string
  targetRelayAddress?: string
  targetReportedIPv4?: string
  targetReportedIPv6?: string
  targetListenPort: number
  targetPublicPort?: number
  network: string
  portSpan?: number
  isForwardTarget?: boolean
}

export interface NftablesForwardResult {
  script: string
  targetAddr: string
  addressUncertain: boolean
  addressHint: string
  publicPortNote: string
}

function stripBrackets(raw: string): string {
  return raw.trim().replace(/^\[|\]$/g, '')
}

export function isIPv4Literal(raw: string): boolean {
  const s = stripBrackets(raw)
  const parts = s.split('.')
  if (parts.length !== 4) return false
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false
    if (p.length > 1 && p.startsWith('0')) return false
    const n = Number(p)
    if (n < 0 || n > 255) return false
  }
  return true
}

export function isIPv6Literal(raw: string): boolean {
  const s = stripBrackets(raw)
  if (!s.includes(':')) return false
  if (s.includes('%')) return false
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return false
  const doubleColonParts = s.split('::')
  if (doubleColonParts.length > 2) return false
  return true
}

export function isIPLiteral(raw: string): boolean {
  return isIPv4Literal(raw) || isIPv6Literal(raw)
}

function formatNftDest(addr: string, port: number): string {
  return isIPv6Literal(addr) ? `[${addr}]:${port}` : `${addr}:${port}`
}

export function normalizeNetworks(network: string): ('tcp' | 'udp')[] {
  const n = (network || 'tcp').toLowerCase().trim()
  if (n === 'udp') return ['udp']
  if (n === 'tcp+udp' || n === 'tcp_udp') return ['tcp', 'udp']
  return ['tcp']
}

export function buildNftablesForwardScript(params: NftablesForwardParams): NftablesForwardResult {
  const relayAddr = stripBrackets(params.targetRelayAddress ?? '')
  const pubAddr = stripBrackets(params.targetAddress ?? '')
  const repV4 = stripBrackets(params.targetReportedIPv4 ?? '')
  const repV6 = stripBrackets(params.targetReportedIPv6 ?? '')

  let targetAddr = '<目标服务器IP>'
  let addressUncertain = false
  let addressHint = ''

  if (relayAddr) {
    if (isIPLiteral(relayAddr)) {
      targetAddr = relayAddr
    } else {
      // 中转专用地址为域名：不得悄悄回落到服务器公网 IP，使用占位符并注明该域名
      addressUncertain = true
      addressHint = `中转专用地址为域名（${relayAddr}），请先解析为实际 IP 后替换 <目标服务器IP> 再执行。`
    }
  } else if (pubAddr && isIPLiteral(pubAddr)) {
    targetAddr = pubAddr
  } else if (repV4 && isIPv4Literal(repV4)) {
    targetAddr = repV4
    addressHint = pubAddr
      ? `目标服务器填写的是域名（${pubAddr}），命令使用 Agent 检测到的公网 IP（${repV4}），请核对。`
      : `目标服务器未填写 IP，命令使用 Agent 检测到的公网 IP（${repV4}），请核对。`
  } else if (repV6 && isIPv6Literal(repV6)) {
    targetAddr = repV6
    addressHint = pubAddr
      ? `目标服务器填写的是域名（${pubAddr}），命令使用 Agent 检测到的公网 IP（${repV6}），请核对。`
      : `目标服务器未填写 IP，命令使用 Agent 检测到的公网 IP（${repV6}），请核对。`
  } else {
    addressUncertain = true
    addressHint = pubAddr
      ? `目标服务器填写的是域名（${pubAddr}）且尚未检测到公网 IP，请先解析该域名并替换 <目标服务器IP> 后再执行。`
      : '目标服务器地址未配置，请先将 <目标服务器IP> 替换为实际 IP 后再执行。'
  }

  const span = Math.max(1, params.portSpan ?? 1)
  const extPort = params.extPort > 0 ? params.extPort : 30001
  const targetPort = params.targetListenPort > 0 ? params.targetListenPort : 443
  const protos = normalizeNetworks(params.network)
  const family = isIPv6Literal(targetAddr) ? 'ip6' : 'ip'
  const tableName = `zproxy_ext_${extPort}`

  const targetKindLabel = params.isForwardTarget ? '转发' : '入站'
  const publicPortNote =
    params.targetPublicPort &&
    params.targetPublicPort > 0 &&
    params.targetPublicPort !== targetPort
      ? `如外部服务器只能通过该${targetKindLabel}的对外端口访问，请将目标端口 ${targetPort} 替换为 ${params.targetPublicPort}。`
      : ''

  const lines: string[] = [
    '# 请先核对目标服务器地址与端口后再在外部服务器上执行',
    family === 'ip6'
      ? '# 需要开启内核 IPv6 转发：sysctl -w net.ipv6.conf.all.forwarding=1'
      : '# 需要开启内核 IPv4 转发：sysctl -w net.ipv4.ip_forward=1',
    `# 本命令会新建独立的 nftables 表（${family} ${tableName}），不影响已有规则`,
  ]
  if (addressHint) {
    lines.push(`# 注意：${addressHint}`)
  }
  if (publicPortNote) {
    lines.push(`# 提示：${publicPortNote}`)
  }
  if (
    params.previousExtPort &&
    params.previousExtPort > 0 &&
    params.previousExtPort !== extPort
  ) {
    lines.push(
      `# 提示：外部端口已变更，如外部服务器曾执行过旧端口规则，请先删除旧表：nft delete table ${family} zproxy_ext_${params.previousExtPort}`,
    )
  }

  lines.push(
    family === 'ip6'
      ? 'sysctl -w net.ipv6.conf.all.forwarding=1'
      : 'sysctl -w net.ipv4.ip_forward=1',
    `nft delete table ${family} ${tableName} 2>/dev/null || true`,
    `nft -f - <<'EOF'`,
    `table ${family} ${tableName} {`,
    `  chain prerouting {`,
    `    type nat hook prerouting priority dstnat; policy accept;`,
  )

  if (span === 1) {
    for (const proto of protos) {
      lines.push(`    ${proto} dport ${extPort} dnat to ${formatNftDest(targetAddr, targetPort)}`)
    }
  } else {
    // 端口段逐端口映射，避免区间转发打乱用户端口对应关系
    for (const proto of protos) {
      for (let i = 0; i < span; i++) {
        lines.push(
          `    ${proto} dport ${extPort + i} dnat to ${formatNftDest(targetAddr, targetPort + i)}`,
        )
      }
    }
  }

  lines.push(
    `  }`,
    `  chain postrouting {`,
    `    type nat hook postrouting priority srcnat; policy accept;`,
  )
  if (span === 1) {
    for (const proto of protos) {
      lines.push(
        `    ${family} daddr ${targetAddr} ${proto} dport ${targetPort} masquerade`,
      )
    }
  } else {
    for (const proto of protos) {
      lines.push(
        `    ${family} daddr ${targetAddr} ${proto} dport ${targetPort}-${targetPort + span - 1} masquerade`,
      )
    }
  }
  lines.push(`  }`, `}`, `EOF`)

  return {
    script: lines.join('\n'),
    targetAddr,
    addressUncertain,
    addressHint,
    publicPortNote,
  }
}

export function formatPortDisplay(port: number, span?: number): string {
  const s = Math.max(1, span ?? 1)
  if (port <= 0) return '-'
  return s > 1 ? `${port}-${port + s - 1}` : String(port)
}

export function formatExtHostPort(host: string, port: number, span?: number): string {
  const h = (host || '').trim()
  const hostPart = h.includes(':') && !h.startsWith('[') ? `[${h}]` : h || '<外部地址>'
  return `${hostPart}:${formatPortDisplay(port, span)}`
}

export interface ExtEntryPathLike {
  host: string
  port: number
  port_span?: number
  user_id?: number | null
  user_name?: string
  user_port?: number
  forward_id?: number | null
  target_node_name?: string
  target_listen_port?: number
  landing_node_name?: string
  landing_inbound_port?: number
  landing_inbound_port_end?: number
  chain?: Array<{ node_name?: string; port?: number; port_end?: number }>
}

/** 根据落地入站起始端口与某用户的落地端口，换算到直接目标（入站或中转转发）上的单端口及对外映射端口。 */
export function computeUserTargetPorts(params: {
  landingPortStart: number
  userPort: number
  directListenPort: number
  directPublicPort?: number
}): { offset: number; listenPort: number; publicPort: number } {
  const offset =
    params.landingPortStart > 0 && params.userPort >= params.landingPortStart
      ? params.userPort - params.landingPortStart
      : 0
  const listenPort = params.directListenPort > 0 ? params.directListenPort + offset : params.userPort
  const publicPort =
    params.directPublicPort && params.directPublicPort > 0
      ? params.directPublicPort + offset
      : 0
  return { offset, listenPort, publicPort }
}

export function formatExtEntryPath(e: ExtEntryPathLike): string {
  const isUserBound = Boolean(e.user_id && e.user_id > 0)
  const span = isUserBound ? 1 : Math.max(1, e.port_span ?? 1)
  const extPart = `外部 ${formatExtHostPort(e.host, e.port, span)}`
  const userOffset =
    isUserBound &&
    e.user_port &&
    e.user_port > 0 &&
    e.landing_inbound_port &&
    e.landing_inbound_port > 0 &&
    e.user_port >= e.landing_inbound_port
      ? e.user_port - e.landing_inbound_port
      : 0

  const landingPort =
    isUserBound && e.user_port && e.user_port > 0
      ? String(e.user_port)
      : e.landing_inbound_port_end &&
          e.landing_inbound_port &&
          e.landing_inbound_port_end > e.landing_inbound_port
        ? `${e.landing_inbound_port}-${e.landing_inbound_port_end}`
        : String(e.landing_inbound_port || e.target_listen_port || '-')

  if (e.forward_id && e.forward_id > 0) {
    const hops = e.chain && e.chain.length > 0 ? e.chain : []
    const hopParts =
      hops.length > 0
        ? hops.map((h) => {
            const isRange = Boolean(h.port_end && h.port && h.port_end > h.port)
            const p =
              isUserBound && isRange && h.port
                ? String(h.port + userOffset)
                : isRange
                  ? `${h.port}-${h.port_end}`
                  : String(h.port || '-')
            return `${h.node_name || '中转'} 中转:${p}`
          })
        : [`${e.target_node_name || '中转'} 中转:${formatPortDisplay(e.target_listen_port ?? 0, span)}`]
    const landingPart = `${e.landing_node_name || '落地'} 落地:${landingPort}`
    return `${extPart} → ${hopParts.join(' → ')} → ${landingPart}`
  }

  const directPort =
    isUserBound && e.user_port && e.user_port > 0
      ? e.user_port
      : (e.target_listen_port ?? e.landing_inbound_port ?? 0)
  return `${extPart} → ${e.target_node_name || '本机'} ${formatPortDisplay(directPort, span)}`
}
