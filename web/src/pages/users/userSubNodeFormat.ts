export interface UserSubNodeLike {
  id: number
  kind: 'direct' | 'relay' | 'external'
  inbound_id: number
  sort?: number
  display_name?: string
  default_name?: string
  inbound_name?: string
  inbound_tag?: string
  node_id?: number
  node_name?: string
  node_address?: string
  inbound_port?: number
  relay_node_id?: number
  relay_node_name?: string
  relay_node_address?: string
  forward_port?: number
  ext_entry_name?: string
  ext_entry_host?: string
  ext_entry_port?: number
  ext_entry_target_forward_id?: number | null
  user_port?: number
  mapped_port?: number
}

export interface FormattedUserSubNodeEndpoint {
  endpoint: string
  copyable: boolean
  portModeLabel: '专属端口' | '共用端口'
}

/** 订阅显示名称：优先 display_name，依次回退 default_name、inbound_name、inbound_tag、#inbound_id */
export function formatUserSubNodeDisplayName(sn: UserSubNodeLike): string {
  const candidates = [sn.display_name, sn.default_name, sn.inbound_name, sn.inbound_tag]
  for (const c of candidates) {
    const t = c?.trim()
    if (t) return t
  }
  return `#${sn.inbound_id}`
}

/** 左侧第二行路径：直连显示服务器名；中转显示「中转服务器 → 落地服务器」；外部显示完整入口路径 */
export function formatUserSubNodeRoute(sn: UserSubNodeLike): string {
  const landing = sn.node_name?.trim() || (sn.node_id && sn.node_id > 0 ? `服务器 #${sn.node_id}` : '—')
  if (sn.kind === 'external') {
    const extLabel = sn.ext_entry_name?.trim() || '外部入口'
    if (sn.ext_entry_target_forward_id) {
      const relay =
        sn.relay_node_name?.trim() ||
        (sn.relay_node_id && sn.relay_node_id > 0 ? `服务器 #${sn.relay_node_id}` : '中转')
      return `${extLabel} → ${relay} → ${landing}`
    }
    return `${extLabel} → ${landing}`
  }
  if (sn.kind === 'relay') {
    const relay =
      sn.relay_node_name?.trim() ||
      (sn.relay_node_id && sn.relay_node_id > 0 ? `服务器 #${sn.relay_node_id}` : '—')
    return `${relay} → ${landing}`
  }
  return landing
}

/** IPv6 地址自动加方括号，地址缺失返回空字符串 */
function formatAddressHost(rawHost: string | undefined): string {
  const host = rawHost?.trim() ?? ''
  if (!host || host === '-') return ''
  if (host.includes(':') && !host.startsWith('[')) {
    return `[${host}]`
  }
  return host
}

/** 右侧连接地址与端口模式格式化（端口取值逻辑与后端一致；地址缺失返回「—」，绝不出现「-:30000」） */
export function formatUserSubNodeEndpoint(sn: UserSubNodeLike): FormattedUserSubNodeEndpoint {
  const userPort = sn.user_port ?? 0
  const mappedPort = sn.mapped_port ?? 0
  const portModeLabel: '专属端口' | '共用端口' =
    userPort > 0 || mappedPort > 0 ? '专属端口' : '共用端口'

  if (sn.kind === 'external') {
    const host = formatAddressHost(sn.ext_entry_host)
    const port = mappedPort > 0 ? mappedPort : (sn.ext_entry_port ?? 0)
    if (!host || port <= 0) {
      return { endpoint: '—', copyable: false, portModeLabel }
    }
    return { endpoint: `${host}:${port}`, copyable: true, portModeLabel }
  }

  if (sn.kind === 'relay') {
    const host = formatAddressHost(sn.relay_node_address)
    const port = mappedPort > 0 ? mappedPort : (sn.forward_port ?? 0)
    if (!host || port <= 0) {
      return { endpoint: '—', copyable: false, portModeLabel }
    }
    return { endpoint: `${host}:${port}`, copyable: true, portModeLabel }
  }

  const host = formatAddressHost(sn.node_address)
  if (!host) {
    return { endpoint: '—', copyable: false, portModeLabel }
  }
  if (userPort > 0) {
    return { endpoint: `${host}:${userPort}`, copyable: true, portModeLabel }
  }
  const inboundPort = sn.inbound_port ?? 0
  if (inboundPort > 0) {
    return { endpoint: `${host}:${inboundPort}`, copyable: true, portModeLabel }
  }
  return { endpoint: `${host}:范围`, copyable: false, portModeLabel }
}

/** 按「订阅节点」页全局顺序排序（sort ASC, id ASC） */
export function sortUserSubNodes<T extends Pick<UserSubNodeLike, 'id' | 'sort'>>(nodes: readonly T[]): T[] {
  return [...nodes].sort((a, b) => {
    const sa = a.sort ?? 0
    const sb = b.sort ?? 0
    if (sa !== sb) return sa - sb
    return a.id - b.id
  })
}
