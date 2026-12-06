export function getBasePath(): string {
  const pathname = new URL(document.baseURI).pathname
  if (!pathname || pathname === '/') return '/'
  return pathname.replace(/\/+$/, '')
}

export function apiURL(path: string): string {
  const clean = path.replace(/^\/+/, '')
  return new URL(clean, document.baseURI).toString()
}

export class ApiError extends Error {
  status: number
  code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

type UnauthorizedHandler = () => void
let onUnauthorized: UnauthorizedHandler | null = null

export function setUnauthorizedHandler(fn: UnauthorizedHandler | null) {
  onUnauthorized = fn
}

async function request<T>(
  path: string,
  options: RequestInit & { skipAuthRedirect?: boolean } = {},
): Promise<T> {
  const { skipAuthRedirect, headers: initHeaders, ...rest } = options
  const headers = new Headers(initHeaders)
  const method = (rest.method ?? 'GET').toUpperCase()
  if ((method === 'POST' || method === 'PUT' || method === 'DELETE') && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(apiURL(path), {
    ...rest,
    method,
    headers,
    credentials: 'include',
  })

  if (res.status === 401 && !skipAuthRedirect) {
    onUnauthorized?.()
  }

  const text = await res.text()
  let parsed: unknown = null
  if (text) {
    try {
      parsed = JSON.parse(text)
    } catch {
      parsed = null
    }
  }

  if (!res.ok) {
    const errObj =
      parsed && typeof parsed === 'object' && 'error' in parsed
        ? (parsed as { error?: { code?: string; message?: string } }).error
        : undefined
    throw new ApiError(
      res.status,
      errObj?.code ?? 'http_error',
      errObj?.message ?? (res.statusText || `HTTP ${res.status}`),
    )
  }

  return parsed as T
}

// ---------- Types ----------

export interface AdminUser {
  id: number
  username: string
}

export interface SysInfo {
  hostname?: string
  os?: string
  kernel?: string
  arch?: string
  cpu_model?: string
  cpu_cores?: number
  mem_total?: number
  disk_total?: number
  boot_time?: number
}

export interface Heartbeat {
  time: number
  revision: number
  cpu_pct: number
  load1: number
  load5: number
  load15: number
  mem_used: number
  mem_total: number
  disk_used: number
  disk_total: number
  net_rx_bps: number
  net_tx_bps: number
  net_rx_total: number
  net_tx_total: number
  uptime: number
  proxy_conns: number
}

export interface InboundError {
  tag: string
  error: string
}

export interface ConfigResult {
  revision: number
  ok: boolean
  errors?: InboundError[]
}

export interface NodeItem {
  id: number
  name: string
  address: string
  enabled: boolean
  online: boolean
  agent_version: string
  sysinfo: SysInfo
  last_seen_at: number
  revision: number
  applied_rev: number
  sort: number
  created_at: number
  updated_at: number
  status: Heartbeat | null
}

export interface CreateNodeResponse {
  node: NodeItem
  token: string
  install_command: string
}

export interface ResetTokenResponse {
  token: string
  install_command: string
}

export interface NodeStatusResponse {
  online: boolean
  heartbeat: Heartbeat | null
  config_result: ConfigResult | null
}

export interface AuditLogItem {
  id: number
  actor: string
  action: string
  target: string
  detail: Record<string, unknown>
  ip: string
  created_at: number
}

// ---------- API Methods ----------

export const api = {
  login(username: string, password: string) {
    return request<{ user: AdminUser }>('api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
      skipAuthRedirect: true,
    })
  },
  logout() {
    return request<{ ok: boolean }>('api/auth/logout', {
      method: 'POST',
      body: JSON.stringify({}),
    })
  },
  me(skipAuthRedirect = false) {
    return request<AdminUser>('api/auth/me', { skipAuthRedirect })
  },
  changePassword(oldPassword: string, newPassword: string) {
    return request<{ ok: boolean }>('api/auth/password', {
      method: 'PUT',
      body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
    })
  },
  listNodes() {
    return request<{ nodes: NodeItem[] }>('api/nodes')
  },
  getNode(id: number) {
    return request<NodeItem>(`api/nodes/${id}`)
  },
  createNode(name: string, address: string) {
    return request<CreateNodeResponse>('api/nodes', {
      method: 'POST',
      body: JSON.stringify({ name, address }),
    })
  },
  updateNode(id: number, data: { name?: string; address?: string; enabled?: boolean; sort?: number }) {
    return request<NodeItem>(`api/nodes/${id}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    })
  },
  deleteNode(id: number) {
    return request<{ ok: boolean }>(`api/nodes/${id}`, {
      method: 'DELETE',
      body: JSON.stringify({}),
    })
  },
  resetNodeToken(id: number) {
    return request<ResetTokenResponse>(`api/nodes/${id}/token`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
  },
  getNodeStatus(id: number) {
    return request<NodeStatusResponse>(`api/nodes/${id}/status`)
  },
  listAuditLogs(limit = 50, beforeId?: number) {
    const params = new URLSearchParams({ limit: String(limit) })
    if (beforeId && beforeId > 0) {
      params.set('before_id', String(beforeId))
    }
    return request<{ logs: AuditLogItem[] }>(`api/audit-logs?${params.toString()}`)
  },
}
