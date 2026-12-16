import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import {
  Activity,
  ArrowLeftRight,
  FileText,
  Gauge,
  GitBranch,
  GitFork,
  History,
  Inbox,
  LayoutGrid,
  ListTree,
  Network,
  Package,
  Search,
  Server,
  Settings,
  ShieldBan,
  ShieldCheck,
  Users,
} from 'lucide-react'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { Input } from '@/components/ui/input'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'

interface CmdItem {
  id: string
  label: string
  sub: string
  group: string
  icon: typeof LayoutGrid
  to: string
  search?: Record<string, string>
}

const STATIC_PAGES: CmdItem[] = [
  { id: 'p-dash', label: '概览仪表盘', sub: '/', group: '页面', icon: LayoutGrid, to: '/' },
  { id: 'p-traffic', label: '流量明细', sub: '/traffic', group: '页面', icon: Activity, to: '/traffic' },
  { id: 'p-conns', label: '实时连接', sub: '/connections', group: '页面', icon: GitFork, to: '/connections' },
  { id: 'p-probes', label: '线路质量', sub: '/probes', group: '页面', icon: Gauge, to: '/probes' },
  { id: 'p-topology', label: '网络拓扑', sub: '/topology', group: '页面', icon: Network, to: '/topology' },
  { id: 'p-nodes', label: '服务器管理', sub: '/nodes', group: '页面', icon: Server, to: '/nodes' },
  { id: 'p-users', label: '用户管理', sub: '/users', group: '页面', icon: Users, to: '/users' },
  { id: 'p-plans', label: '套餐管理', sub: '/plans', group: '页面', icon: Package, to: '/plans' },
  { id: 'p-sub-nodes', label: '订阅节点', sub: '/sub-nodes', group: '页面', icon: ListTree, to: '/sub-nodes' },
  { id: 'p-inbounds', label: '入站配置', sub: '/inbounds', group: '页面', icon: Inbox, to: '/inbounds' },
  { id: 'p-forwards', label: '端口转发', sub: '/forwards', group: '页面', icon: ArrowLeftRight, to: '/forwards' },
  { id: 'p-certs', label: '证书管理', sub: '/certificates', group: '页面', icon: ShieldCheck, to: '/certificates' },
  { id: 'p-routing', label: '出站与分流', sub: '/routing', group: '页面', icon: GitBranch, to: '/routing' },
  { id: 'p-access-rules', label: '访问规则', sub: '/access-rules', group: '页面', icon: ShieldBan, to: '/access-rules' },
  { id: 'p-logs', label: '日志中心', sub: '/logs', group: '页面', icon: FileText, to: '/logs' },
  { id: 'p-history', label: '变更历史', sub: '/history', group: '页面', icon: History, to: '/history' },
  { id: 'p-settings', label: '系统设置 · 基础与访问', sub: '/settings', group: '设置', icon: Settings, to: '/settings' },
  { id: 'p-settings-sub', label: '系统设置 · 订阅与安全', sub: '/settings?tab=subscription', group: '设置', icon: Settings, to: '/settings', search: { tab: 'subscription' } },
  { id: 'p-settings-sec', label: '系统设置 · 管理员安全', sub: '/settings?tab=security', group: '设置', icon: Settings, to: '/settings', search: { tab: 'security' } },
  { id: 'p-settings-alerts', label: '系统设置 · 通知告警', sub: '/settings?tab=alerts', group: '设置', icon: Settings, to: '/settings', search: { tab: 'alerts' } },
  { id: 'p-settings-nodes', label: '系统设置 · 服务器与数据', sub: '/settings?tab=nodes', group: '设置', icon: Settings, to: '/settings', search: { tab: 'nodes' } },
  { id: 'p-settings-backup', label: '系统设置 · 备份与关于', sub: '/settings?tab=backup', group: '设置', icon: Settings, to: '/settings', search: { tab: 'backup' } },
]

export function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const [query, setQuery] = useState('')
  const [activeIdx, setActiveIdx] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const navigate = useNavigate()
  const { data: nodes = [] } = useNodes()
  const { data: usersRes } = useUsers()
  const users = useMemo(() => usersRes?.users ?? [], [usersRes?.users])

  useEffect(() => {
    if (open) {
      setQuery('')
      setActiveIdx(0)
      setTimeout(() => inputRef.current?.focus(), 20)
    }
  }, [open])

  const items = useMemo<CmdItem[]>(() => {
    const nodeItems: CmdItem[] = nodes.map((n) => ({
      id: `n-${n.id}`,
      label: `服务器 · ${n.name}`,
      sub: n.address,
      group: '服务器',
      icon: Server,
      to: `/nodes/${n.id}`,
    }))
    const userItems: CmdItem[] = users.map((u) => ({
      id: `u-${u.id}`,
      label: `用户 · ${u.name}`,
      sub: u.note || `ID #${u.id}`,
      group: '用户',
      icon: Users,
      to: `/users/${u.id}`,
    }))
    const all = [...STATIC_PAGES, ...nodeItems, ...userItems]
    const q = query.trim().toLowerCase()
    if (!q) return all
    return all.filter((i) => `${i.label} ${i.sub} ${i.group}`.toLowerCase().includes(q))
  }, [nodes, users, query])

  const safeActiveIdx = items.length > 0 ? Math.min(activeIdx, items.length - 1) : -1

  useEffect(() => {
    if (!open || safeActiveIdx < 0) return
    const btn = listRef.current?.querySelector<HTMLButtonElement>(`[data-cmd-idx="${safeActiveIdx}"]`)
    btn?.scrollIntoView({ block: 'nearest' })
  }, [open, safeActiveIdx])

  const selectItem = (item: CmdItem) => {
    onOpenChange(false)
    void navigate({
      to: item.to as '/',
      ...(item.search ? { search: item.search as never } : {}),
    })
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="快速跳转">
      <div className="relative">
        <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
        <Input
          ref={inputRef}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value)
            setActiveIdx(0)
          }}
          onKeyDown={(e) => {
            if (items.length === 0) return
            if (e.key === 'ArrowDown') {
              e.preventDefault()
              setActiveIdx((i) => (i + 1) % items.length)
            } else if (e.key === 'ArrowUp') {
              e.preventDefault()
              setActiveIdx((i) => (i - 1 + items.length) % items.length)
            } else if (e.key === 'Enter') {
              e.preventDefault()
              const target = items[safeActiveIdx]
              if (target) selectItem(target)
            }
          }}
          placeholder="搜索页面、服务器或用户..."
          className="pl-8"
        />
      </div>
      <div ref={listRef} role="listbox" aria-label="快捷跳转列表" className="mt-3 flex max-h-[320px] flex-col gap-0.5 overflow-y-auto">
        {items.length === 0 ? (
          <EmptyState compact title="未找到匹配项" />
        ) : (
          items.map((item, idx) => {
            const Icon = item.icon
            const isActive = idx === safeActiveIdx
            return (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={isActive}
                data-cmd-idx={idx}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => selectItem(item)}
                className={`flex w-full items-center justify-between gap-3 rounded-[6px] px-3 py-2 text-left text-[13px] text-foreground transition-colors cursor-pointer ${
                  isActive ? 'bg-accent' : 'hover:bg-accent'
                }`}
              >
                <span className="inline-flex min-w-0 items-center gap-2.5">
                  <Icon className="size-4 shrink-0 text-muted-foreground" />
                  <span className="truncate font-medium">{item.label}</span>
                </span>
                <span className="tabular-mono shrink-0 text-[12px] text-muted-foreground">
                  {item.sub}
                </span>
              </button>
            )
          })
        )}
      </div>
    </Dialog>
  )
}
