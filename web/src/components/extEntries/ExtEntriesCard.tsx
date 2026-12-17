import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Check, Copy, Terminal } from 'lucide-react'
import { toast } from 'sonner'
import type { ExtEntry } from '@/api/extEntries'
import {
  buildNftablesForwardScript,
  formatExtEntryPath,
  formatExtHostPort,
} from '@/lib/extEntries'
import { copyText } from '@/lib/clipboard'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

export function ExtEntriesCard({
  entries,
  loading,
}: {
  entries: ExtEntry[]
  loading: boolean
}) {
  const [cmdEntry, setCmdEntry] = useState<ExtEntry | null>(null)
  const [copiedCmd, setCopiedCmd] = useState(false)

  // 没有外部入口时整张卡片不显示（修改统一在详情页「编辑」弹窗中进行）
  if (!loading && entries.length === 0) {
    return null
  }

  const cmdInfo = cmdEntry
    ? buildNftablesForwardScript({
        extPort: cmdEntry.port,
        targetAddress: cmdEntry.target_node_address,
        targetRelayAddress: cmdEntry.target_node_relay_address,
        targetReportedIPv4: cmdEntry.target_node_reported_ipv4,
        targetReportedIPv6: cmdEntry.target_node_reported_ipv6,
        targetListenPort: cmdEntry.target_listen_port,
        targetPublicPort: cmdEntry.target_public_port,
        network: cmdEntry.target_network,
        portSpan: cmdEntry.user_id ? 1 : cmdEntry.port_span,
        isForwardTarget: Boolean(cmdEntry.forward_id),
      })
    : null

  async function handleCopyCmd() {
    if (!cmdInfo) return
    const ok = await copyText(cmdInfo.script)
    if (ok) {
      setCopiedCmd(true)
      toast.success('已复制 nftables 转发命令')
      setTimeout(() => setCopiedCmd(false), 1800)
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <>
      <Card data-testid="ext-entries-readonly-card">
        <CardHeader>
          <div>
            <CardTitle>外部入口（{entries.length}）</CardTitle>
            <CardDescription>
              无 Agent 外部转发入口（在「编辑」中新增、修改或删除），每个外部入口会生成一条额外的订阅节点
            </CardDescription>
          </div>
        </CardHeader>

        {loading ? (
          <CardContent className="flex flex-col gap-2">
            <Skeleton className="h-10 w-full" />
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>名称</TableHead>
                    <TableHead>外部地址:端口</TableHead>
                    <TableHead>访问路径</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>订阅节点</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {entries.map((entry) => (
                    <TableRow key={entry.id}>
                      <TableCell className="whitespace-nowrap font-medium">
                        <div className="flex flex-col gap-0.5">
                          <div className="flex items-center gap-1.5">
                            <span>{entry.name}</span>
                            {entry.user_id && (
                              <Badge variant="default" className="px-1.5 py-0 text-[10px]">
                                仅 {entry.user_name || `用户 #${entry.user_id}`}
                              </Badge>
                            )}
                            {entry.user_port_unassigned && (
                              <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                                用户端口未分配
                              </Badge>
                            )}
                          </div>
                          {entry.remark && (
                            <span className="text-[11px] font-normal text-muted-foreground">
                              {entry.remark}
                            </span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap tabular-mono text-[13px]">
                        {formatExtHostPort(entry.host, entry.port, entry.user_id ? 1 : entry.port_span)}
                      </TableCell>
                      <TableCell
                        className="max-w-[320px] truncate text-[12px] text-muted-foreground"
                        title={formatExtEntryPath(entry)}
                      >
                        {formatExtEntryPath(entry)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {!entry.enabled ? (
                          <Badge variant="default" className="gap-1.5">
                            <StatusDot variant="muted" />
                            已停用
                          </Badge>
                        ) : !entry.effective_enabled ? (
                          <Badge variant="warning" className="gap-1.5">
                            <StatusDot variant="warning" />
                            目标已停用
                          </Badge>
                        ) : (
                          <Badge variant="success" className="gap-1.5">
                            <StatusDot variant="success" />
                            启用
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-[12px]">
                        {entry.sub_node_id > 0 ? (
                          <Link to="/sub-nodes" className="text-primary-ink hover:underline">
                            订阅节点 #{entry.sub_node_id}
                          </Link>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-right">
                        <Button
                          size="xs"
                          variant="outline"
                          aria-label={`查看 ${entry.name} 转发命令`}
                          onClick={() => {
                            setCopiedCmd(false)
                            setCmdEntry(entry)
                          }}
                        >
                          <Terminal className="size-3.5" />
                          查看转发命令
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>

            <div className="flex flex-col gap-2.5 p-4 pt-0 md:hidden">
              {entries.map((entry) => (
                <div
                  key={entry.id}
                  className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate text-[13.5px] font-semibold text-foreground">
                          {entry.name}
                        </span>
                        {entry.user_id && (
                          <Badge variant="default" className="px-1.5 py-0 text-[10px]">
                            仅 {entry.user_name || `用户 #${entry.user_id}`}
                          </Badge>
                        )}
                        {entry.user_port_unassigned && (
                          <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                            用户端口未分配
                          </Badge>
                        )}
                      </div>
                      <div className="mt-0.5 break-all tabular-mono text-[12.5px] text-foreground-secondary">
                        {formatExtHostPort(entry.host, entry.port, entry.user_id ? 1 : entry.port_span)}
                      </div>
                    </div>
                    {!entry.enabled ? (
                      <Badge variant="default" className="shrink-0 gap-1.5">
                        <StatusDot variant="muted" />
                        已停用
                      </Badge>
                    ) : !entry.effective_enabled ? (
                      <Badge variant="warning" className="shrink-0 gap-1.5">
                        <StatusDot variant="warning" />
                        目标已停用
                      </Badge>
                    ) : (
                      <Badge variant="success" className="shrink-0 gap-1.5">
                        <StatusDot variant="success" />
                        启用
                      </Badge>
                    )}
                  </div>

                  <div className="break-all text-[12px] text-muted-foreground">
                    {formatExtEntryPath(entry)}
                  </div>

                  {entry.remark && (
                    <div className="text-[11.5px] text-muted-foreground">{entry.remark}</div>
                  )}

                  <div className="flex items-center justify-between gap-2 border-t border-border pt-2">
                    {entry.sub_node_id > 0 ? (
                      <Link to="/sub-nodes" className="text-[12px] text-primary-ink hover:underline">
                        订阅节点 #{entry.sub_node_id}
                      </Link>
                    ) : (
                      <span className="text-[12px] text-muted-foreground">—</span>
                    )}
                    <Button
                      size="xs"
                      variant="outline"
                      aria-label={`查看 ${entry.name} 转发命令`}
                      onClick={() => {
                        setCopiedCmd(false)
                        setCmdEntry(entry)
                      }}
                    >
                      <Terminal className="size-3.5" />
                      查看转发命令
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </Card>

      <Dialog
        open={Boolean(cmdEntry)}
        onOpenChange={(o) => {
          if (!o) setCmdEntry(null)
        }}
        title={cmdEntry ? `转发命令 · ${cmdEntry.name}` : '转发命令'}
        description="在外部转发服务器上以 root 身份执行以下命令，将流量转发至目标服务器。"
        wide
        footer={
          <>
            <Button type="button" variant="outline" onClick={() => void handleCopyCmd()}>
              {copiedCmd ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
              {copiedCmd ? '已复制' : '复制命令'}
            </Button>
            <Button type="button" variant="default" onClick={() => setCmdEntry(null)}>
              关闭
            </Button>
          </>
        }
      >
        {cmdEntry && cmdInfo && (
          <div className="flex flex-col gap-3">
            <div className="rounded-lg border border-border bg-muted/50 px-3 py-2 text-[12px] text-foreground-secondary">
              <div className="font-medium text-foreground">访问路径</div>
              <div className="mt-0.5 break-all tabular-mono">{formatExtEntryPath(cmdEntry)}</div>
            </div>
            {cmdInfo.addressHint && (
              <p className="text-[12px] text-warning">{cmdInfo.addressHint}</p>
            )}
            {cmdInfo.publicPortNote && (
              <p className="text-[12px] text-muted-foreground">{cmdInfo.publicPortNote}</p>
            )}
            <pre className="max-h-80 overflow-auto rounded-lg border border-border bg-muted/40 p-3 tabular-mono text-[11.5px] leading-relaxed text-foreground">
              {cmdInfo.script}
            </pre>
          </div>
        )}
      </Dialog>
    </>
  )
}
