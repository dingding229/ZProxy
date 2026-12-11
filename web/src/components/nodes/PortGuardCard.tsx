import { useState } from 'react'
import {
  AlertTriangle,
  Pencil,
  PowerOff,
  RefreshCw,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { toast } from 'sonner'
import type { NodeItem } from '@/api/nodes'
import {
  formatPortGuardReason,
  formatPortGuardStateLabel,
  useNodePortGuard,
  useUpdateNodePortGuard,
} from '@/api/portGuard'
import { IpWithGeo } from '@/components/IpWithGeo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { CopyButton } from '@/components/ui/copy-button'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { fmtTime } from '@/lib/format'
import { PortGuardWizardDialog } from './PortGuardWizardDialog'

const SOURCE_LABEL: Record<string, string> = {
  zproxy: 'ZProxy',
  ssh: 'SSH',
  custom: '自定义',
}

const EMERGENCY_CMD = 'zproxy-agent -portguard-off'

export function PortGuardCard({ node }: { node: NodeItem }) {
  const guardQ = useNodePortGuard(node.id)
  const updateM = useUpdateNodePortGuard(node.id)

  const [wizardOpen, setWizardOpen] = useState(false)
  const [disableOpen, setDisableOpen] = useState(false)

  const data = guardQ.data
  const state = data?.status.state ?? node.port_guard_state ?? 'off'
  const stateMeta = formatPortGuardStateLabel(state)
  const supported = data?.supported ?? false
  const online = data?.online ?? node.online
  const isPending = state === 'pending'
  const isEffective = data?.status.effective ?? state === 'active'
  const allowed = data?.status.allowed ?? []
  const drops = (data?.drops ?? []).slice(0, 20)
  const reasonText = formatPortGuardReason(data?.status.reason)

  const handleDisable = async () => {
    if (!data) return
    try {
      await updateM.mutateAsync({
        enabled: false,
        ports: data.config.ports,
        ssh_ports: data.config.ssh_ports,
      })
      toast.success('已关闭节点端口防护')
      setDisableOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '关闭端口防护失败')
    }
  }

  return (
    <>
      <Card id="node-port-guard" className="scroll-mt-4">
        <CardHeader className="flex-wrap gap-3">
          <div>
            <CardTitle className="flex flex-wrap items-center gap-2">
              <Shield className="size-4 text-primary" />
              <span>端口防护</span>
              <Badge variant={stateMeta.variant}>{stateMeta.label}</Badge>
            </CardTitle>
            <CardDescription>
              只放行 ZProxy 在用端口、SSH 与自定义端口的外部新连接，其余 TCP SYN 与新建 UDP 连接直接丢弃。
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => void guardQ.refetch()}
              disabled={guardQ.isFetching}
            >
              <RefreshCw className={`size-3.5 ${guardQ.isFetching ? 'animate-spin' : ''}`} />
              刷新
            </Button>
            {isEffective && !isPending ? (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={!supported || !online}
                  onClick={() => setWizardOpen(true)}
                >
                  <Pencil className="size-3.5" />
                  编辑端口
                </Button>
                <Button
                  size="sm"
                  variant="destructive-outline"
                  disabled={!supported || !online || updateM.isPending}
                  onClick={() => setDisableOpen(true)}
                >
                  <PowerOff className="size-3.5" />
                  关闭
                </Button>
              </>
            ) : (
              <Button
                size="sm"
                disabled={!supported || !online || isPending}
                onClick={() => setWizardOpen(true)}
              >
                <ShieldCheck className="size-3.5" />
                {isPending ? '等待确认中...' : '开启端口防护'}
              </Button>
            )}
          </div>
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          {guardQ.isLoading ? (
            <div className="flex flex-col gap-2.5">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-24 w-full" />
            </div>
          ) : guardQ.isError ? (
            <ErrorState
              title="加载端口防护状态失败"
              message={guardQ.error instanceof Error ? guardQ.error.message : '请稍后重试'}
              onRetry={() => void guardQ.refetch()}
            />
          ) : (
            <>
              {/* Agent 不可用 / 离线 / 异常 / 自动恢复提示 */}
              {!supported && (
                <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12px] text-warning">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>当前节点 Agent 版本过旧，不支持端口防护，请先升级 Agent。</span>
                </div>
              )}

              {supported && !online && (
                <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12px] text-warning">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>节点当前离线，无法扫描端口或修改端口防护配置。</span>
                </div>
              )}

              {state === 'reverted' && (
                <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12px] text-warning">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>
                    {isEffective
                      ? `上次变更超时未确认，已恢复到上一份规则，仍在防护中${reasonText ? `（${reasonText}）` : ''}。`
                      : `上次变更超时未确认，已自动恢复${reasonText ? `（${reasonText}）` : ''}。如需重新启用，请点击「开启端口防护」。`}
                  </span>
                </div>
              )}

              {state === 'off_local' && (
                <div className="flex items-start gap-2.5 rounded-[10px] border border-border bg-muted/40 px-3.5 py-2.5 text-[12px] text-muted-foreground">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>端口防护已通过节点本机急救命令关闭，如需重新生效请点击「开启端口防护」。</span>
                </div>
              )}

              {state === 'error' && (
                <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive/30 bg-destructive-soft px-3.5 py-2.5 text-[12px] text-destructive">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>
                    {isEffective
                      ? `上次变更应用失败，已恢复到上一份规则，仍在防护中${reasonText ? `：${reasonText}` : ''}。`
                      : `端口防护运行异常，节点已自动放行以避免断连${reasonText ? `：${reasonText}` : ''}。`}
                  </span>
                </div>
              )}

              {/* 放行端口表 */}
              <div className="flex flex-col gap-2">
                <div className="text-[13px] font-semibold text-foreground">
                  当前放行端口（{allowed.length}）
                </div>
                {allowed.length === 0 ? (
                  <div className="rounded-[8px] border border-dashed border-border bg-muted/20 px-3 py-4 text-center text-[12px] text-muted-foreground">
                    {isEffective ? '暂无放行端口记录' : '开启端口防护后将在此展示节点实际放行的端口清单'}
                  </div>
                ) : (
                  <>
                    <div className="hidden overflow-x-auto rounded-[8px] border border-border md:block">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>协议 / 端口</TableHead>
                            <TableHead>来源</TableHead>
                            <TableHead>说明</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {allowed.map((a, idx) => (
                            <TableRow key={`${a.proto}-${a.port}-${a.end}-${idx}`}>
                              <TableCell className="font-mono text-[12px] font-medium text-foreground">
                                {a.proto.toUpperCase()}{' '}
                                {a.end && a.end > a.port ? `${a.port}-${a.end}` : a.port}
                              </TableCell>
                              <TableCell>
                                <Badge
                                  variant={
                                    a.source === 'ssh'
                                      ? 'success'
                                      : a.source === 'zproxy'
                                        ? 'info'
                                        : 'default'
                                  }
                                >
                                  {SOURCE_LABEL[a.source] ?? a.source}
                                </Badge>
                              </TableCell>
                              <TableCell className="text-[12px] text-muted-foreground">
                                {a.label || '—'}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>

                    <div className="flex flex-col gap-1.5 md:hidden">
                      {allowed.map((a, idx) => (
                        <div
                          key={`${a.proto}-${a.port}-${a.end}-${idx}`}
                          className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/25 px-3 py-2 text-[12px]"
                        >
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-foreground">
                              {a.proto.toUpperCase()}{' '}
                              {a.end && a.end > a.port ? `${a.port}-${a.end}` : a.port}
                            </div>
                            {a.label && (
                              <div className="truncate text-[11px] text-muted-foreground">{a.label}</div>
                            )}
                          </div>
                          <Badge
                            variant={
                              a.source === 'ssh'
                                ? 'success'
                                : a.source === 'zproxy'
                                  ? 'info'
                                  : 'default'
                            }
                            className="shrink-0"
                          >
                            {SOURCE_LABEL[a.source] ?? a.source}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>

              {/* 最近被拦截（最多 20 条） */}
              <div className="flex flex-col gap-2">
                <div className="text-[13px] font-semibold text-foreground">
                  最近被拦截记录（最近 {drops.length} 条）
                </div>
                {drops.length === 0 ? (
                  <div className="rounded-[8px] border border-dashed border-border bg-muted/20 px-3 py-4 text-center text-[12px] text-muted-foreground">
                    暂无拦截记录
                  </div>
                ) : (
                  <>
                    <div className="hidden overflow-x-auto rounded-[8px] border border-border md:block">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>目的端口</TableHead>
                            <TableHead>来源 IP / 归属地</TableHead>
                            <TableHead className="text-right">拦截次数</TableHead>
                            <TableHead>最近时间</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {drops.map((d, idx) => (
                            <TableRow key={`${d.proto}-${d.port}-${d.ip}-${idx}`}>
                              <TableCell className="font-mono text-[12px] font-medium text-foreground">
                                {d.proto.toUpperCase()} {d.port}
                              </TableCell>
                              <TableCell>
                                <IpWithGeo ip={d.ip} />
                              </TableCell>
                              <TableCell className="tabular-mono text-right text-[12px] font-medium text-foreground">
                                {d.count}
                              </TableCell>
                              <TableCell
                                className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground"
                                title={d.last_at > 0 ? fmtTime(d.last_at, 'full') : undefined}
                              >
                                {d.last_at > 0 ? fmtTime(d.last_at, 'relative') : '—'}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>

                    <div className="flex flex-col gap-2 md:hidden">
                      {drops.map((d, idx) => (
                        <div
                          key={`${d.proto}-${d.port}-${d.ip}-${idx}`}
                          className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/25 p-2.5 text-[12px]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-foreground">
                              {d.proto.toUpperCase()} {d.port}
                            </span>
                            <span className="tabular-mono text-[11px] text-muted-foreground">
                              {d.count} 次
                              {d.last_at > 0 ? ` · ${fmtTime(d.last_at, 'relative')}` : ''}
                            </span>
                          </div>
                          <IpWithGeo ip={d.ip} inline />
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>

              {/* 本机急救命令 */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/35 px-3 py-2.5 text-[12px]">
                <div className="flex min-w-0 items-center gap-2 text-muted-foreground">
                  <Terminal className="size-3.5 shrink-0 text-foreground" />
                  <span className="break-words">
                    本机急救命令（不依赖主控，执行后立即删表放行）：
                    <code className="ml-1 font-mono font-semibold text-foreground">
                      {EMERGENCY_CMD}
                    </code>
                  </span>
                </div>
                <CopyButton value={EMERGENCY_CMD} label="急救命令" size="xs" variant="ghost" />
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <PortGuardWizardDialog
        open={wizardOpen}
        onOpenChange={setWizardOpen}
        nodeId={node.id}
        nodeName={node.name}
        currentConfig={data?.config}
        drops={data?.drops ?? []}
        isEditing={isEffective}
      />

      <ConfirmDialog
        open={disableOpen}
        onOpenChange={setDisableOpen}
        title="关闭端口防护"
        description={`确定关闭节点「${node.name}」的端口防护吗？关闭后将立即删除本机端口防护规则，恢复放行所有端口。`}
        confirmLabel="确认关闭"
        loading={updateM.isPending}
        onConfirm={() => void handleDisable()}
      />
    </>
  )
}
