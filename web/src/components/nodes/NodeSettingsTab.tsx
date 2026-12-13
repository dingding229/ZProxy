import type { NodeItem } from '@/api/nodes'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { NodeInstallCard } from './NodeInstallCard'
import { NodeQuotaCard } from './NodeQuotaCard'
import { formatRegionDisplay } from './nodeRegions'
import { NodeRoutingCard } from './NodeRoutingCard'
import { NodeUpgradeCard } from './NodeUpgradeCard'
import { PortGuardCard } from './PortGuardCard'

export function NodeSettingsTab({
  node,
  onEditNode,
}: {
  node: NodeItem
  onEditNode: () => void
}) {
  const regionLabel = node.country_code
    ? `${formatRegionDisplay(node.country_code)} · 手动`
    : node.effective_country_code
      ? `${formatRegionDisplay(node.effective_country_code)} · 自动`
      : '自动（未识别）'

  const addressRows = [
    { label: '所在地区', value: regionLabel, copyable: false },
    { label: '节点地址', value: node.address || '—', copyable: Boolean(node.address) },
    { label: '中转专用地址', value: node.relay_address || '—', copyable: Boolean(node.relay_address) },
    { label: '手动出口 IP', value: node.egress_ips || '—', copyable: Boolean(node.egress_ips) },
    { label: '检测到的出口 IP (IPv4)', value: node.reported_ipv4 || '—', copyable: Boolean(node.reported_ipv4) },
    { label: '检测到的出口 IP (IPv6)', value: node.reported_ipv6 || '—', copyable: Boolean(node.reported_ipv6) },
    { label: 'Agent 来源 IP', value: node.agent_remote_ip || '—', copyable: Boolean(node.agent_remote_ip) },
  ]

  return (
    <div className="flex flex-col gap-4">
      {/* 1. 地址信息 */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <CardTitle>地址信息</CardTitle>
          <Button type="button" variant="outline" size="sm" onClick={onEditNode}>
            编辑地址与出口 IP
          </Button>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {addressRows.map((row) => (
              <div
                key={row.label}
                className="flex items-center justify-between gap-2 rounded-[6px] border border-border bg-muted px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="text-[11px] text-muted-foreground">{row.label}</div>
                  <div className="tabular-mono mt-0.5 truncate text-[13px] font-semibold text-foreground">
                    {row.value}
                  </div>
                </div>
                {row.copyable && (
                  <CopyButton value={row.value} label={row.label} variant="ghost" size="xs" />
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* 2. 流量额度 */}
      <div id="node-quota" className="scroll-mt-4">
        <NodeQuotaCard node={node} onEditClick={onEditNode} />
      </div>

      {/* 3. 出站与分流方案 */}
      <NodeRoutingCard node={node} />

      {/* 4. 节点端口防护 */}
      <PortGuardCard node={node} />

      {/* 5. Agent 版本与升级 */}
      <NodeUpgradeCard node={node} />

      {/* 6. 安装与卸载命令（节点在线时默认折叠，令牌默认打码） */}
      <NodeInstallCard
        token={node.token}
        installCommand={node.install_command}
        installCommandInsecure={node.install_command_insecure}
        uninstallCommand={node.uninstall_command}
        masterUrlConfigured={node.master_url_configured}
        nodeOnline={node.online}
      />
    </div>
  )
}
