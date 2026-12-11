import type { NodeItem } from '@/api/nodes'
import { fmtBytes } from '@/lib/format'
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
    { label: '上报 IPv4', value: node.reported_ipv4 || '—', copyable: Boolean(node.reported_ipv4) },
    { label: '上报 IPv6', value: node.reported_ipv6 || '—', copyable: Boolean(node.reported_ipv6) },
    { label: 'Agent 来源 IP', value: node.agent_remote_ip || '—', copyable: Boolean(node.agent_remote_ip) },
  ]

  const sysRows = [
    { k: '主机名', v: node.sysinfo?.hostname || '—', mono: true },
    { k: '操作系统', v: node.sysinfo?.os || '—', mono: false },
    { k: '内核版本', v: node.sysinfo?.kernel || '—', mono: true },
    { k: '架构', v: node.sysinfo?.arch || '—', mono: true },
    {
      k: 'CPU',
      v: node.sysinfo?.cpu_model
        ? `${node.sysinfo.cpu_model} (${node.sysinfo.cpu_cores ?? 0}c)`
        : '—',
      mono: false,
    },
    { k: '总内存', v: fmtBytes(node.sysinfo?.mem_total), mono: true },
    { k: '总磁盘', v: fmtBytes(node.sysinfo?.disk_total), mono: true },
  ]

  return (
    <div className="flex flex-col gap-4">
      {/* 地址信息 */}
      <Card>
        <CardHeader>
          <CardTitle>地址信息</CardTitle>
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

      {/* Agent 版本与升级 */}
      <NodeUpgradeCard node={node} />

      {/* 节点端口防护 */}
      <PortGuardCard node={node} />

      {/* 流量额度 */}
      <div id="node-quota" className="scroll-mt-4">
        <NodeQuotaCard node={node} onEditClick={onEditNode} />
      </div>

      {/* 出站与分流方案 */}
      <NodeRoutingCard node={node} />

      {/* 安装与卸载命令 */}
      <NodeInstallCard
        token={node.token}
        installCommand={node.install_command}
        installCommandInsecure={node.install_command_insecure}
        uninstallCommand={node.uninstall_command}
        masterUrlConfigured={node.master_url_configured}
        nodeOnline={node.online}
      />

      {/* 系统信息（紧凑两列） */}
      <Card>
        <CardHeader>
          <CardTitle>系统信息</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {sysRows.map((item) => (
              <div
                key={item.k}
                className="flex items-center justify-between gap-3 rounded-[6px] border border-border bg-muted px-3 py-2 text-[12.5px]"
              >
                <span className="shrink-0 text-muted-foreground">{item.k}</span>
                <span
                  className={`truncate text-right font-semibold text-foreground ${item.mono ? 'tabular-mono' : ''}`}
                  title={item.v}
                >
                  {item.v}
                </span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
