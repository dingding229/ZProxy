import type { ConfigResult, NodeItem } from '@/api/types/nodes'

export const SNELL_NFT_MISSING_TITLE = '缺少 nftables，Snell 流量未计入用户'

export const SNELL_NFT_AUTO_RECOVER_MIN_VERSION = '1.0.5'

export const SNELL_NFT_INSTALL_HINT = 'apt-get update && apt-get install -y nftables'

export const SNELL_NFT_INSTALL_COMMANDS: ReadonlyArray<{ distro: string; cmd: string }> = [
  { distro: 'Debian / Ubuntu', cmd: 'apt-get update && apt-get install -y nftables' },
  { distro: 'RHEL / Rocky / CentOS', cmd: 'dnf install -y nftables' },
  { distro: 'Alpine', cmd: 'apk add --no-cache nftables' },
  { distro: 'OpenWrt', cmd: 'opkg update && opkg install nftables-json' },
]

export const SNELL_NFT_RESTART_COMMANDS: ReadonlyArray<{ init: string; cmd: string }> = [
  { init: 'systemd', cmd: 'systemctl restart zproxy-agent' },
  { init: 'OpenRC (Alpine)', cmd: 'rc-service zproxy-agent restart' },
  { init: 'OpenWrt (procd)', cmd: '/etc/init.d/zproxy-agent restart' },
]

interface ParsedSemver {
  major: number
  minor: number
  patch: number
  prerelease: string
}

/** 严格解析形如 v?1.0.5(-rc1)?(+build)? 的语义化版本；空串、dev、e2e-* 等返回 null。 */
export function parseAgentSemver(raw: string | null | undefined): ParsedSemver | null {
  const s = (raw ?? '').trim().replace(/^v/i, '')
  if (!s) return null
  const noBuild = s.split('+')[0] ?? ''
  const dashIdx = noBuild.indexOf('-')
  const core = dashIdx >= 0 ? noBuild.slice(0, dashIdx) : noBuild
  const prerelease = dashIdx >= 0 ? noBuild.slice(dashIdx + 1) : ''
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(core)
  if (!m) return null
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease,
  }
}

/** 判断 Agent 版本是否支持 nftables 事后安装自动恢复（1.0.5 及以上正式版；更低、空或无法解析均返回 false）。 */
export function supportsSnellNftAutoRecover(agentVersion: string | null | undefined): boolean {
  const cur = parseAgentSemver(agentVersion)
  const min = parseAgentSemver(SNELL_NFT_AUTO_RECOVER_MIN_VERSION)
  if (!cur || !min) return false
  if (cur.major !== min.major) return cur.major > min.major
  if (cur.minor !== min.minor) return cur.minor > min.minor
  if (cur.patch !== min.patch) return cur.patch > min.patch
  // 相同主次修订号时，预发布版（如 1.0.5-rc1）低于正式版 1.0.5
  return cur.prerelease === ''
}

/**
 * 判断 Agent 上报的单条告警文本是否属于缺少 nft 命令导致的 Snell 计量/审计异常（兼容新旧 Agent）。
 * 仅按明确的缺命令文本判断，不把 nft 自身输出的 `no such file or directory`（如缺模块/表不存在）误判为未安装 nftables。
 */
export function isSnellNftMissingWarningText(msg: string): boolean {
  const low = (msg || '').toLowerCase()
  const isSnellNft =
    low.includes('snell traffic accounting unavailable') ||
    low.includes('snell audit nft sync failed')
  if (!isSnellNft) return false
  if (low.includes('permission denied')) return false
  return (
    low.includes('nft binary not found') ||
    low.includes('executable file not found')
  )
}

/**
 * 判断服务器是否应显示「缺少 nftables，Snell 流量未计入用户」提示：
 * 1. 主控已按在线状态 + 启用 Snell 入站 + ConfigResult 算出 `node.snell_nft_missing`；
 * 2. 详情页在已加载 `inbounds` 与 `config_result` 时也可直接复核，兼容旧 Agent 上报的相同告警。
 */
export function isNodeSnellNftMissing(
  node: Pick<NodeItem, 'online' | 'snell_nft_missing'> | null | undefined,
  cfgRes?: ConfigResult | null,
  hasEnabledSnellInbound?: boolean,
): boolean {
  if (!node || !node.online) return false
  if (node.snell_nft_missing) return true
  if (hasEnabledSnellInbound && cfgRes?.errors?.length) {
    return cfgRes.errors.some((e) => isSnellNftMissingWarningText(e.error))
  }
  return false
}

export interface SnellNftAttentionItem {
  key: string
  tone: 'destructive'
  title: string
  subtitle: string
  actionLabel: string
  to: '/nodes/$nodeId'
  params: { nodeId: string }
}

/** 为概览页「待处理事项」生成缺少 nftables 的服务器提示项（按 Agent 版本区分是否自动恢复）。 */
export function buildSnellNftAttentionItems(
  nodes: ReadonlyArray<
    Pick<NodeItem, 'id' | 'name' | 'online' | 'snell_nft_missing'> & { agent_version?: string }
  >,
): SnellNftAttentionItem[] {
  const out: SnellNftAttentionItem[] = []
  for (const n of nodes) {
    if (!n.online || !n.snell_nft_missing) continue
    const autoRecover = supportsSnellNftAutoRecover(n.agent_version)
    out.push({
      key: `snell-nft-missing-${n.id}`,
      tone: 'destructive',
      title: `${n.name}：${SNELL_NFT_MISSING_TITLE}`,
      subtitle: autoRecover
        ? `请在该服务器安装 nftables（如 ${SNELL_NFT_INSTALL_HINT}），安装后将自动恢复 Snell 计量`
        : `安装 nftables 后需重启 Agent（systemctl restart zproxy-agent）`,
      actionLabel: '安装命令',
      to: '/nodes/$nodeId',
      params: { nodeId: String(n.id) },
    })
  }
  return out
}
