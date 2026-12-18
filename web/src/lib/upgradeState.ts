import type { NodeItem, UpgradeState } from '../api/types/nodes'

type UpgradeNode = Pick<NodeItem, 'agent_version' | 'upgrade_state' | 'upgrade_id' | 'upgrade_target_version'>
export type UpgradeDisplay = UpgradeState | 'latest' | 'available' | 'queued'

export function isUpgradeInProgress(state?: string | null): boolean {
  return ['pending', 'downloading', 'switching', 'connected', 'ready', 'installed', 'queued'].includes(state ?? '')
}

export function atUpgradeTarget(node: UpgradeNode, target: string): boolean {
  return Boolean(target) && node.agent_version?.trim() === target
}

// The batch endpoint accepts the queue before individual jobs are created.
// Compare IDs, not just versions: a retry may target the very same release.
export function upgradeDisplay(node: UpgradeNode, target: string, previousID?: number, batchActive = true): UpgradeDisplay {
  const state = node.upgrade_state
  if (state && isUpgradeInProgress(state)) return state
  if (atUpgradeTarget(node, target)) return 'latest'
  if (previousID !== undefined && (node.upgrade_id ?? 0) === previousID) {
    return batchActive ? 'queued' : 'available'
  }
  if (state && target && node.upgrade_target_version === target) return state
  return 'available'
}

export function selectableUpgrade(state: UpgradeDisplay): boolean {
  return state !== 'latest' && !isUpgradeInProgress(state)
}
