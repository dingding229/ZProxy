import { useMemo } from 'react'
import { useAllInbounds } from '@/api/inbounds'
import { usePlans, useUserPlans } from '@/api/plans'
import { useUserSubNodes, type SubNode } from '@/api/subNodes'
import type { Inbound } from '@/api/types'

export interface AssignedUserInbound {
  nodeId: number
  nodeName: string
  inbound: Inbound
  planNames: string[]
}

export function useUserAssignedInbounds(
  userId: number,
  hasUser: boolean,
  nodeNameMap: Map<number, string>,
) {
  const allInboundsQ = useAllInbounds({}, { enabled: hasUser })
  const userSubNodesQ = useUserSubNodes(userId, { enabled: hasUser })
  const userPlansQ = useUserPlans(userId, { enabled: hasUser })
  const plansQ = usePlans()

  const userPlans = useMemo(() => userPlansQ.data ?? [], [userPlansQ.data])
  const hasPlans = userPlans.length > 0
  const hasActivePlan = useMemo(
    () => userPlans.some((up) => up.status === 'active'),
    [userPlans],
  )
  const assignedSubNodes = useMemo<SubNode[]>(
    () => userSubNodesQ.data ?? [],
    [userSubNodesQ.data],
  )

  const assignedInbounds = useMemo<AssignedUserInbound[]>(() => {
    const all = allInboundsQ.data?.inbounds ?? []
    if (assignedSubNodes.length === 0) return []

    const planMap = new Map((plansQ.data ?? []).map((p) => [p.id, p]))
    const subNodeToPlans = new Map<number, string[]>()
    for (const up of userPlans) {
      if (up.status !== 'active') continue
      const tpl = planMap.get(up.plan_id)
      const label = up.plan_name || tpl?.name || `套餐 #${up.plan_id}`
      for (const snId of tpl?.sub_node_ids ?? []) {
        const list = subNodeToPlans.get(snId) ?? []
        if (!list.includes(label)) list.push(label)
        subNodeToPlans.set(snId, list)
      }
    }

    const inboundToPlans = new Map<number, string[]>()
    for (const sn of assignedSubNodes) {
      const list = inboundToPlans.get(sn.inbound_id) ?? []
      for (const pname of subNodeToPlans.get(sn.id) ?? []) {
        if (!list.includes(pname)) list.push(pname)
      }
      inboundToPlans.set(sn.inbound_id, list)
    }

    const result: AssignedUserInbound[] = []
    for (const ib of all) {
      if (!inboundToPlans.has(ib.id)) continue
      result.push({
        nodeId: ib.node_id,
        nodeName: nodeNameMap.get(ib.node_id) ?? `服务器 #${ib.node_id}`,
        inbound: ib,
        planNames: inboundToPlans.get(ib.id) ?? [],
      })
    }
    return result
  }, [allInboundsQ.data?.inbounds, assignedSubNodes, nodeNameMap, plansQ.data, userPlans])

  return {
    assignedInbounds,
    assignedSubNodes,
    hasPlans,
    hasActivePlan,
    isLoading: allInboundsQ.isLoading || userPlansQ.isLoading || userSubNodesQ.isLoading,
    isError: allInboundsQ.isError || userSubNodesQ.isError,
    error: userSubNodesQ.error ?? allInboundsQ.error,
    refetch: () => Promise.all([allInboundsQ.refetch(), userSubNodesQ.refetch()]),
  }
}
