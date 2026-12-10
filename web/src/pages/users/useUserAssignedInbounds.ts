import { useMemo } from 'react'
import { useAllInbounds } from '@/api/inbounds'
import { usePlans, useUserPlans } from '@/api/plans'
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
  const userPlansQ = useUserPlans(userId, { enabled: hasUser })
  const plansQ = usePlans()

  const userPlans = useMemo(() => userPlansQ.data ?? [], [userPlansQ.data])
  const hasPlans = userPlans.length > 0

  const assignedInbounds = useMemo<AssignedUserInbound[]>(() => {
    const all = allInboundsQ.data?.inbounds ?? []
    const result: AssignedUserInbound[] = []

    if (hasPlans) {
      const planMap = new Map((plansQ.data ?? []).map((p) => [p.id, p]))
      const inboundToPlans = new Map<number, string[]>()
      for (const up of userPlans) {
        if (up.status !== 'active') continue
        const tpl = planMap.get(up.plan_id)
        const label = up.plan_name || tpl?.name || `套餐 #${up.plan_id}`
        for (const ibId of tpl?.inbound_ids ?? []) {
          const list = inboundToPlans.get(ibId) ?? []
          if (!list.includes(label)) list.push(label)
          inboundToPlans.set(ibId, list)
        }
      }
      for (const ib of all) {
        const planNames = inboundToPlans.get(ib.id)
        if (planNames && planNames.length > 0) {
          result.push({
            nodeId: ib.node_id,
            nodeName: nodeNameMap.get(ib.node_id) ?? `节点 #${ib.node_id}`,
            inbound: ib,
            planNames,
          })
        }
      }
      return result
    }

    for (const ib of all) {
      if (ib.all_users || ib.user_ids.includes(userId)) {
        result.push({
          nodeId: ib.node_id,
          nodeName: nodeNameMap.get(ib.node_id) ?? `节点 #${ib.node_id}`,
          inbound: ib,
          planNames: [],
        })
      }
    }
    return result
  }, [allInboundsQ.data?.inbounds, hasPlans, nodeNameMap, plansQ.data, userId, userPlans])

  return {
    assignedInbounds,
    hasPlans,
    isLoading: allInboundsQ.isLoading || userPlansQ.isLoading,
    isError: allInboundsQ.isError,
    error: allInboundsQ.error,
    refetch: () => allInboundsQ.refetch(),
  }
}
