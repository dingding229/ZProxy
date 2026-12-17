import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  createForwardExtEntryAPI,
  createInboundExtEntryAPI,
  deleteExtEntryAPI,
  invalidateExtEntryRelated,
  updateExtEntryAPI,
  type ExtEntry,
  type ExtEntryWriteInput,
} from '@/api/extEntries'
import { ApiError } from '@/api/http'

export interface ExtEntryTargetContext {
  kind: 'inbound' | 'forward'
  id: number
  targetNodeName: string
  targetNodeAddress: string
  targetNodeRelayAddress?: string
  targetNodeReportedIPv4?: string
  targetNodeReportedIPv6?: string
  targetListenPort: number
  targetPublicPort?: number
  targetNetwork: string
  portSpan: number
  landingNodeName?: string
  landingInboundPort?: number
  landingInboundPortEnd?: number
  chain?: Array<{ node_name?: string; port?: number; port_end?: number }>
}

export interface UserPortOption {
  userId: number
  userName: string
  port: number
}

export interface ExtEntrySnapshot {
  name: string
  host: string
  portStr: string
  userId: number | null
  sourceIPs: string
  enabled: boolean
  remark: string
}

export interface ExtEntryDraft {
  localKey: string
  existingId: number | null
  existing?: ExtEntry
  saved?: ExtEntrySnapshot
  name: string
  host: string
  portStr: string
  scope: 'user' | 'range'
  userId: number | null
  userName: string
  userPort: number
  userPortUnassigned: boolean
  sourceIPs: string
  enabled: boolean
  remark: string
  deleted: boolean
  expanded: boolean
  error: string
}

function makeSnapshotFromEntry(e: ExtEntry): ExtEntrySnapshot {
  return {
    name: e.name,
    host: e.host,
    portStr: String(e.port),
    userId: e.user_id ?? null,
    sourceIPs: e.source_ips || '',
    enabled: e.enabled,
    remark: e.remark || '',
  }
}

function entryToDraft(e: ExtEntry): ExtEntryDraft {
  const snap = makeSnapshotFromEntry(e)
  return {
    localKey: `existing-${e.id}`,
    existingId: e.id,
    existing: e,
    saved: snap,
    name: snap.name,
    host: snap.host,
    portStr: snap.portStr,
    scope: e.user_id ? 'user' : 'range',
    userId: e.user_id ?? null,
    userName: e.user_name || '',
    userPort: e.user_port || 0,
    userPortUnassigned: Boolean(e.user_port_unassigned),
    sourceIPs: snap.sourceIPs,
    enabled: snap.enabled,
    remark: snap.remark,
    deleted: false,
    expanded: false,
    error: '',
  }
}

export function isExtEntryDraftModified(d: ExtEntryDraft, isRangeTarget: boolean): boolean {
  if (d.deleted) return d.existingId !== null
  if (d.existingId === null) return true
  if (!d.saved) return true
  const effUserId = isRangeTarget && d.scope === 'user' ? d.userId : null
  return (
    d.name.trim() !== d.saved.name ||
    d.host.trim() !== d.saved.host ||
    d.portStr.trim() !== d.saved.portStr ||
    effUserId !== d.saved.userId ||
    d.sourceIPs.trim() !== d.saved.sourceIPs ||
    d.enabled !== d.saved.enabled ||
    d.remark.trim() !== d.saved.remark
  )
}

export function useExtEntriesDraft({
  open,
  enabled,
  entries,
  entriesLoaded,
  target,
  userPorts,
}: {
  open: boolean
  enabled: boolean
  entries: ExtEntry[]
  entriesLoaded: boolean
  target: ExtEntryTargetContext
  userPorts: UserPortOption[]
}) {
  const qc = useQueryClient()
  const [drafts, setDrafts] = useState<ExtEntryDraft[]>([])
  const [initialized, setInitialized] = useState(false)
  const [committing, setCommitting] = useState(false)
  const draftsRef = useRef<ExtEntryDraft[]>([])
  const initKeyRef = useRef<string | null>(null)
  const seqRef = useRef(0)

  const syncDrafts = useCallback((updater: (prev: ExtEntryDraft[]) => ExtEntryDraft[]) => {
    setDrafts((prev) => {
      const next = updater(prev)
      draftsRef.current = next
      return next
    })
  }, [])

  useEffect(() => {
    if (!open || !enabled) {
      initKeyRef.current = null
      draftsRef.current = []
      setDrafts([])
      setInitialized(false)
      return
    }
    if (!entriesLoaded) return
    const key = `${target.kind}:${target.id}`
    if (initKeyRef.current === key) return
    initKeyRef.current = key
    const initial = entries.map(entryToDraft)
    draftsRef.current = initial
    setDrafts(initial)
    setInitialized(true)
  }, [open, enabled, entriesLoaded, target.kind, target.id, entries])

  const isRangeTarget = target.portSpan > 1

  const isDirty = useMemo(
    () => drafts.some((d) => isExtEntryDraftModified(d, isRangeTarget)),
    [drafts, isRangeTarget],
  )

  const activeCount = useMemo(
    () => drafts.filter((d) => !d.deleted).length,
    [drafts],
  )

  const addDraft = useCallback(() => {
    seqRef.current += 1
    const canPickUser = target.portSpan > 1 && userPorts.length > 0
    // 仅在只有 1 个已分配用户时自动选中；多用户时留空，要求用户显式选择避免转错人
    const autoUser = canPickUser && userPorts.length === 1 ? userPorts[0] : null
    const nextItem: ExtEntryDraft = {
      localKey: `new-${seqRef.current}`,
      existingId: null,
      name: '',
      host: '',
      portStr: '',
      scope: canPickUser ? 'user' : 'range',
      userId: autoUser ? autoUser.userId : null,
      userName: autoUser ? autoUser.userName : '',
      userPort: autoUser ? autoUser.port : 0,
      userPortUnassigned: false,
      sourceIPs: '',
      enabled: true,
      remark: '',
      deleted: false,
      expanded: true,
      error: '',
    }
    syncDrafts((prev) => [...prev, nextItem])
  }, [target.portSpan, userPorts, syncDrafts])

  const updateDraft = useCallback(
    (localKey: string, patch: Partial<ExtEntryDraft>) => {
      syncDrafts((prev) =>
        prev.map((d) =>
          d.localKey === localKey ? { ...d, ...patch, error: patch.error ?? '' } : d,
        ),
      )
    },
    [syncDrafts],
  )

  const toggleExpand = useCallback(
    (localKey: string) => {
      syncDrafts((prev) =>
        prev.map((d) => (d.localKey === localKey ? { ...d, expanded: !d.expanded } : d)),
      )
    },
    [syncDrafts],
  )

  const markDeleted = useCallback(
    (localKey: string) => {
      syncDrafts((prev) => {
        const targetItem = prev.find((d) => d.localKey === localKey)
        if (!targetItem) return prev
        if (targetItem.existingId === null) {
          return prev.filter((d) => d.localKey !== localKey)
        }
        return prev.map((d) =>
          d.localKey === localKey ? { ...d, deleted: true, expanded: false, error: '' } : d,
        )
      })
    },
    [syncDrafts],
  )

  const undoDelete = useCallback(
    (localKey: string) => {
      syncDrafts((prev) =>
        prev.map((d) => (d.localKey === localKey ? { ...d, deleted: false, error: '' } : d)),
      )
    },
    [syncDrafts],
  )

  const validateAll = useCallback((): boolean => {
    let ok = true
    const span = Math.max(1, target.portSpan)
    const next = draftsRef.current.map((d) => {
      if (d.deleted) return { ...d, error: '' }
      if (!isExtEntryDraftModified(d, isRangeTarget)) return { ...d, error: '' }

      const trimmedName = d.name.trim()
      const trimmedHost = d.host.trim()
      const parsedPort = Number.parseInt(d.portStr.trim(), 10)
      const validPort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
      let err = ''

      if (!trimmedName) {
        err = '请填写外部入口名称'
      } else if (Array.from(trimmedName).length > 64) {
        err = '外部入口名称不能超过 64 个字符'
      } else if (!trimmedHost) {
        err = '请填写外部服务器地址（域名、IPv4 或 IPv6）'
      } else if (!validPort) {
        err = '外部端口必须在 1–65535 之间'
      } else if (isRangeTarget && d.scope === 'user') {
        if (!d.userId || d.userId <= 0) {
          err = '请选择要转发的用户端口'
        }
      } else if (isRangeTarget && d.scope === 'range' && parsedPort + span - 1 > 65535) {
        err = `端口段 ${parsedPort}-${parsedPort + span - 1} 超出 65535 上限（需要连续 ${span} 个端口）`
      }

      if (err) {
        ok = false
        return { ...d, error: err, expanded: true }
      }
      return { ...d, error: '' }
    })

    draftsRef.current = next
    setDrafts(next)
    return ok
  }, [target.portSpan, isRangeTarget])

  const commitPending = useCallback(async (): Promise<{
    ok: boolean
    committedCount: number
    failedCount: number
  }> => {
    if (!enabled) return { ok: true, committedCount: 0, failedCount: 0 }
    setCommitting(true)
    let committedCount = 0
    let failedCount = 0
    try {
      // 固定按「先删除 → 再修改 → 最后新增」顺序提交，避免删除旧入口并同端口新建时先撞 409
      const snapshotList = [...draftsRef.current]
      const deleteKeys = snapshotList
        .filter((d) => d.deleted && d.existingId !== null)
        .map((d) => d.localKey)
      const updateKeys = snapshotList
        .filter((d) => !d.deleted && d.existingId !== null && isExtEntryDraftModified(d, isRangeTarget))
        .map((d) => d.localKey)
      const createKeys = snapshotList
        .filter((d) => !d.deleted && d.existingId === null)
        .map((d) => d.localKey)

      // 1. 删除
      for (const localKey of deleteKeys) {
        const cur = draftsRef.current.find((x) => x.localKey === localKey)
        if (!cur || !cur.deleted || cur.existingId === null) continue
        try {
          await deleteExtEntryAPI(cur.existingId)
          committedCount += 1
          syncDrafts((prev) => prev.filter((x) => x.localKey !== cur.localKey))
        } catch (err) {
          failedCount += 1
          const msg = err instanceof ApiError ? err.message : '删除外部入口失败'
          syncDrafts((prev) =>
            prev.map((x) =>
              x.localKey === cur.localKey ? { ...x, deleted: false, expanded: true, error: msg } : x,
            ),
          )
        }
      }

      const buildPayload = (cur: ExtEntryDraft): ExtEntryWriteInput => ({
        name: cur.name.trim(),
        host: cur.host.trim(),
        port: Number.parseInt(cur.portStr.trim(), 10),
        user_id: isRangeTarget && cur.scope === 'user' ? cur.userId : null,
        source_ips: cur.sourceIPs.trim(),
        enabled: cur.enabled,
        remark: cur.remark.trim(),
      })

      // 2. 修改
      for (const localKey of updateKeys) {
        const cur = draftsRef.current.find((x) => x.localKey === localKey)
        if (!cur || cur.deleted || cur.existingId === null || !isExtEntryDraftModified(cur, isRangeTarget)) {
          continue
        }
        try {
          const savedEntry = await updateExtEntryAPI(cur.existingId, buildPayload(cur))
          committedCount += 1
          const promoted = entryToDraft(savedEntry)
          syncDrafts((prev) =>
            prev.map((x) =>
              x.localKey === cur.localKey
                ? { ...promoted, localKey: cur.localKey, expanded: false }
                : x,
            ),
          )
        } catch (err) {
          failedCount += 1
          const msg = err instanceof ApiError ? err.message : '更新外部入口失败'
          syncDrafts((prev) =>
            prev.map((x) =>
              x.localKey === cur.localKey ? { ...x, expanded: true, error: msg } : x,
            ),
          )
        }
      }

      // 3. 新增
      for (const localKey of createKeys) {
        const cur = draftsRef.current.find((x) => x.localKey === localKey)
        if (!cur || cur.deleted || cur.existingId !== null) continue
        try {
          const savedEntry =
            target.kind === 'inbound'
              ? await createInboundExtEntryAPI(target.id, buildPayload(cur))
              : await createForwardExtEntryAPI(target.id, buildPayload(cur))
          committedCount += 1
          const promoted = entryToDraft(savedEntry)
          syncDrafts((prev) =>
            prev.map((x) =>
              x.localKey === cur.localKey
                ? { ...promoted, localKey: cur.localKey, expanded: false }
                : x,
            ),
          )
        } catch (err) {
          failedCount += 1
          const msg = err instanceof ApiError ? err.message : '新增外部入口失败'
          syncDrafts((prev) =>
            prev.map((x) =>
              x.localKey === cur.localKey ? { ...x, expanded: true, error: msg } : x,
            ),
          )
        }
      }

      if (committedCount > 0) {
        invalidateExtEntryRelated(qc)
      }
      return { ok: failedCount === 0, committedCount, failedCount }
    } finally {
      setCommitting(false)
    }
  }, [enabled, isRangeTarget, target.kind, target.id, qc, syncDrafts])

  return {
    drafts,
    initialized,
    activeCount,
    isDirty,
    committing,
    addDraft,
    updateDraft,
    toggleExpand,
    markDeleted,
    undoDelete,
    validateAll,
    commitPending,
  }
}
