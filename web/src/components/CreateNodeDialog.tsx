import { useCallback, useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { toast } from 'sonner'
import { nodeKeys, useCreateNode, useNode, type CreateNodeResponse } from '@/api/nodes'
import { ApiError } from '@/api/http'
import { zodResolver } from '@/lib/form'
import { useModalDirty } from '@/lib/useDirtyForm'
import { isValidNodeAddress, NODE_ADDRESS_ERROR } from '@/lib/nodeAddress'
import {
  createNodeOnlineWaitController,
  NODE_ONLINE_POLL_INTERVAL_MS,
  type NodeOnlineWaitController,
} from '@/lib/nodeOnlineWait'
import { classifyCreateNodeError } from '@/lib/requestTimeout'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { TokenReveal } from './TokenReveal'
import { NodeQuotaFields } from './nodes/NodeQuotaFields'
import { NodeRegionSelect } from './nodes/NodeRegionSelect'
import {
  defaultQuotaFormState,
  quotaFormToPatch,
  type NodeQuotaFormState,
} from './nodes/nodeQuotaForm'

const schema = z.object({
  name: z.string().trim().min(1, '请输入服务器名称').max(64, '名称过长'),
  address: z
    .string()
    .trim()
    .max(255, '地址过长')
    .refine((v) => !v || isValidNodeAddress(v), NODE_ADDRESS_ERROR),
})

type FormValues = z.infer<typeof schema>

export function CreateNodeDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const qc = useQueryClient()
  const [created, setCreated] = useState<CreateNodeResponse | null>(null)
  const [onlineNodeId, setOnlineNodeId] = useState<number | null>(null)
  const [countryCode, setCountryCode] = useState('')
  const [quotaForm, setQuotaForm] = useState<NodeQuotaFormState>(() => defaultQuotaFormState())
  const createNode = useCreateNode()
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isDirty },
  } = useForm<FormValues>({ resolver: zodResolver(schema) })

  const { dirty: extraDirty } = useModalDirty(open && !created, { countryCode, quotaForm })

  const waitControllerRef = useRef<NodeOnlineWaitController | null>(null)
  const createAbortRef = useRef<AbortController | null>(null)

  const handleClose = useCallback(
    (next: boolean) => {
      if (!next) {
        const activeAbort = createAbortRef.current
        if (activeAbort) {
          createAbortRef.current = null
          activeAbort.abort()
          void qc.invalidateQueries({ queryKey: nodeKeys.all })
          toast.info('已取消创建，服务器可能已创建，请先在列表中确认')
        }
        waitControllerRef.current?.reset()
        setCreated(null)
        setOnlineNodeId(null)
        setCountryCode('')
        setQuotaForm(defaultQuotaFormState())
        reset()
      }
      onOpenChange(next)
    },
    [onOpenChange, qc, reset],
  )

  useEffect(() => {
    return () => {
      if (createAbortRef.current) {
        createAbortRef.current.abort()
        createAbortRef.current = null
      }
    }
  }, [])

  const handleCloseRef = useRef(handleClose)
  useEffect(() => {
    handleCloseRef.current = handleClose
  }, [handleClose])

  useEffect(() => {
    const controller = createNodeOnlineWaitController({
      onOnlineDetected: (node) => {
        setOnlineNodeId(node.id)
        void qc.invalidateQueries({ queryKey: nodeKeys.all })
      },
      onAutoClose: (node) => {
        handleCloseRef.current(false)
        toast.success(`服务器「${node.name}」已上线`)
      },
    })
    waitControllerRef.current = controller
    return () => {
      controller.cancel()
      waitControllerRef.current = null
    }
  }, [qc])

  const createdNodeId = open && created ? created.node.id : 0
  const knownOnline = Boolean(
    created && (created.node.online || onlineNodeId === created.node.id),
  )

  const nodeQ = useNode(createdNodeId, {
    enabled: open && createdNodeId > 0 && !knownOnline,
    refetchInterval: knownOnline ? false : NODE_ONLINE_POLL_INTERVAL_MS,
  })

  const isOnline = Boolean(
    created &&
      (knownOnline || (nodeQ.data?.id === created.node.id && nodeQ.data.online)),
  )

  useEffect(() => {
    waitControllerRef.current?.sync({
      open,
      node: created ? { id: created.node.id, name: created.node.name } : null,
      online: isOnline,
    })
  }, [open, created, isOnline])

  const onSubmit = async (values: FormValues) => {
    if (createNode.isPending || createAbortRef.current) return
    const abortCtrl = new AbortController()
    createAbortRef.current = abortCtrl
    try {
      const res = await createNode.mutateAsync({
        ...values,
        country_code: countryCode,
        ...quotaFormToPatch(quotaForm),
        signal: abortCtrl.signal,
      })
      if (abortCtrl.signal.aborted) return
      setOnlineNodeId(res.node.online ? res.node.id : null)
      setCreated(res)
      toast.success(`服务器「${res.node.name}」已创建`)
    } catch (err) {
      const kind = classifyCreateNodeError(err)
      if (kind === 'aborted') {
        return
      }
      if (kind === 'timeout') {
        void qc.invalidateQueries({ queryKey: nodeKeys.all })
        toast.error('请求超时，服务器可能已创建，请先在列表中确认')
        return
      }
      if (kind === 'network') {
        void qc.invalidateQueries({ queryKey: nodeKeys.all })
        toast.error('网络异常，服务器可能已创建，请先在列表中确认')
        return
      }
      toast.error(err instanceof ApiError ? err.message : '创建服务器失败')
    } finally {
      if (createAbortRef.current === abortCtrl) {
        createAbortRef.current = null
      }
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={handleClose}
      dirty={!created && !createNode.isPending && (isDirty || extraDirty)}
      closeable
      wide
      title={created ? `服务器「${created.node.name}」凭据已生成` : '新建服务器'}
      footer={({ requestClose }) =>
        created ? (
          <Button variant="default" onClick={() => handleClose(false)}>
            完成，关闭
          </Button>
        ) : (
          <>
            <Button
              variant="outline"
              onClick={() => (createNode.isPending ? handleClose(false) : requestClose())}
            >
              取消
            </Button>
            <Button variant="default" type="submit" form="create-node-form" disabled={createNode.isPending}>
              {createNode.isPending ? '创建中…' : '创建并生成令牌'}
            </Button>
          </>
        )
      }
    >
      {created ? (
        <TokenReveal
          token={created.token}
          installCommand={created.install_command}
          installCommandInsecure={created.install_command_insecure}
          uninstallCommand={created.uninstall_command}
          installCommandOpenWrt={created.install_command_openwrt}
          installCommandOpenWrtInsecure={created.install_command_openwrt_insecure}
          uninstallCommandOpenWrt={created.uninstall_command_openwrt}
          masterUrlConfigured={created.master_url_configured}
          nodeOnline={isOnline}
        />
      ) : (
        <form id="create-node-form" onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="node-name">服务器名称</Label>
            <Input id="node-name" placeholder="例如：东京-1" {...register('name')} />
            {errors.name && <p className="text-[12px] text-destructive">{errors.name.message}</p>}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="node-address">服务器地址（可选，域名或 IP）</Label>
            <Input
              id="node-address"
              className="tabular-mono"
              placeholder="留空则由 Agent 上报公网 IP 后自动填入"
              autoComplete="off"
              data-1p-ignore
              data-lpignore="true"
              spellCheck={false}
              {...register('address')}
            />
            {errors.address && <p className="text-[12px] text-destructive">{errors.address.message}</p>}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="node-region">所在地区</Label>
            <NodeRegionSelect
              id="node-region"
              value={countryCode}
              onChange={setCountryCode}
            />
            <p className="m-0 text-[11.5px] text-muted-foreground">
              用于服务器国旗展示及入站自动名称；默认按服务器公网 IP 归属地自动识别。
            </p>
          </div>
          <NodeQuotaFields value={quotaForm} onChange={setQuotaForm} />
        </form>
      )}
    </Dialog>
  )
}
